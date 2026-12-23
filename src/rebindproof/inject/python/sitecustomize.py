"""Loaded by the Python interpreter under test, because its folder is first on PYTHONPATH.

Answers name lookups from a script, sends every scripted address to a listener on
loopback, and refuses every other connection that would leave the machine.
Runs inside somebody else's program: standard library only, Python 3.9 or later.
"""

import _posixsubprocess
import errno
import ipaddress
import json
import os
import socket
import subprocess
import sys
import threading

# These open connections in native code, or keep their own copy of the socket functions, so
# they would leave the machine unseen. Importing them fails; programs that treat them as
# optional fall back to the standard library, the others stop with a clear message.
UNCONTROLLED = ("aiodns", "curl_cffi", "eventlet", "gevent", "pycares", "pycurl", "uvloop")

HERE = os.path.dirname(os.path.abspath(__file__))
PLUMBING = (__file__, socket.__file__, subprocess.__file__, os.__file__, "<frozen os>")


def install(config):  # one closure keeps the originals out of the program's reach
    log_fd = os.open(config["log"], os.O_WRONLY | os.O_APPEND)
    lock = threading.RLock()
    names = config["names"]
    routes = config["routes"]
    listener_ports = {r["port"] for r in routes.values()}
    peers = {}  # local port -> the address the program believes it is connected to

    real_getaddrinfo = socket.getaddrinfo
    real_getnameinfo = socket.getnameinfo
    base = socket.socket.__mro__[1]  # _socket.socket

    if any(r["port"] and not r["host"].startswith("127.") for r in routes.values()):
        raise RuntimeError("rebindproof: refusing a listener that is not on 127.0.0.0/8")

    def write(event):
        event["pid"] = os.getpid()
        os.write(log_fd, (json.dumps(event) + "\n").encode())

    def caller():
        frame = sys._getframe(1)
        while frame and frame.f_code.co_filename in PLUMBING:
            frame = frame.f_back
        if frame is None:
            return "unknown"
        path = frame.f_code.co_filename
        roots = [os.path.abspath(p) for p in sys.path] + [os.getcwd()]
        roots = [r for r in roots if path.startswith(r.rstrip(os.sep) + os.sep)]
        if roots:
            path = os.path.relpath(path, max(roots, key=len))
        else:
            path = os.path.basename(path)
        return "%s:%d" % (path, frame.f_lineno)

    def clean(host):
        if isinstance(host, (bytes, bytearray)):
            host = bytes(host).decode("idna", "replace")
        return host.lower().rstrip(".")

    def packed(host):
        return ipaddress.ip_address(host.split("%")[0]).packed.rjust(16, b"\0").hex() + (
            "4" if "." in host and ":" not in host else "6"
        )

    def is_numeric(host):
        """True for anything the C library turns into an address without asking DNS."""
        try:
            real_getaddrinfo(host, None, 0, 0, 0, socket.AI_NUMERICHOST)
            return True
        except (OSError, UnicodeError):
            return False

    def answer(name, record, api):
        """Next scripted answer. The shared log is the counter, so child processes count too."""
        with lock:
            script = names.get(name)
            seen = 0
            with open(config["log"], encoding="utf-8") as fh:
                for line in fh:
                    event = json.loads(line)
                    seen += event["e"] == "lookup" and event["name"] == name
            addresses = script[min(seen, len(script) - 1)] if script else []
            if record != "any":
                addresses = [a for a in addresses if (":" in a) == (record == "AAAA")]
            write(
                {
                    "e": "lookup",
                    "name": name,
                    "n": seen + 1,
                    "record": record,
                    "answers": addresses,
                    "api": api,
                    "by": caller(),
                }
            )
            return addresses

    def not_found():
        return socket.gaierror(socket.EAI_NONAME, "nodename nor servname provided, or not known")

    def getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        if host is None or host in ("", b"") or is_numeric(host):
            return real_getaddrinfo(host, port, family, type, proto, flags)
        if flags & socket.AI_NUMERICHOST:
            raise not_found()
        record = {socket.AF_INET: "A", socket.AF_INET6: "AAAA"}.get(family, "any")
        found = []
        for address in answer(clean(host), record, "getaddrinfo"):
            found += real_getaddrinfo(address, port, 0, type, proto, socket.AI_NUMERICHOST)
        if not found:
            raise not_found()
        return found

    def ipv4(host, api):
        if is_numeric(host):
            return [i[4][0] for i in real_getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)]
        found = answer(clean(host), "A", api)
        if not found:
            raise not_found()
        return found

    def gethostbyname(host):
        return ipv4(host, "gethostbyname")[0] if host else "0.0.0.0"  # noqa: S104 - what Python does

    def gethostbyname_ex(host):
        return (host, [], ipv4(host, "gethostbyname_ex"))

    def gethostbyaddr(host):
        raise socket.herror(1, "Unknown host")

    def getnameinfo(address, flags):
        return real_getnameinfo(address, flags | socket.NI_NUMERICHOST)

    def refuse():
        return ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused")

    def is_loopback(host):
        ip = ipaddress.ip_address(host.split("%")[0])
        return (getattr(ip, "ipv4_mapped", None) or ip).is_loopback

    def reroute(sock, address):
        """Return the address to really use, or raise. Second value: what the program asked for."""
        if sock.family not in (socket.AF_INET, socket.AF_INET6):
            return address, None
        host, port = address[0], address[1]
        if not host or not is_numeric(host):  # connect(("name", 80)) resolves inside C
            record = "A" if sock.family == socket.AF_INET else "AAAA"
            found = answer(clean(host), record, "socket.connect") if host else []
            if not found:
                raise not_found()
            host = found[0]
        host = real_getaddrinfo(host, port, sock.family, 0, 0, socket.AI_NUMERICHOST)[0][4][0]
        route = routes.get(packed(host)) if port == config["port"] else None
        # The low bits hold the kind; Linux adds SOCK_NONBLOCK and SOCK_CLOEXEC above them.
        if route and sock.type & 0xF == socket.SOCK_STREAM:
            write({"e": "connect", "addr": host, "to": route["role"], "by": caller()})
            if not route["port"]:
                raise refuse()
            if sock.family == socket.AF_INET:
                return (route["host"], route["port"]), (host, port)
            return ("::ffff:" + route["host"], route["port"], 0, 0), (host, port, 0, 0)
        if is_loopback(host):
            return (host,) + tuple(address[1:]), None
        write({"e": "connect", "addr": host, "to": "blocked", "port": port, "by": caller()})
        raise refuse()

    def remember(sock, believed):
        if believed:
            peers[base.getsockname(sock)[1]] = believed

    def connect(self, address):
        real, believed = reroute(self, address)
        try:
            return base.connect(self, real)
        finally:
            remember(self, believed)

    def connect_ex(self, address):
        try:
            real, believed = reroute(self, address)
        except ConnectionRefusedError as error:
            return error.errno
        code = base.connect_ex(self, real)
        remember(self, believed)
        return code

    def getpeername(self):
        peer = base.getpeername(self)
        if isinstance(peer, tuple) and peer[1] in listener_ports:
            return peers.get(base.getsockname(self)[1], peer)
        return peer

    def datagram_address(sock, address):
        """A stream socket can connect while sending (MSG_FASTOPEN), past connect(). Refuse that."""
        if sock.family in (socket.AF_INET, socket.AF_INET6) and sock.type & 0xF == socket.SOCK_STREAM:
            write({"e": "connect", "addr": address[0], "to": "blocked", "port": address[1], "by": caller()})
            raise refuse()
        return reroute(sock, address)[0]

    def sendto(self, data, *rest):
        return base.sendto(self, data, *rest[:-1], datagram_address(self, rest[-1]))

    def sendmsg(self, buffers, ancdata=(), flags=0, address=None):
        if address is None:
            return base.sendmsg(self, buffers, ancdata, flags)
        return base.sendmsg(self, buffers, ancdata, flags, datagram_address(self, address))

    # Other programs are outside this control. Each start is written down with its process id, and
    # the runner expects a "hello" from that process.
    def started(path, pid):
        name = "file descriptor" if isinstance(path, int) else os.path.basename(os.fsdecode(path))
        write({"e": "start", "program": name, "child": pid, "by": caller()})

    def recorded(real, program):
        def start(*args, **options):
            pid = real(*args, **options)
            started(program(args), pid)
            return pid

        return start

    def replacing(real):
        def execute(path, *args):
            if not isinstance(path, int) and not os.path.exists(path):
                return real(path, *args)  # raises; execvp tries every folder of PATH this way
            started(path, os.getpid())
            try:
                return real(path, *args)
            finally:  # only reached when nothing was started
                write({"e": "unstarted", "child": os.getpid()})

        return execute

    real_execute_child = subprocess.Popen._execute_child

    def execute_child(self, *args, **options):
        try:
            return real_execute_child(self, *args, **options)
        except Exception:
            write({"e": "unstarted", "child": getattr(self, "pid", None)})
            raise

    def system(command):
        return os.waitpid(os.posix_spawn("/bin/sh", ["sh", "-c", command], os.environ), 0)[1]

    fork_exec = recorded(_posixsubprocess.fork_exec, lambda args: args[0][0])
    _posixsubprocess.fork_exec = fork_exec  # multiprocessing calls this one
    if hasattr(subprocess, "_fork_exec"):
        subprocess._fork_exec = fork_exec
    subprocess.Popen._execute_child = execute_child
    for function in ("posix_spawn", "posix_spawnp"):
        if hasattr(os, function):
            setattr(os, function, recorded(getattr(os, function), lambda args: args[0]))
    os.execv, os.execve = replacing(os.execv), replacing(os.execve)
    os.system = system

    for module in UNCONTROLLED:
        sys.modules[module] = None  # makes "import" raise ModuleNotFoundError
    socket.getaddrinfo = getaddrinfo
    socket.gethostbyname = gethostbyname
    socket.gethostbyname_ex = gethostbyname_ex
    socket.gethostbyaddr = gethostbyaddr
    socket.getnameinfo = getnameinfo
    socket.SocketType = socket.socket  # was the base class, which is not patched
    socket.socket.connect = connect
    socket.socket.connect_ex = connect_ex
    socket.socket.getpeername = getpeername
    socket.socket.sendto = sendto
    if hasattr(base, "sendmsg"):
        socket.socket.sendmsg = sendmsg
    write({"e": "hello", "runtime": "python %d.%d" % sys.version_info[:2]})


def chain():
    """Run the sitecustomize this file hides, if the interpreter has one."""
    mine = sys.modules.pop("sitecustomize", None)
    sys.path[:] = [p for p in sys.path if os.path.abspath(p) != HERE]
    try:
        import sitecustomize  # noqa: F401
    except ImportError:
        if mine is not None:
            sys.modules["sitecustomize"] = mine


if os.environ.get("REBINDPROOF_CONFIG"):
    try:
        with open(os.environ["REBINDPROOF_CONFIG"], encoding="utf-8") as _fh:
            install(json.load(_fh))
    except BaseException as _error:  # site.py swallows errors here; running unprotected is worse
        sys.stderr.write("rebindproof: could not take control of the network: %r\n" % (_error,))
        os._exit(97)
chain()
