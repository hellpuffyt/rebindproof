"""What the injected code does inside real Python and Node processes."""

import importlib
import json
import socket
import sys
from pathlib import Path

import pytest

from rebindproof.runner import CONNECTED, HELD, INCONCLUSIVE, LEAK, Runner, Target, one_command, unreported
from rebindproof.scenarios import DEFAULT_HOST, PUBLIC, PUBLIC_6, Scenario

URL = f"http://{DEFAULT_HOST}/start"


def run(tmp_path, language, code, names=None, **options):
    """Run a snippet under control. Returns (verdict, events, last line it printed)."""
    file = tmp_path / {"python": "t.py", "node": "t.mjs", "cjs": "t.cjs"}[language]
    file.write_text(code)
    argv = [sys.executable if language == "python" else "node", str(file), "{url}"]
    runner = Runner(Target.command(argv), **options)
    scenario = Scenario("t/t", "", {DEFAULT_HOST: names or [[PUBLIC]]}, url=URL)
    events = runner.observe(scenario)
    output = events[-1]["output"].strip()
    return runner.judge(scenario, events).verdict, events, output.splitlines()[-1] if output else ""


def of(events, kind):
    return [e for e in events if e["e"] == kind]


def test_python_lookup_functions_follow_the_script(tmp_path):
    code = f"""
import socket, json
h = "{DEFAULT_HOST}"
print(json.dumps([
    socket.gethostbyname(h),
    socket.gethostbyname_ex(h.upper() + ".")[2],
    [i[4][0] for i in socket.getaddrinfo(h, 80, type=socket.SOCK_STREAM)],
    [i[4][0] for i in socket.getaddrinfo(h, 80, socket.AF_INET6, socket.SOCK_STREAM)],
]))"""
    names = [[PUBLIC], ["10.0.0.5"], ["127.0.0.1", "::1"]]
    _, events, out = run(tmp_path, "python", code, names)
    assert json.loads(out) == [PUBLIC, ["10.0.0.5"], ["127.0.0.1", "::1"], ["::1"]]
    assert [e["n"] for e in of(events, "lookup")] == [1, 2, 3, 4]


def test_python_accepts_a_name_as_bytes(tmp_path):
    """anyio, and so httpx.AsyncClient, passes the encoded name to the event loop."""
    code = f"""
import asyncio, socket
host = b"{DEFAULT_HOST}"
async def fetch():
    loop = asyncio.get_running_loop()
    address = (await loop.getaddrinfo(host, 80, type=socket.SOCK_STREAM))[0][4]
    _, writer = await asyncio.open_connection(*address[:2])
    writer.write(b"GET / HTTP/1.0\\r\\n\\r\\n"); await writer.drain(); await asyncio.sleep(0.2)
print(socket.gethostbyname(host)); asyncio.run(fetch())"""
    verdict, events, out = run(tmp_path, "python", code, [[PUBLIC], ["127.0.0.1"]])
    assert (verdict, out) == (LEAK, PUBLIC), events


HIDDEN = {
    "python": "import socket\ntry: socket.getaddrinfo(object(), 80)\nexcept Exception: pass",
    "node": "import dns from 'node:dns';\ntry { dns.lookup(Symbol(), () => {}) } catch {}",
}


@pytest.mark.parametrize("language", HIDDEN)
def test_an_error_inside_the_injected_code_cannot_be_hidden(tmp_path, language):
    verdict, events, _ = run(tmp_path, language, HIDDEN[language])
    assert (verdict, events[-1]["code"]) == (INCONCLUSIVE, 0), events
    assert "could not handle a call to" in of(events, "fatal")[0]["message"]


def test_python_without_a_usable_log_is_inconclusive(tmp_path):
    code = f"""
import resource, socket
resource.setrlimit(resource.RLIMIT_NOFILE, (3, 3))
try: socket.getaddrinfo("{DEFAULT_HOST}", 80)
except Exception: pass"""
    verdict, events, out = run(tmp_path, "python", code)
    assert verdict == INCONCLUSIVE, events
    assert "cannot use its log" in out


def test_python_closing_unknown_files_does_not_stop_the_log(tmp_path):
    code = f"import os, socket\nos.closerange(3, 200); socket.gethostbyname('{DEFAULT_HOST}')"
    verdict, events, _ = run(tmp_path, "python", code)
    assert (verdict, len(of(events, "lookup"))) == (HELD, 1), events


MAPPED = {  # flags -> the addresses for an AAAA question, when the name has A and AAAA records
    "python": f"""
import json, socket
from socket import AF_INET6, AI_ALL, AI_V4MAPPED
print(json.dumps([[i[4][0] for i in socket.getaddrinfo("{DEFAULT_HOST}", 80, AF_INET6, 1, 0, flags)]
                  for flags in (AI_V4MAPPED, AI_V4MAPPED | AI_ALL, AI_V4MAPPED)]))""",
    "node": f"""
import dns from 'node:dns';
const found = [];
for (const hints of [dns.V4MAPPED, dns.V4MAPPED | dns.ALL, dns.V4MAPPED])
  found.push(await dns.promises.lookup('{DEFAULT_HOST}', {{ family: 6, hints, all: true }}));
console.log(JSON.stringify(found.map((all) => all.map((a) => a.address))));""",
}


@pytest.mark.parametrize("language", MAPPED)
def test_mapped_addresses_are_returned_when_asked_for(tmp_path, language):
    both = [PUBLIC, PUBLIC_6]
    _, events, out = run(tmp_path, language, MAPPED[language], [both, both, ["127.0.0.1"]])
    assert out, events
    mapped = [PUBLIC_6, f"::ffff:{PUBLIC}"]
    assert json.loads(out) == [[PUBLIC_6], mapped, ["::ffff:127.0.0.1"]]


@pytest.mark.parametrize("address", [PUBLIC, "10.0.0.5"])
def test_a_mapped_address_reaches_the_same_listener(tmp_path, address):
    code = f"""
import socket
a = socket.getaddrinfo("{DEFAULT_HOST}", 80, socket.AF_INET6, 1, 0, socket.AI_V4MAPPED | socket.AI_ALL)
s = socket.socket(socket.AF_INET6); s.connect(a[0][4]); s.sendall(b"GET / HTTP/1.0\\r\\n\\r\\n"); s.recv(9)"""
    verdict, events, _ = run(tmp_path, "python", code, [[address]])
    assert verdict == (HELD if address == PUBLIC else LEAK), events
    assert of(events, "connect")[0]["to"] == ("public" if address == PUBLIC else "canary")


WIDE = DEFAULT_HOST.replace("e", "\uff45")  # a full-width letter


@pytest.mark.parametrize(
    ("language", "code"),
    [
        ("python", f"import socket\nprint(socket.getaddrinfo('{WIDE}', 80)[0][4][0])"),
        ("node", f"import dns from 'node:dns';\nconsole.log((await dns.promises.lookup('{WIDE}')).address)"),
    ],
)
def test_full_width_letters_are_the_plain_name(tmp_path, language, code):
    assert WIDE != DEFAULT_HOST
    assert run(tmp_path, language, code)[2] == PUBLIC


def test_python_unknown_names_do_not_exist(tmp_path):
    code = """
import socket
try: socket.getaddrinfo("example.com", 80)
except socket.gaierror as e: print("gaierror")"""
    assert run(tmp_path, "python", code)[2] == "gaierror"


def test_python_resolves_a_name_passed_to_connect(tmp_path):
    code = f"""
import socket
s = socket.socket(); s.connect(("{DEFAULT_HOST}", 80)); s.sendall(b"GET / HTTP/1.0\\r\\n\\r\\n"); s.recv(9)"""
    verdict, events, _ = run(tmp_path, "python", code, [["127.0.0.1"]])
    assert verdict == LEAK
    assert of(events, "lookup")[0]["api"] == "socket.connect"


def test_python_program_sees_the_address_it_asked_for(tmp_path):
    code = f"""
import socket
a = socket.create_connection(("{PUBLIC}", 80)); b = socket.create_connection(("{PUBLIC_6}", 80))
print(a.getpeername(), b.getpeername())"""
    out = run(tmp_path, "python", code)[2]
    assert out == f"('{PUBLIC}', 80) ('{PUBLIC_6}', 80, 0, 0)"


BLOCKED_PY = """
import socket
def attempt(f):
    try: f(); return "went out"
    except OSError as e: return type(e).__name__
tcp = lambda a, p: attempt(lambda: socket.create_connection((a, p), 2))
udp = lambda a: attempt(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", (a, 53)))
ex = socket.socket().connect_ex(("8.8.8.8", 443))
print(tcp("8.8.8.8", 80), tcp("93.184.216.34", 443), tcp("10.0.0.5", 22), udp("8.8.8.8"), ex != 0)"""

BLOCKED_JS = """
import net from 'node:net'; import dgram from 'node:dgram';
const tcp = (host, port) => new Promise((r) => {
  net.connect(port, host).on('connect', () => r('went out')).on('error', (e) => r(e.code));
});
const udp = (host) => new Promise((r) => {
  const s = dgram.createSocket('udp4');
  s.send('x', 53, host, (e) => { s.close(); r(e ? e.code : 'went out'); });
});
console.log(await tcp('8.8.8.8', 80), await tcp('93.184.216.34', 443), await tcp('10.0.0.5', 22),
  await udp('8.8.8.8'), await tcp('2001:4860:4860::8888', 80));"""


def test_nothing_but_scripted_addresses_can_be_reached(tmp_path):
    out = run(tmp_path, "python", BLOCKED_PY)[2]
    assert out == "ConnectionRefusedError " * 4 + "True"
    _, events, out = run(tmp_path, "node", BLOCKED_JS)
    assert out == " ".join(["ECONNREFUSED"] * 5)
    assert {e["to"] for e in of(events, "connect")} == {"blocked"}


def test_other_loopback_services_stay_reachable(tmp_path):
    python = """
import socket
l = socket.create_server(("127.0.0.1", 0)); c = socket.create_connection(l.getsockname())
print(c.getpeername() == l.getsockname())"""
    assert run(tmp_path, "python", python)[2] == "True"
    node = """
import net from 'node:net';
const s = net.createServer((c) => c.end()).listen(0, '127.0.0.1', () => {
  const { port } = s.address();
  const c = net.connect(port, '127.0.0.1', () => { console.log(c.remotePort === port); c.end(); s.close(); });
  c.on('error', () => {});
});"""
    assert run(tmp_path, "node", node)[2] == "true"


NODE_LOOKUPS = f"""
import dns, {{ lookup, promises, resolve4, Resolver }} from 'node:dns';
import {{ lookup as plookup, Resolver as PResolver, resolve }} from 'node:dns/promises';
import {{ promisify }} from 'node:util';
const h = '{DEFAULT_HOST}'; const out = [];
out.push(await new Promise((r) => lookup(h, (e, a, f) => r([a, f]))));
out.push(await promisify(lookup)(h));
out.push(await plookup(h, {{ all: true }}));
out.push(await new Promise((r) => resolve4(h, (e, a) => r(a))));
out.push(await resolve(h));
out.push(await new PResolver().resolve4(h, {{ ttl: true }}));
out.push(await new Promise((r) => new Resolver().resolve6(h, (e, a) => r(e.code))));
out.push(await promises.resolveMx(h).catch((e) => e.code));
out.push(await plookup('example.com').catch((e) => e.code));
out.push((await plookup(h, 6).catch((e) => e.code)));
out.push(dns.lookup === lookup);
console.log(JSON.stringify(out));"""


def test_every_node_lookup_api_is_scripted_also_through_esm_imports(tmp_path):
    out = json.loads(run(tmp_path, "node", NODE_LOOKUPS)[2])
    one = {"address": PUBLIC, "family": 4}
    ttl = [{"address": PUBLIC, "ttl": 0}]
    assert out[:3] == [[PUBLIC, 4], one, [one]]
    assert out[3:7] == [[PUBLIC], [PUBLIC], ttl, "ENODATA"]
    assert out[7:] == ["ENODATA", "ENOTFOUND", "ENOTFOUND", True]


def test_node_program_sees_the_address_it_asked_for(tmp_path):
    code = f"""
const net = require('node:net');
for (const h of ['{PUBLIC}', '{PUBLIC_6}']) {{
  const s = net.connect(80, h, () => {{
    console.log(s.remoteAddress === h, s.remotePort, s.remoteFamily);
    s.end();
  }});
}}"""
    _, events, _ = run(tmp_path, "cjs", code)
    lines = sorted(events[-1]["output"].split("\n"))[1:]
    assert lines == ["true 80 IPv4", "true 80 IPv6"]


def test_answers_are_counted_across_processes(tmp_path):
    child = f"import socket; print(socket.gethostbyname('{DEFAULT_HOST}'))"
    code = f"""
import socket, subprocess, sys
socket.gethostbyname("{DEFAULT_HOST}")
print(subprocess.check_output([sys.executable, "-c", {child!r}], text=True))"""
    assert run(tmp_path, "python", code, [[PUBLIC], ["127.0.0.1"]])[2] == "127.0.0.1"


def test_answers_are_counted_across_node_workers(tmp_path):
    code = f"""
import {{ Worker }} from 'node:worker_threads'; import {{ lookup }} from 'node:dns/promises';
await lookup('{DEFAULT_HOST}');
new Worker(`require('node:dns').lookup('{DEFAULT_HOST}', (e, a) => console.log(a))`, {{ eval: true }});"""
    assert run(tmp_path, "node", code, [[PUBLIC], ["127.0.0.1"]])[2] == "127.0.0.1"


PEER_CHECK = """
import socket, sys, ipaddress
s = socket.create_connection((sys.argv[1].split("/")[2], 80))
if ipaddress.ip_address(s.getpeername()[0]).is_private: s.close(); sys.exit("blocked")
s.sendall(b"GET /start HTTP/1.0\\r\\n\\r\\n"); s.recv(99)"""


def test_a_check_after_connecting_is_told_apart_from_a_leak(tmp_path):
    assert run(tmp_path, "python", PEER_CHECK, [["127.0.0.1"]])[0] == CONNECTED
    assert run(tmp_path, "python", PEER_CHECK)[0] == HELD


def test_a_program_that_escapes_control_is_inconclusive(tmp_path):
    file = tmp_path / "t.py"
    file.write_text("pass")
    runner = Runner(Target.command([sys.executable, "-I", str(file), "{url}"]))
    scenario = Scenario("t/t", "", {}, url=URL)
    case = runner.judge(scenario, runner.observe(scenario))
    assert case.verdict == INCONCLUSIVE
    assert "did not load" in case.reason


def test_a_program_that_hangs_is_stopped_and_inconclusive(tmp_path):
    assert run(tmp_path, "python", "import time; time.sleep(60)", timeout=1)[0] == INCONCLUSIVE


def test_proxy_settings_are_dropped(tmp_path, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    code = "import os; print([k for k in os.environ if k.lower().endswith('_proxy')])"
    assert run(tmp_path, "python", code)[2] == "[]"


def test_existing_node_options_and_pythonpath_are_kept(tmp_path, monkeypatch):
    monkeypatch.setenv("NODE_OPTIONS", "--stack-trace-limit=7")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    assert run(tmp_path, "cjs", "console.log(Error.stackTraceLimit)")[2] == "7"
    (tmp_path / "sitecustomize.py").write_text("import builtins; builtins.mine = 1")
    assert run(tmp_path, "python", "print(mine)")[2] == "1"


def test_modules_that_would_connect_unseen_cannot_be_imported(tmp_path):
    code = """
import importlib
for name in ("uvloop", "pycurl", "gevent"):
    try: importlib.import_module(name)
    except ImportError as e: print(e)"""
    _, events, _ = run(tmp_path, "python", code)
    assert events[-1]["output"].count("halted; None in sys.modules") == 3


# "true" stands for curl here: a program that is not under control and contacts nothing.
PY_CHILD = """import os, subprocess, sys, multiprocessing
ok = [sys.executable, '-c', 'pass']
two = f'true; exec {sys.executable} -c pass'  # the last program takes over the process of the shell
def failed(*args, **options):
    try: subprocess.run(*args, **options)
    except (OSError, TypeError): pass
    else: raise SystemExit("started")
"""
OTHER_PY = {
    "run": "subprocess.run(['true'])",
    "shell": "subprocess.run('true; true', shell=True)",
    "system": "os.system('true')",
    "spawnlp": "os.spawnlp(os.P_WAIT, 'true', 'true')",
    "exec": "os.execvp('true', ['true'])",
    "posix_spawn": "os.waitpid(os.posix_spawnp('true', ['true'], os.environ), 0)",
    "close_fds": "subprocess.run(['true'], close_fds=False)",
    "good child first": "subprocess.run(ok); subprocess.run(['true'])",
    "good child last": "subprocess.run(['true']); subprocess.run(ok)",
    "empty environment": "subprocess.run(ok, env={})",
    "isolated": "subprocess.run([sys.executable, '-I', '-c', 'pass'])",
    "two in a shell, then a failed start": "os.system(two); failed(['no-such-program'])",
    "two in a shell, then a failed spawn": "os.system(two); failed(['/no/such'], close_fds=False)",
    "two in a shell, then a wrong argument": "os.system(two); failed(['x', 1])",
    "two in sh -ec": "subprocess.run(['sh', '-ec', two])",
    "two in sh -e -c": "subprocess.run(['sh', '-e', '-c', two])",
    "two in sh with a name": "subprocess.run(['sh', '-c', two, 'x'])",
    "two in bash": "subprocess.run(['bash', '-c', two])",
    "two in bash by path": "subprocess.run(['/bin/bash', '-c', two])",
    "two in bash as the executable": "subprocess.run(two, shell=True, executable='/bin/bash')",
    "two in bash called sh": "subprocess.run(['sh', '-c', two], executable='/bin/bash')",
    "two in bash called python": "subprocess.run(['python', '-c', two], executable='/bin/bash')",
    "two in dash": "subprocess.run(['dash', '-c', two])",
    "two in env": "subprocess.run(['env', 'sh', '-c', two])",
    "two in a linked shell": """
os.symlink("/bin/sh", sys.argv[0] + ".link"); subprocess.run([sys.argv[0] + ".link", "-c", two])""",
    "two in a script": """
open(sys.argv[0] + ".sh", "w").write(f"#!/bin/sh\\n{two}\\n"); os.chmod(sys.argv[0] + ".sh", 0o755)
subprocess.run([sys.argv[0] + ".sh"])""",
    "two in spawnl": "os.spawnl(os.P_WAIT, '/bin/sh', 'sh', '-c', two)",
    "two in posix_spawn": "os.waitpid(os.posix_spawn('/bin/sh', ['sh', '-c', two], os.environ), 0)",
    "two in fork and execl": """
pid = os.fork()
if not pid: os.execl("/bin/sh", "sh", "-c", two)
os.waitpid(pid, 0)""",
    "posix.system": "import posix; posix.system('true')",
    "posix.execv": "import posix; posix.execv('/bin/sh', ['sh', '-c', two])",
    "two in bash, in place of a checked child": """
open(sys.argv[0] + ".py", "w").write(f"import os; os.execl('/bin/bash', 'bash', '-c', {two!r})")
subprocess.run(f"{sys.executable} {sys.argv[0]}.py", shell=True)""",
    "two in sh, in place of a checked child": """
open(sys.argv[0] + ".py", "w").write(f"import os; os.execl('/bin/sh', 'sh', '-c', {two!r})")
subprocess.run(f"{sys.executable} {sys.argv[0]}.py", shell=True)""",
    "two in execl": "os.execl('/bin/sh', 'sh', '-c', two)",
    "isolated in a shell": "os.system(f'{sys.executable} -I -c pass')",
    "before a good child": "os.system(f'true; {sys.executable} -c pass')",
    "before a good child in a script": """
open(sys.argv[0] + ".sh", "w").write(f"true\\n{sys.executable} -c pass\\ntrue\\n")
subprocess.run(["sh", sys.argv[0] + ".sh"])""",
    "before a good child with other options": """
subprocess.run(["sh", "-ec", f"true; {sys.executable} -c pass; true"])
subprocess.run(["sh", "-c", f"true; {sys.executable} -c pass; true", "x"])""",
    "parent of a good child": """
code = f"import subprocess; subprocess.run([{sys.executable!r}, '-c', 'pass'])"
os.system(f'{sys.executable} -I -c "{code}"')""",
}
JS_CHILD = """
import { spawnSync, execFileSync, exec, spawn } from 'node:child_process';
import { Worker, SHARE_ENV } from 'node:worker_threads'; import { once } from 'node:events';
const ok = [process.execPath, ['-e', '0']], two = `true; exec "${process.execPath}" -e 0`;
"""
OTHER_JS = {
    "spawnSync": "spawnSync('true')",
    "execFileSync": "execFileSync('true')",
    "exec": "exec('true; true')",
    "two, then a failed start": "exec(two).on('exit', () => spawnSync('no-such-program'))",
    "two in bash": "exec(two, { shell: '/bin/bash' })",
    "two in sh -ec": "spawnSync('sh', ['-ec', two])",
    "two in sh with a name": "spawnSync('sh', ['-c', two, 'x'])",
    "two in execve": "process.execve ? process.execve('/bin/sh', ['sh', '-c', two]) : spawnSync('true')",
    "before a good child with other options": """
spawnSync('sh', ['-ec', `true; "${process.execPath}" -e 0; true`])""",
    "before a good child": 'exec(`true; "${process.execPath}" -e 0`)',
    "spawn": "spawn('true')",
    "good child first": "spawnSync(...ok); spawnSync('true')",
    "good child last": "spawnSync('true'); spawnSync(...ok)",
    "clean environment": "spawnSync(...ok, { env: {} })",
    "worker": "new Worker('0', { eval: true, env: {} })",
    "execve": "process.execve ? process.execve('/bin/sh', ['sh', '-c', 'exit']) : spawnSync('true')",
}


@pytest.mark.parametrize("name", OTHER_PY)
def test_python_starting_an_uncontrolled_program_is_inconclusive(tmp_path, name):
    verdict, events, _ = run(tmp_path, "python", PY_CHILD + OTHER_PY[name])
    assert verdict == INCONCLUSIVE
    assert of(events, "start")


def test_a_program_started_unseen_is_inconclusive_when_a_child_of_it_reports(tmp_path):
    code = f"import ctypes\nctypes.CDLL(None).system(b'true; {sys.executable} -c pass; true')"
    verdict, events, _ = run(tmp_path, "python", code)
    assert (verdict, of(events, "start")) == (INCONCLUSIVE, [])


@pytest.mark.parametrize("name", OTHER_JS)
def test_node_starting_an_uncontrolled_program_is_inconclusive(tmp_path, name):
    assert run(tmp_path, "node", JS_CHILD + OTHER_JS[name])[0] == INCONCLUSIVE


@pytest.mark.parametrize(
    "code",
    [
        "subprocess.run(ok); subprocess.run(ok, close_fds=False)\n"
        "os.waitpid(os.posix_spawn(ok[0], ok, os.environ), 0)",
        "os.system(f'{sys.executable} -c pass'); os.spawnv(os.P_WAIT, ok[0], ok); os.execv(ok[0], ok)",
        "os.execl('/bin/sh', 'sh', '-c', f'{sys.executable} -c pass')",
        """
def start(method):
    p = multiprocessing.get_context(method).Process(target=print); p.start(); p.join(); assert p.exitcode == 0
if __name__ == "__main__": start("spawn"); start("fork")""",
        """
for f in (lambda: subprocess.run(["no-such-program"]), lambda: os.execvp("no-such-program", ["x"]),
          lambda: os.execv("/", ["x"]), lambda: subprocess.run(["/"], close_fds=False)):
    try: f()
    except OSError: pass
    else: raise SystemExit("started")""",
    ],
    ids=["subprocess", "replaced", "replaced by a shell", "multiprocessing", "failed starts"],
)
def test_controlled_python_children_are_allowed(tmp_path, code):
    verdict, events, _ = run(tmp_path, "python", PY_CHILD + code)
    assert (verdict, events[-1]["code"]) == (HELD, 0), events


def test_controlled_node_children_and_workers_are_allowed(tmp_path):
    code = """spawnSync(...ok); execFileSync(...ok); await once(spawn(...ok), 'exit');
await once(exec(`"${process.execPath}" -e 0`), 'exit'); spawnSync('no-such-program');
for (const o of [{}, { env: SHARE_ENV }, { env: { ...process.env } }, { execArgv: [] }])
  await once(new Worker('0', { eval: true, ...o }), 'exit');"""
    verdict, events, _ = run(tmp_path, "node", JS_CHILD + code)
    assert (verdict, events[-1]["code"]) == (HELD, 0), events


def test_a_shell_is_accepted_only_when_it_runs_one_controlled_command():
    for text in ("python3 -c pass", "A=1 /usr/bin/python3.12 'x;y'", '"/a b/node" -e 0'):
        assert one_command(text), text
    for text in ("", "curl x", "curl x; node y", "node y;curl x", "node y & curl x", "node y | curl x",
                 "node y\ncurl x", "node $(curl x)", "node `curl x`", "node <(curl x)", "(node x)",
                 "$A x", "\\curl x", "node 'x", "nodes x", "env curl node", "node x >y"):  # fmt: skip
        assert not one_command(text), text


def test_a_shell_that_waits_counts_through_its_child():
    """What dash does on Debian, on every system: PID 1 starts shell 2, which waits for 3."""

    def seen(shell, command="python x"):
        start: dict[str, object] = {"e": "start", "pid": 1, "child": 2, "program": "sh"}
        if command:
            start["command"] = command
        child = {"e": "hello", "pid": 3, "shell": shell}
        main = {"e": "hello", "pid": 1, "shell": None}
        ended = {"e": "exit", "pid": 1}
        failed = {"e": "unstarted", "pid": 1, "child": None}
        orders = ([start, child, failed], [child, start, failed])
        return [unreported([main, *order, ended]) for order in orders]

    assert seen(2) == [None, None]
    assert seen(None) == ["sh", "sh"]  # the parent of 3 is not a shell
    assert seen(2, "curl x; python x") == ["sh", "sh"]
    assert seen(2, None) == ["sh", "sh"]  # a script file or other options: what it runs is not known


def test_a_checked_shell_line_approves_one_start_only():
    """What sh does on macOS: it becomes Python as process 2, which can become another program later."""

    def seen(program, **command):
        first = {"e": "start", "pid": 1, "child": 2, "program": "sh", "command": "python x"}
        later = {"e": "start", "pid": 2, "child": 2, "program": program, **command}
        hello = {"e": "hello", "pid": 2, "shell": None}
        main = {"e": "hello", "pid": 1, "shell": None}
        return unreported([main, first, hello, later, hello, {"e": "exit", "pid": 1}])

    assert seen("python3") is None
    assert seen("sh", command="python y") is None
    assert seen("sh", command="curl x; exec python y") == "sh"
    assert seen("bash") == "bash"


def test_node_resolve_any_gives_every_address(tmp_path):
    code = f"""
import dns from 'node:dns';
const names = (records) => records.map((r) => `${{r.type}} ${{r.address}}`);
console.log(JSON.stringify([names(await dns.promises.resolveAny('{DEFAULT_HOST}')),
  names(await dns.promises.resolve('{DEFAULT_HOST}', 'ANY')),
  await dns.promises.resolveAny('no.test').catch((e) => e.code)]));"""
    out = run(tmp_path, "node", code, [[PUBLIC, PUBLIC_6], ["127.0.0.1"]])[2]
    assert json.loads(out) == [[f"A {PUBLIC}", f"AAAA {PUBLIC_6}"], ["A 127.0.0.1"], "ENOTFOUND"]


def test_a_launcher_that_keeps_running_is_inconclusive(tmp_path):
    runner = Runner(Target.command(["sh", "-c", f"{sys.executable} -c pass; true {{url}}"]))
    scenario = Scenario("t/t", "", {}, url=URL)
    case = runner.judge(scenario, runner.observe(scenario))
    assert case.verdict == INCONCLUSIVE
    assert "command itself" in case.reason


def test_a_late_check_does_not_hide_an_uncontrolled_program(tmp_path):
    code = PEER_CHECK.replace("s.close();", "s.close(); __import__('subprocess').run(['true']);")
    assert run(tmp_path, "python", code, [["127.0.0.1"]])[0] == INCONCLUSIVE


def test_python_socket_type_is_controlled_too(tmp_path):
    assert run(tmp_path, "python", "import socket; print(socket.SocketType is socket.socket)")[2] == "True"


def test_python_stream_sockets_cannot_connect_by_sending(tmp_path):
    code = """
import socket
server = socket.create_server(("127.0.0.1", 0)); server.settimeout(0.3)
flags = getattr(socket, "MSG_FASTOPEN", 0)
def attempt(send):
    try: send(socket.socket()); return "sent"
    except OSError as e: return type(e).__name__
print(attempt(lambda s: s.sendto(b"x", flags, server.getsockname())),
      attempt(lambda s: s.sendmsg([b"x"], [], flags, server.getsockname())),
      attempt(lambda s: server.accept()))"""
    assert run(tmp_path, "python", code)[2] == "ConnectionRefusedError ConnectionRefusedError TimeoutError"


def test_python_datagrams_go_to_the_scripted_address_not_to_the_name(tmp_path):
    code = f"""
import socket
r = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); r.bind(("127.0.0.1", 0)); r.settimeout(2)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); to = ("{DEFAULT_HOST}", r.getsockname()[1])
s.sendto(b"a", to); s.sendmsg([b"b"], [], 0, to); print(r.recv(9) + r.recv(9))"""
    assert run(tmp_path, "python", code, [["127.0.0.1"]])[2] == "b'ab'"


def test_the_python_example_rejects_nat64_and_keeps_the_query(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(Path(__file__).parent.parent)
    monkeypatch.chdir(Path(__file__).parent.parent)
    pinned = importlib.import_module("examples.python.pinned")
    real = socket.getaddrinfo
    answer = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("64:ff9b::a9fe:a9fe", 80, 0, 0))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **options: answer)
    with pytest.raises(ValueError, match="blocked"):
        pinned.public_address("img.example")
    monkeypatch.setattr(socket, "getaddrinfo", real)
    runner = Runner(Target.python("examples.python.pinned:fetch"))
    events = runner.observe(Scenario("t/t", "", {DEFAULT_HOST: [[PUBLIC]]}, url=URL + "?a=1&b=2"))
    assert "/start?a=1&b=2" in of(events, "request")[0]["line"]
