"""What the injected code does inside real Python and Node processes."""

import json
import sys

from rebindproof.runner import CONNECTED, HELD, INCONCLUSIVE, LEAK, Runner, Target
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
