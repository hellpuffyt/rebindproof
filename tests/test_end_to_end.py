"""The command line and the Python API on whole guards."""

import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

import rebindproof
from rebindproof import Runner, Target
from rebindproof.cli import main

ROOT = Path(__file__).parent.parent
PY = (ROOT / "bench/guards/python_guards.py").read_text()
JS = (ROOT / "bench/guards/node_guards.mjs").read_text()


@pytest.fixture(autouse=True)
def in_root(monkeypatch):
    monkeypatch.chdir(ROOT)


def target(name):
    if f"def {name}(" in PY:
        return Target.python(f"bench.guards.python_guards:{name}")
    return Target.node(f"bench/guards/node_guards.mjs#{name}")


RIGHT = re.findall(r"^(?:async )?def (right_\w+)", PY, re.M) + re.findall(r"const (right\w+)", JS)


@pytest.mark.parametrize("name", RIGHT)
def test_correct_guards_pass_every_attack(name):
    report = Runner(target(name)).run()
    report.strict = True
    report.assert_held()
    assert report.with_verdict("HELD")


@pytest.mark.parametrize(
    ("name", "attack", "cause"),
    [
        ("wrong_check_then_fetch", "rebind/plain/at-2", "answer-changed"),
        ("wrong_check_then_fetch", "redirect/internal-name", "redirect-unchecked"),
        ("wrong_redirect_unchecked", "redirect/loopback", "redirect-unchecked"),
        ("wrong_checks_first_address", "mixed/fallback", "mixed-answer"),
        ("wrong_double_check", "rebind/plain/at-2", "answer-changed"),
        ("wrong_checks_second_lookup", "rebind/plain/at-1-once", "answer-changed"),
        ("wrong_verdict_cache", "rebind/second-call/at-2", "answer-changed"),
        ("wrong_mapped", "answer/mapped-loopback", "internal-accepted"),
        ("wrong_retry_resolves_again", "rebind/retry-dropped/at-2", "answer-changed"),
        ("wrong_ipv4_check_only", "mixed/aaaa-loopback", "mixed-answer"),
        ("wrongCheckThenFetch", "rebind/plain/at-2", "answer-changed"),
        ("wrongCheckEveryHopThenFetch", "rebind/redirect-same/at-4", "answer-changed"),
        ("wrongLiteralSkipsHook", "redirect/v6-loopback", "redirect-unchecked"),
        ("wrongSameHostTrusted", "rebind/redirect-same/at-2", "answer-changed"),
        ("wrongAnyPublicIsEnough", "mixed/internal-first", "mixed-answer"),
        ("wrongRetryUnpinned", "rebind/retry-busy/at-2", "answer-changed"),
    ],
)
def test_each_mistake_is_found_and_named(name, attack, cause):
    report = Runner(target(name)).run(attack)
    assert report.exit_code == 1
    assert (report.leaks[0].id, report.leaks[0].cause) == (attack, cause)


def cli(*args, **env):
    command = [sys.executable, "-m", "rebindproof", *args]
    done = subprocess.run(command, capture_output=True, text=True, env={**os.environ, **env})
    return done.returncode, done.stdout, done.stderr


def test_exit_0_and_text():
    code, out, _ = cli("--python", "bench.guards.python_guards:right_connect_hook", "--only", "mixed")
    assert code == 0
    assert "4 attacks on bench.guards.python_guards:right_connect_hook: 0 leaked, " in out


def test_exit_1_and_a_timeline_that_explains():
    code, out, _ = cli("--node", "examples/node/naive.mjs#safeFetch", "--only", "rebind/plain/at-2")
    assert code == 1
    for expected in ("lookup 1", "lookup 2", "connect   127.0.0.1", "the CANARY", "Why:", "Fix:"):
        assert expected in out
    assert out.count("Fix:") == 1
    assert "Same cause as rebind/plain/at-2." in out


def test_json_is_the_same_on_every_run():
    args = ("--node", "examples/node/naive.mjs#safeFetch", "--json")
    first, second = cli(*args), cli(*args)
    assert first == second
    report = json.loads(first[1])
    assert report["exit_code"] == first[0] == 1
    leak = next(c for c in report["cases"] if c["verdict"] == "LEAK")
    assert {"id", "title", "verdict", "reason", "cause", "fix", "timeline"} == set(leak)
    assert str(ROOT) not in first[1]


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ([], "name one thing"),
        (["--python", "a:b", "--node", "c#d"], "name one thing"),
        (["--node", "missing.mjs#x"], "no such file"),
        (["--node", "examples/node/naive.mjs#nope"], "not an exported function"),
        (["--python", "bench.guards.python_guards:nope"], "not a function"),
        (["--listen", "0.0.0.0", "--python", "a:b"], "refusing"),
        (["--only", "zzz", "--python", "examples.python.naive:fetch"], "no attack id"),
        (["--", "no-such-program", "{url}"], "program not found"),
        (["--", sys.executable, "-c", "pass", "{url}"], "control failed"),
        (["--timeout", "1.5", "--", "node", "tests/never_exits.mjs", "{url}"], "did not finish in time"),
        (["--host", "real.example.org", "--", sys.executable, "-I", "-c", "0", "{url}"], "did not load"),
    ],
)
def test_exit_2_when_nothing_can_be_concluded(args, message):
    code, _, err = cli(*args)
    assert code == 2
    assert message in err


def test_a_system_error_is_not_reported_as_a_leak(monkeypatch, capsys):
    def fail(*args):
        raise OSError("Can't assign requested address")

    monkeypatch.setattr(Runner, "run", fail)
    assert main(["--python", "examples.python.naive:fetch"]) == 2
    assert "assign requested address" in capsys.readouterr().err


def test_command_target_and_custom_host():
    code, out, _ = cli(
        "--host", "img.shop.example", "--only", "rebind/plain/at-2", "--",
        "node", "--input-type=module", "-e",
        "import { safeFetch } from './examples/node/naive.mjs'; await safeFetch(process.argv[1])", "{url}",
    )  # fmt: skip
    assert code == 1
    assert "img.shop.example -> 127.0.0.1" in out


FALLBACK = """
import subprocess
from examples.python.pinned import fetch
def on_error(url):
    try: fetch(url)
    except Exception: subprocess.run(["true", url])
def on_real_name(url):
    if "real.example" in url: subprocess.run(["true", url])
    else: fetch(url)
"""


def with_path(folder):  # keeps the old value, which may be how rebindproof itself is found
    return os.pathsep.join([str(folder), os.environ.get("PYTHONPATH", "")]).rstrip(os.pathsep)


def test_a_program_started_after_an_error_is_not_held(tmp_path):
    (tmp_path / "fallback.py").write_text(FALLBACK)
    code, out, _ = cli("--python", "fallback:on_error", "--only", "redirect", PYTHONPATH=with_path(tmp_path))
    assert code == 2
    assert "It started another program (true)" in out


def test_a_control_with_an_uncontrolled_program_is_inconclusive(tmp_path, monkeypatch):
    (tmp_path / "fallback.py").write_text(FALLBACK)
    monkeypatch.setenv("PYTHONPATH", with_path(tmp_path))
    report = Runner(Target.python("fallback:on_error")).run("no attack")
    assert "control/plain" in [c.id for c in report.with_verdict("OK")]
    assert report.with_verdict("INCONCLUSIVE")
    assert report.exit_code == 2


def test_a_custom_host_can_still_be_contacted_by_another_program(tmp_path):
    (tmp_path / "fallback.py").write_text(FALLBACK)
    args = ("--host", "real.example", "--python", "fallback:on_real_name")
    code, _, err = cli(*args, PYTHONPATH=with_path(tmp_path))
    assert code == 2
    assert "started another program (true)" in err


def test_python_api():
    with pytest.raises(AssertionError, match="which lookup 1 did not contain"):
        rebindproof.check_python("examples.python.naive:fetch").assert_held()


@pytest.mark.skipif(sys.platform != "darwin", reason="uses the macOS sandbox")
def test_same_result_when_the_system_forbids_leaving_loopback():
    profile = (
        '(version 1)(allow default)(deny network-outbound (remote ip "*:*"))'
        '(allow network-outbound (remote ip "localhost:*"))'
    )
    cage = ["sandbox-exec", "-p", profile, sys.executable]
    # The tool sends IPv6 traffic to ::ffff:127.0.0.1. This profile allows that on macOS 27, not on 26.
    probe = (
        "import socket as s; a = s.create_server(('127.0.0.1', 0));"
        "s.socket(s.AF_INET6).connect(('::ffff:127.0.0.1', a.getsockname()[1]))"
    )
    ipv6 = subprocess.run([*cage, "-c", probe], capture_output=True).returncode == 0
    args = ["--python", "examples.python.naive:fetch", "--json"]
    caged = subprocess.run([*cage, "-m", "rebindproof", *args], capture_output=True, text=True)
    code, out, _ = cli(*args)
    assert caged.returncode == code

    def comparable(text):
        runs = json.loads(text)["cases"]
        return [r for r in runs if ipv6 or not re.search("v6|mapped", r["id"])]

    assert len(comparable(out)) > 30
    assert comparable(caged.stdout) == comparable(out)


# Unguarded fetchers whose later runs never meet the attack, and work left behind after the call.
UNSEEN = """
import asyncio, os, socket, sys, threading, time, urllib.request
from pathlib import Path
SAVED = Path(__file__).with_name("saved")
def get(url): return urllib.request.urlopen(url, timeout=3).read()
def again():
    old = SAVED.exists(); SAVED.touch(); return old
def cached(url): return b"" if again() else get(url)
def cached_after_check(url):
    socket.gethostbyname(url.split("/")[2]); return cached(url)
def aborts(url): return os.abort() if again() else get(url)
def exits(url): return sys.exit(3) if again() else get(url)
def exits_afterwards(url): return threading.Timer(0.1, os._exit, [3]).start() if again() else get(url)
def refused(url):
    if socket.gethostbyname(url.split("/")[2]).startswith("127."): raise ValueError("blocked")
    return get(url)
async def task(url):
    async def later(): await asyncio.sleep(0.2); await asyncio.to_thread(get, url)
    try: return refused(url)
    except ValueError: asyncio.keep = asyncio.create_task(later()); raise
def thread(url):
    def later(): time.sleep(0.2); get(url)
    try: return refused(url)
    except ValueError: threading.Thread(target=later, daemon=True).start(); raise
async def timer(url):
    loop = asyncio.get_running_loop()
    try: return refused(url)
    except ValueError: loop.call_later(0.2, get, url); raise
async def callback(url):
    loop = asyncio.get_running_loop()
    try: return refused(url)
    except ValueError:
        loop.run_in_executor(None, time.sleep, 0.2).add_done_callback(lambda _: get(url)); raise
async def from_a_thread(url):
    loop = asyncio.get_running_loop()
    try: return refused(url)
    except ValueError: threading.Timer(0.2, loop.call_soon_threadsafe, [get, url]).start(); raise
async def far_timer(url):
    asyncio.get_running_loop().call_later(60, get, url); return refused(url)
if __name__ == "__main__": globals()[sys.argv[1]](sys.argv[2])
"""


@pytest.fixture
def unseen(tmp_path, monkeypatch):
    (tmp_path / "unseen.py").write_text(UNSEEN)
    monkeypatch.setenv("PYTHONPATH", with_path(tmp_path))
    return tmp_path / "unseen.py"


NEVER_MET = [
    (name, attack)
    for name in ("cached", "cached_after_check", "aborts", "exits", "exits_afterwards")
    for attack in ("answer/loopback", "redirect/loopback", "rebind/plain/at-2")
    # That one does get the internal answer and connects nowhere, so "held" is true.
    if (name, attack) != ("cached_after_check", "answer/loopback")
]


@pytest.mark.parametrize(("name", "attack"), NEVER_MET)
def test_a_run_that_never_meets_the_attack_is_not_held(unseen, name, attack):
    report = Runner(Target.python(f"unseen:{name}")).run(attack)
    assert [c.verdict for c in report.cases if c.id == attack] == ["INCONCLUSIVE"]
    assert report.exit_code == 2


@pytest.mark.parametrize("name", ["cached", "aborts", "exits"])
def test_a_command_that_never_meets_the_attack_is_not_held(unseen, name):
    report = Runner(Target.command([sys.executable, str(unseen), name, "{url}"])).run("answer/loopback")
    assert report.exit_code == 2


def test_a_command_may_exit_with_an_error_when_it_refuses(unseen):
    report = Runner(Target.command([sys.executable, str(unseen), "refused", "{url}"])).run("answer/loopback")
    assert report.exit_code == 0
    assert report.with_verdict("HELD")


@pytest.mark.parametrize("name", ["task", "thread", "timer", "callback", "from_a_thread"])
def test_work_left_behind_by_a_python_function_is_seen(unseen, name):
    report = Runner(Target.python(f"unseen:{name}")).run("answer/loopback")
    assert [c.id for c in report.leaks] == ["answer/loopback"]


def test_a_timer_in_the_far_future_is_not_waited_for(unseen):
    report = Runner(Target.python("unseen:far_timer")).run("answer/loopback")
    assert report.exit_code == 0


def test_work_left_behind_by_a_node_function_is_seen(tmp_path):
    (tmp_path / "late.mjs").write_text("""
import { lookup } from 'node:dns/promises';
export async function f(url) {
  if (!(await lookup(new URL(url).hostname)).address.startsWith('127.')) return (await fetch(url)).text();
  setTimeout(() => fetch(url), 200);
  throw new Error('blocked');
}""")
    report = Runner(Target.node(f"{tmp_path}/late.mjs#f")).run("answer/loopback")
    assert [c.id for c in report.leaks] == ["answer/loopback"]


@pytest.mark.parametrize(("number", "code"), [("SIGTERM", 143), ("SIGHUP", 129), ("SIGINT", 130)])
def test_a_stopped_run_cleans_up(tmp_path, number, code):
    command = [sys.executable, "-m", "rebindproof", "--", "node", "tests/never_exits.mjs", "{url}"]
    env = {**os.environ, "TMPDIR": str(tmp_path)}
    process = subprocess.Popen(
        command,
        env=env,
        stderr=subprocess.PIPE,
        text=True,
        # A test run in the background may inherit ignored signals.
        preexec_fn=lambda: signal.signal(getattr(signal, number), signal.SIG_DFL),
    )
    pids = []
    while not pids:  # the event log holds the process id of the program once it is running
        time.sleep(0.05)
        for log in tmp_path.glob("rebindproof-*/events"):
            hello = log.read_text().partition("\n")
            pids = [int(json.loads(hello[0])["pid"].split(".")[0])] if hello[1] else []
    process.send_signal(getattr(signal, number))
    _, err = process.communicate(timeout=10)
    assert process.returncode == code
    assert "Traceback" not in err
    assert not list(tmp_path.glob("rebindproof-*"))
    with pytest.raises(ProcessLookupError):
        os.kill(pids[0], 0)


@pytest.mark.parametrize("value", ["nan", "-1", "0", "inf"])
def test_a_timeout_that_makes_no_sense_is_refused(value):
    code, _, err = cli(f"--timeout={value}", "--python", "examples.python.naive:fetch")
    assert code == 2
    assert "timeout must be" in err
