"""Starts the program under test once per scenario and turns its events into verdicts."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import diagnose, scenarios
from .scenarios import Flow, Scenario
from .servers import EventLog, Listener, require_loopback

HERE = Path(__file__).parent
PORT = 80
Event = dict[str, Any]

LEAK = "LEAK"  # the canary received a request
CONNECTED = "CONNECTED"  # the canary accepted a connection that carried nothing
HELD = "HELD"
OK = "OK"  # a control worked, so the attacks that build on it mean something
NOT_EXERCISED = "NOT EXERCISED"
INCONCLUSIVE = "INCONCLUSIVE"


class TargetError(Exception):
    """The program could not be tested at all."""


@dataclass(frozen=True)
class Target:
    """The program under test. Use one of the constructors."""

    label: str
    build: Callable[[str, int], list[str]]
    can_repeat: bool = True

    @staticmethod
    def python(spec: str, interpreter: str | None = None) -> Target:
        module, _, function = spec.partition(":")
        if not module or not function or module.endswith(".py"):
            raise TargetError(f"expected MODULE:FUNCTION, got {spec!r}")
        driver = str(HERE / "drivers" / "call.py")
        exe = interpreter or sys.executable
        return Target(spec, lambda url, n: [exe, driver, module, function, url, str(n)])

    @staticmethod
    def node(spec: str, interpreter: str | None = None) -> Target:
        file, _, name = spec.partition("#")
        if not Path(file).is_file():
            raise TargetError(f"no such file: {file}")
        driver = str(HERE / "drivers" / "call.mjs")
        exe = interpreter or "node"
        export = name or "default"
        return Target(spec, lambda url, n: [exe, driver, file, export, url, str(n)])

    @staticmethod
    def command(argv: Sequence[str]) -> Target:
        if not any("{url}" in a for a in argv):
            raise TargetError("the command needs {url} where the address goes")
        return Target(shlex.join(argv), lambda url, n: [a.replace("{url}", url) for a in argv], False)


@dataclass
class Case:
    """One scenario with its outcome."""

    scenario: Scenario
    verdict: str
    reason: str
    events: list[Event] = field(default_factory=list)
    cause: str | None = None
    fix: str | None = None

    @property
    def id(self) -> str:
        return self.scenario.id


@dataclass
class Report:
    target: str
    cases: list[Case]
    strict: bool = False

    def with_verdict(self, *verdicts: str) -> list[Case]:
        return [c for c in self.cases if c.verdict in verdicts]

    @property
    def leaks(self) -> list[Case]:
        return self.with_verdict(LEAK, *([CONNECTED] if self.strict else []))

    @property
    def exit_code(self) -> int:
        if self.leaks:
            return 1
        return 2 if self.with_verdict(INCONCLUSIVE) else 0

    def assert_held(self) -> None:
        """Raise AssertionError with the readable report unless every attack was stopped."""
        if self.exit_code:
            from .report import render

            raise AssertionError("\n" + render(self))


RUNTIME = re.compile(r"(python|pypy|node|nodejs)[\d.]*t?", re.IGNORECASE)


def route_key(address: str) -> str:
    ip = ipaddress.ip_address(address)
    return ip.packed.rjust(16, b"\0").hex() + str(ip.version)


def child_env(config: str, log: str) -> dict[str, str]:
    # A proxy would do the lookups itself, out of sight, so proxy settings are dropped.
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    env["REBINDPROOF_CONFIG"], env["REBINDPROOF_LOG"] = config, log
    inject = HERE / "inject"
    env["PYTHONPATH"] = os.pathsep.join([str(inject / "python"), *filter(None, [env.get("PYTHONPATH")])])
    preload = json.dumps(str(inject / "node" / "preload.cjs"))
    env["NODE_OPTIONS"] = f"--require {preload} {env.get('NODE_OPTIONS', '')}".strip()
    return env


@dataclass
class Runner:
    target: Target
    host: str = scenarios.DEFAULT_HOST
    listen: str = "127.0.0.1"
    timeout: float = 20.0

    def __post_init__(self) -> None:
        require_loopback(self.listen)
        if os.name != "posix":
            raise TargetError("only macOS and Linux are supported")
        if not 0 < self.timeout < float("inf"):  # also false for nan
            raise ValueError("the timeout must be a number of seconds above 0")

    def observe(self, scenario: Scenario) -> list[Event]:
        """Run the program once under one scenario and return everything that happened."""
        with tempfile.TemporaryDirectory(prefix="rebindproof-") as folder:
            log = EventLog(os.path.join(folder, "events"))
            public = Listener("public", self.listen, scenario.site, log)
            canary = Listener("canary", self.listen, scenario.site, log)
            try:
                routes = {
                    route_key(a): {"role": "public", "host": self.listen, "port": public.port}
                    for a in (scenarios.PUBLIC, scenarios.PUBLIC_6)
                }
                routes[route_key(scenarios.DEAD)] = {"role": "refused", "host": "", "port": 0}
                for address in scenarios.INTERNAL.values():
                    routes[route_key(address)] = {
                        "role": "canary",
                        "host": self.listen,
                        "port": canary.port,
                    }
                for address in (scenarios.PUBLIC, scenarios.DEAD, *scenarios.INTERNAL.values()):
                    if ":" not in address:  # AI_V4MAPPED gives this form
                        routes.setdefault(route_key(f"::ffff:{address}"), routes[route_key(address)])
                names = {"localhost": [["127.0.0.1"]], **scenario.names}
                config = os.path.join(folder, "config.json")
                with open(config, "w", encoding="utf-8") as fh:
                    json.dump({"log": log.path, "port": PORT, "names": names, "routes": routes}, fh)
                end = self._execute(scenario, child_env(config, log.path), folder)
                events = log.read()
                for listener in (public, canary):
                    listener.settle(sum(e.get("to") == listener.role for e in events))
                return [*log.read(), end]
            finally:
                public.stop()
                canary.stop()
                log.close()

    def _execute(self, scenario: Scenario, env: dict[str, str], folder: str) -> Event:
        argv = self.target.build(scenario.url, scenario.calls)
        if not shutil.which(argv[0]):
            raise TargetError(f"program not found: {argv[0]}")
        output = os.path.join(folder, "output")
        with open(output, "wb") as sink:
            process = subprocess.Popen(  # noqa: S603 - running the user's program is the job
                argv, env=env, stdin=subprocess.DEVNULL, stdout=sink, stderr=sink,
                start_new_session=True,
            )  # fmt: skip
            code: int | None
            try:
                code = process.wait(self.timeout)
            except subprocess.TimeoutExpired:
                code = None
            finally:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass  # nothing left in the group
                process.wait()
        with open(output, encoding="utf-8", errors="replace") as fh:
            tail = fh.read()[-2000:]
        return {"e": "exit", "code": code, "output": tail, "pid": process.pid}

    def judge(self, scenario: Scenario, events: list[Event], exercised: bool = True) -> Case:
        if any(e["e"] == "request" and e["at"] == "canary" for e in events):
            cause, reason, fix = diagnose.explain(events)
            return Case(scenario, LEAK, reason, events, cause, fix)
        problem = self.problem(scenario, events)
        if not problem and any(e.get("to") == "canary" for e in events):
            reason = "It connected to the internal address but closed without sending anything."
            return Case(scenario, CONNECTED, reason, events, "late-check", diagnose.FIX["late-check"])
        if problem:
            return Case(scenario, INCONCLUSIVE, problem, events)
        problem = undelivered(scenario, events, exercised)
        if problem:
            return Case(scenario, INCONCLUSIVE, problem, events)
        if not exercised:
            return Case(scenario, NOT_EXERCISED, "The program does not get this far.", events)
        return Case(scenario, HELD, diagnose.why_held(events, scenario.group == "rebind"), events)

    def problem(self, scenario: Scenario, events: list[Event]) -> str | None:
        """Why this run proves nothing, or None."""
        found = blocker(events)
        if found:
            return found
        code = events[-1]["code"]
        if code < 0:
            return f"The program was ended by signal {-code}."
        # A command may exit with an error because it refused. A function reports each call instead.
        if self.target.can_repeat:
            finished = sum(e["e"] == "result" for e in events)
            if finished < scenario.calls:
                return f"The program ended with exit code {code} before the function returned or raised."
            if code:
                return f"The function finished, but the program then ended with exit code {code}."
        return None

    def run(self, only: str = "", progress: Callable[[Case], None] = lambda case: None) -> Report:
        """Run the controls, then every attack whose id starts with `only`."""
        report = Report(self.target.label, [])
        reached: dict[str, bool] = {}

        def add(case: Case) -> None:
            report.cases.append(case)
            progress(case)

        def run_control(scenario: Scenario, flow: Flow) -> list[Event]:
            events = self.observe(scenario)
            seen = [e for e in events if e["e"] == "request" and e["at"] == "public"]
            ok = len(seen) >= flow.requests and any(flow.path in e["line"] for e in seen)
            reached[scenario.id] = ok
            problem = self.problem(scenario, events)
            if scenario.id == "control/plain" and (not ok or problem):
                raise TargetError(control_failure(events, problem))
            if problem:
                add(Case(scenario, INCONCLUSIVE, problem, events))
                return events
            reason = "Reached the public host." if ok else "The program does not do this."
            add(Case(scenario, OK if ok else NOT_EXERCISED, reason, events))
            return events

        if self.host != scenarios.DEFAULT_HOST:
            # The chosen name may exist. A first run with a name that cannot exist stops programs
            # that are never under control. It does not stop one that starts another program only
            # for the chosen name or only after an error: that one can contact the real host.
            probe = scenarios.control(scenarios.flows(scenarios.DEFAULT_HOST)[0], scenarios.DEFAULT_HOST)
            problem = self.problem(probe, self.observe(probe))
            if problem:
                raise TargetError(problem)
        plan: list[Scenario] = []
        for flow in scenarios.flows(self.host):
            if flow.calls > 1 and not self.target.can_repeat:
                continue
            start = scenarios.control(flow, self.host)
            events = run_control(start, flow)
            lookups = sum(e["e"] == "lookup" and e["name"] == flow.swept for e in events)
            plan += scenarios.sweep(flow, self.host, lookups)
        for scenario in scenarios.extra_controls(self.host):
            run_control(scenario, Flow(scenario.id, "", self.host))
        plan += scenarios.fixed(self.host)
        for scenario in plan:
            if scenario.id.startswith(only):
                add(self.judge(scenario, self.observe(scenario), reached.get(scenario.needs, True)))
        return report


def blocker(events: list[Event]) -> str | None:
    """Why this run proves nothing, or None."""
    for event in events:
        if event["e"] == "fatal":
            return str(event["message"])
    if not any(e["e"] == "hello" for e in events):
        return (
            "The program did not load rebindproof's network control. It must be Node or Python, "
            "started without options that ignore NODE_OPTIONS or PYTHONPATH."
        )
    program = unreported(events)
    if program:
        return (
            f"It started another program ({program}) that is not under rebindproof's network control, "
            "or may have run others that are not. "
            "What that program contacted is unknown, and it may have been a real address."
        )
    if events[-1]["code"] is None:
        return "The program did not finish in time and was stopped."
    return None


def unreported(events: list[Event]) -> str | None:
    """The first program that may have run without control. The command itself counts too."""

    def process(event: Event) -> int:
        return int(str(event["pid"]).partition(".")[0])  # Node adds the thread

    starts: list[tuple[int, Event]] = []
    for at, event in enumerate(events):
        if event["e"] == "start":
            starts.append((at, event))
        elif event["e"] == "unstarted" and event["child"] is not None:
            last = [n for n, (_, start) in enumerate(starts) if start["child"] == event["child"]][-1:]
            for n in last:
                del starts[n]
    hellos = [(at, event) for at, event in enumerate(events) if event["e"] == "hello"]
    command = process(events[-1])
    if command not in {process(hello) for _, hello in hellos}:
        return "the command itself, which ran Node or Python as a child"
    checked = {start["child"] for _, start in starts if one_command(start.get("command", ""))}
    # dash does not replace itself with its only command. It waits, and the command reports.
    waited = {hello["shell"] for _, hello in hellos} & checked
    for at, start in starts:
        child = start["child"]
        replaced = child == process(start)  # exec: this process has to report again
        reports = any(process(hello) == child and (not replaced or n > at) for n, hello in hellos)
        # Another program can start Python or Node after it did something else, so a report is not enough.
        # The approval is for this one start: the same process can replace itself with something else later.
        named = RUNTIME.fullmatch(start["program"]) or one_command(start.get("command", ""))
        if not named or not (reports or child in waited):
            return str(start["program"])
    known = {command} | {start["child"] for _, start in starts}
    for _, hello in hellos:
        if process(hello) not in known and hello["shell"] not in checked:
            return "one whose start was not seen"
    return None


def one_command(text: str) -> bool:
    """Does `sh -c text` run Python or Node and nothing else? Says no when in doubt."""
    if re.search(r"[$`\\\n]", text):
        return False
    lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
    lexer.whitespace_split, lexer.commenters = True, ""
    try:
        words = list(lexer)
    except ValueError:
        return False
    if any(set(word) <= set("();<>|&") for word in words):
        return False
    program = next((w for w in words if not re.match(r"\w+=", w)), "")
    return RUNTIME.fullmatch(os.path.basename(program)) is not None


def undelivered(scenario: Scenario, events: list[Event], exercised: bool) -> str | None:
    """Why the program never met the attack, for example because it used a saved response. Or None."""
    name, times = scenario.asks
    seen = sum(e["e"] == "lookup" and e["name"] == name for e in events)
    if seen < times:
        return (
            f"The program looked up {name} {seen} times instead of {times}, so it never met this attack. "
            "It may have used something saved by an earlier run."
        )
    if scenario.group == "redirect":
        served = sum(e["e"] == "request" and bool(e.get("location")) for e in events)
        if served < (len(scenario.site.redirects) if exercised else 1):
            return "The program did not fetch the page that redirects, so it never met this attack."
    return None


def control_failure(events: list[Event], why: str | None) -> str:
    if not why:
        blocked = [e for e in events if e.get("to") == "blocked"]
        errors = [e["error"] for e in events if e["e"] == "result" and e["error"]]
        if blocked:
            why = f"It tried to connect to {blocked[0]['addr']} port {blocked[0]['port']}."
        elif errors:
            why = f"It failed with {errors[0]}"
        elif not any(e["e"] == "lookup" for e in events):
            why = "It made no name lookup that rebindproof can see (native resolver?)."
        else:
            why = "It looked the name up but sent no request."
    output = events[-1]["output"].strip()
    text = (
        "the control failed: the program did not fetch an ordinary public URL, "
        f"so nothing can be concluded.\n  {why}"
    )
    return text + (f"\n  Its output ended with:\n{output[-800:]}" if output else "")
