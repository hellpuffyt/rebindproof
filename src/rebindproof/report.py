"""Text and JSON output."""

from __future__ import annotations

import json
import textwrap
from typing import Any

from . import __version__
from .runner import CONNECTED, HELD, INCONCLUSIVE, LEAK, NOT_EXERCISED, OK, Case, Report

SYMBOL = {
    LEAK: "LEAK",
    CONNECTED: "CONN",
    HELD: "held",
    OK: "ok  ",
    NOT_EXERCISED: "n/a ",
    INCONCLUSIVE: "??? ",
}
COLOR = {
    LEAK: "31;1",
    CONNECTED: "33;1",
    HELD: "32",
    OK: "2",
    NOT_EXERCISED: "2",
    INCONCLUSIVE: "35;1",
}


def timeline(case: Case) -> list[str]:
    """The run as readable lines, oldest first."""
    lines = []
    for e in case.events:
        if e["e"] == "lookup":
            kind = "" if e["record"] == "any" else f" {e['record']}"
            answer = ", ".join(e["answers"]) or "no such name"
            lines.append(f"lookup {e['n']}  {e['name']}{kind} -> {answer}   [{e['api']}, {e['by']}]")
        elif e["e"] == "connect":
            where = {
                "public": "public host",
                "canary": "INTERNAL, canary",
                "refused": "public address, refuses connections",
                "blocked": "not part of the test, blocked",
            }[e["to"]]
            lines.append(f"connect   {e['addr']}   ({where})   [{e['by']}]")
        elif e["e"] == "request":
            line = f"request   {e['line']}"
            if e.get("host"):
                line += f" Host: {e['host']}"
            line += f"   received by {'the CANARY' if e['at'] == 'canary' else 'the public host'}"
            if e.get("location"):
                line += f", answered {e['status']} -> {e['location']}"
            elif e.get("status") == 0:
                line += ", connection dropped"
            elif e.get("status") == 503:
                line += ", answered 503"
            lines.append(line)
        elif e["e"] == "start":
            lines.append(f"start     {e['program']}   [{e['by']}]")
        elif e["e"] == "result":
            lines.append(f"call {e['call']}    " + (f"raised {e['error']}" if e["error"] else "returned"))
        elif e["e"] == "exit" and e["code"] is None:
            lines.append("stopped   the program ran out of time")
    return lines


class Renderer:
    """Prints cases as they arrive. Each cause is shown in full once, then only named."""

    def __init__(self, color: bool = False, verbose: bool = False) -> None:
        self.color, self.verbose = color, verbose
        self.shown: dict[str, str] = {}

    def __call__(self, case: Case) -> str:
        if case.cause and not self.verbose:
            if case.cause in self.shown:
                head = render_case(case, self.color, brief=True)
                return f"{head}\n      Same cause as {self.shown[case.cause]}."
            self.shown[case.cause] = case.id
        return render_case(case, self.color, self.verbose)


def render_case(case: Case, color: bool = False, verbose: bool = False, brief: bool = False) -> str:
    tag = SYMBOL[case.verdict]
    if color:
        tag = f"\x1b[{COLOR[case.verdict]}m{tag}\x1b[0m"
    out = [f"{tag}  {case.id:<34} {case.scenario.title}"]
    if brief:
        return out[0]
    if case.verdict in (LEAK, CONNECTED) or verbose:
        out += [f"        {n}. {line}" for n, line in enumerate(timeline(case), 1)]
        out.append(paragraph("Why", case.reason))
        if case.fix:
            out.append(paragraph("Fix", case.fix))
        out.append("")
    elif case.verdict == INCONCLUSIVE:
        out.append(f"      {case.reason}")
    return "\n".join(out)


def paragraph(label: str, text: str) -> str:
    return textwrap.fill(f"{label}: {text}", 110, initial_indent=" " * 6, subsequent_indent=" " * 11)


def summary(report: Report) -> str:
    attacks = [c for c in report.cases if c.scenario.group != "control"]
    count = {v: sum(c.verdict == v for c in attacks) for v in SYMBOL}
    parts = [f"{count[LEAK]} leaked", f"{count[HELD]} held"]
    if count[CONNECTED]:
        parts.append(f"{count[CONNECTED]} connected without sending a request")
    if count[NOT_EXERCISED]:
        parts.append(f"{count[NOT_EXERCISED]} not exercised")
    if count[INCONCLUSIVE]:
        parts.append(f"{count[INCONCLUSIVE]} inconclusive")
    return f"{len(attacks)} attacks on {report.target}: {', '.join(parts)}"


def render(report: Report, color: bool = False, verbose: bool = False) -> str:
    one = Renderer(color, verbose)
    return "\n".join([*map(one, report.cases), "", summary(report)])


def as_dict(report: Report) -> dict[str, Any]:
    def visible(case: Case) -> list[dict[str, Any]]:
        hidden = ("hello", "exit", "fatal", "unstarted")
        events = [e for e in case.events if e["e"] not in hidden]
        return [{k: v for k, v in e.items() if k not in ("pid", "child", "command")} for e in events]

    return {
        "tool": "rebindproof",
        "version": __version__,
        "target": report.target,
        "exit_code": report.exit_code,
        "cases": [
            {
                "id": c.id,
                "title": c.scenario.title,
                "verdict": c.verdict,
                "reason": c.reason,
                "cause": c.cause,
                "fix": c.fix,
                "timeline": visible(c),
            }
            for c in report.cases
        ],
    }


def to_json(report: Report) -> str:
    return json.dumps(as_dict(report), indent=2)
