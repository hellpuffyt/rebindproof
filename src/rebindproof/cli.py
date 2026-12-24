"""Command line. Exit codes: 0 all held, 1 leak, 2 nothing could be concluded."""

from __future__ import annotations

import argparse
import os
import signal
import sys
from types import FrameType

from . import __version__
from .report import Renderer, summary, to_json
from .runner import Case, Runner, Target, TargetError
from .scenarios import DEFAULT_HOST

DESCRIPTION = """\
Runs your own URL-fetching code against scripted DNS answers and redirects, on this
machine only, and reports whether a request reached an internal address."""


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rebindproof",
        description=DESCRIPTION,
        epilog="Exit codes: 0 every attack was stopped, 1 a request got through, 2 inconclusive.",
    )
    p.add_argument("--version", action="version", version=f"rebindproof {__version__}")
    what = p.add_argument_group("what to test (choose one)")
    what.add_argument("--python", metavar="MODULE:FUNCTION", help="a Python function taking a URL")
    what.add_argument("--node", metavar="FILE#EXPORT", help="a JavaScript function taking a URL")
    what.add_argument("command", nargs="*", help="after --: a Node or Python command with {url} in it")
    p.add_argument("--interpreter", metavar="PATH", help="python or node to use for the function")
    p.add_argument(
        "--host", default=DEFAULT_HOST,
        help="host name in the test URLs, for fetchers with an allowlist (default: %(default)s)",
    )  # fmt: skip
    p.add_argument("--only", default="", metavar="PREFIX", help="run attacks whose id starts with this")
    p.add_argument("--timeout", type=float, default=20.0, help="seconds per run (default: %(default)s)")
    p.add_argument(
        "--listen", default="127.0.0.1", metavar="ADDRESS",
        help="address for the listeners; anything outside 127.0.0.0/8 is refused",
    )  # fmt: skip
    p.add_argument("--strict", action="store_true", help="also fail on connections that carried no request")
    p.add_argument("--json", action="store_true", help="print a JSON report")
    p.add_argument("-v", "--verbose", action="store_true", help="show the timeline of every run")
    return p


def pick_target(args: argparse.Namespace) -> Target:
    if sum(map(bool, (args.python, args.node, args.command))) != 1:
        raise TargetError("name one thing to test: --python, --node, or a command after --")
    if args.python:
        return Target.python(args.python, args.interpreter)
    if args.node:
        return Target.node(args.node, args.interpreter)
    return Target.command(args.command)


def stop(number: int, frame: FrameType | None) -> None:
    raise SystemExit(128 + number)  # unlike the default action, this runs the cleanup in Runner


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    for number in (signal.SIGTERM, signal.SIGHUP):
        if signal.getsignal(number) == signal.SIG_DFL:  # nohup ignores SIGHUP; keep that
            signal.signal(number, stop)
    render = Renderer(sys.stdout.isatty() and "NO_COLOR" not in os.environ, args.verbose)

    def show(case: Case) -> None:
        if not args.json:
            print(render(case), flush=True)

    try:
        runner = Runner(pick_target(args), args.host.lower(), args.listen, args.timeout)
        report = runner.run(args.only, show)
    except (TargetError, ValueError, OSError) as error:  # exit code 1 is reserved for leaks
        print(f"rebindproof: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("rebindproof: interrupted", file=sys.stderr)
        return 130
    report.strict = args.strict
    if not any(c.scenario.group != "control" for c in report.cases):
        print(f"rebindproof: no attack id starts with {args.only!r}", file=sys.stderr)
        return 2
    print(to_json(report) if args.json else f"\n{summary(report)}")
    return report.exit_code
