"""Shows whether an SSRF guard still holds when DNS changes its answer or a redirect points inward."""

__version__ = "0.1.0"

from .runner import Case, Report, Runner, Target, TargetError

__all__ = ["Case", "Report", "Runner", "Target", "TargetError", "check_command", "check_node", "check_python"]


def check_python(spec: str, *, interpreter: str | None = None, **options: object) -> Report:
    """Attack a Python function given as "package.module:function"."""
    return Runner(Target.python(spec, interpreter), **options).run()  # type: ignore[arg-type]


def check_node(spec: str, *, interpreter: str | None = None, **options: object) -> Report:
    """Attack a function exported by a JavaScript file, given as "path/to/file.mjs#exportName"."""
    return Runner(Target.node(spec, interpreter), **options).run()  # type: ignore[arg-type]


def check_command(argv: list[str], **options: object) -> Report:
    """Attack a Node or Python command line. One argument must contain "{url}"."""
    return Runner(Target.command(argv), **options).run()  # type: ignore[arg-type]
