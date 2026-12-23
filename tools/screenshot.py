"""Run a real command in a pseudo-terminal and draw what it printed as an SVG image.

python tools/screenshot.py docs/images/naive-node.svg rebindproof --node ...
"""

import html
import os
import pty
import re
import sys

WIDTH, LINE, CHAR = 118, 18, 7.83
COLORS = {"31;1": "#ff7b72", "33;1": "#e3b341", "32": "#7ee787", "2": "#8b949e", "35;1": "#d2a8ff"}


def capture(command):
    chunks = []

    def read(fd):
        data = os.read(fd, 65536)
        chunks.append(data)
        return data

    pty.spawn(command, read)
    return b"".join(chunks).decode().replace("\r\n", "\n").rstrip("\n")


def wrap(line):
    """Break a line where the terminal would, not counting color codes."""
    out, column = [], 0
    for part in re.split(r"(\x1b\[[\d;]*m)", line):
        if part.startswith("\x1b"):
            out.append(part)
            continue
        for char in part:
            if column == WIDTH:
                out.append("\n")
                column = 0
            out.append(char)
            column += 1
    return "".join(out).split("\n")


def spans(line):
    color, out = None, []
    for part in re.split(r"(\x1b\[[\d;]*m)", line):
        if part.startswith("\x1b"):
            color = COLORS.get(part[2:-1])
        elif part:
            fill = f' fill="{color}"' if color else ""
            out.append(f"<tspan{fill}>{html.escape(part)}</tspan>")
    return "".join(out)


def main():
    target, *command = sys.argv[1:]
    lines = ["$ " + " ".join(command)]
    for line in capture(command).split("\n"):
        lines += wrap(line)
    width, height = int(WIDTH * CHAR) + 32, len(lines) * LINE + 28
    rows = "\n".join(
        f'<text x="16" y="{28 + i * LINE}" xml:space="preserve">{spans(line)}</text>'
        for i, line in enumerate(lines)
    )
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
            f'viewBox="0 0 {width} {height}" font-size="13" fill="#e6edf3" '
            'font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">\n'
            f'<rect width="100%" height="100%" rx="8" fill="#0d1117"/>\n{rows}\n</svg>\n'
        )


if __name__ == "__main__":
    main()
