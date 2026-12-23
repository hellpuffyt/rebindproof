"""Run real commands and draw what they printed as PNG images. The commands are in docs/images/README.md.

python tools/screenshot.py /path/to/chrome-headless-shell
"""

import html
import re
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

ROOT = Path(__file__).parent.parent
IMAGES = ROOT / "docs/images"
COLUMNS, SIZE, LINE = 82, 14, 20
THEMES = {
    "dark": {"back": "#0d1117", "text": "#e6edf3", "LEAK": "#ff7b72", "held": "#7ee787", "ok": "#8b949e"},
    "light": {"back": "#ffffff", "text": "#1f2328", "LEAK": "#cf222e", "held": "#1a7f37", "ok": "#59636e"},
}
FONT = "font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"


def commands():
    """Name of each picture and its command, read from docs/images/README.md."""
    text = (IMAGES / "README.md").read_text(encoding="utf-8")
    return re.findall(r"^`([\w-]+?)(?:-light)?\.png[^\n]*\n\n```sh\n(.*?)\n```", text, re.M | re.S)


def output(command):
    done = subprocess.run(["/bin/sh", "-c", command], cwd=ROOT, capture_output=True, text=True)  # noqa: S603
    if not done.stdout.strip():
        raise SystemExit(f"no output from: {command}\n{done.stderr}")
    return done.stdout.rstrip("\n").split("\n")


def body(lines, theme):
    """Lines broken between words, as wide as the picture. Only the verdict at the start gets a color."""
    out = []
    for line in lines:
        for part in textwrap.wrap(line, COLUMNS, drop_whitespace=False, break_on_hyphens=False) or [""]:
            text = html.escape(part)
            word = part.split(" ")[0]
            if word in theme:
                text = f'<b style="color:{theme[word]}">{word}</b>' + text[len(word) :]
            out.append(text)
    return out


def shoot(browser, page, width, height, scale, target):
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder, "page.html")
        file.write_text(f'<!doctype html><meta charset="utf-8">{page}', encoding="utf-8")
        subprocess.run(  # noqa: S603
            [browser, f"--screenshot={target}", f"--window-size={width},{height}",
             f"--force-device-scale-factor={scale}", "--hide-scrollbars", file.as_uri()],
            check=True, capture_output=True,
        )  # fmt: skip


def main():
    browser = sys.argv[1]
    for name, command in commands():
        printed = output(command)
        if name == "social-preview":
            theme = THEMES["dark"]
            page = (
                f'<body style="margin:0;padding:56px 64px;background:{theme["back"]};color:{theme["text"]};'
                'font-family:system-ui,sans-serif"><div style="font-size:72px;font-weight:700">'
                'rebindproof</div><div style="font-size:30px;margin:12px 0 36px">Does your SSRF guard '
                "still hold when DNS changes its answer?</div>"
                f'<pre style="{FONT};font-size:23px;line-height:32px;margin:0">'
            )
            shoot(
                browser,
                page + "\n".join(body(printed, theme)) + "</pre>",
                1280,
                640,
                1,
                IMAGES / f"{name}.png",
            )
            continue
        for variant, theme in THEMES.items():
            lines = body(("$ " + command).split("\n"), theme)
            lines += ["", *body(printed, theme)]
            page = (
                f'<body style="margin:0;padding:16px;background:{theme["back"]};color:{theme["text"]}">'
                f'<pre style="{FONT};font-size:{SIZE}px;line-height:{LINE}px;margin:0">'
            )
            size = (int(COLUMNS * SIZE * 0.6023) + 40, len(lines) * LINE + 32)
            shoot(browser, page + "\n".join(lines) + "</pre>", *size, 2, IMAGES / f"{name}-{variant}.png")


if __name__ == "__main__":
    main()
