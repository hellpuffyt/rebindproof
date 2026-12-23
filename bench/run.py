"""Compare rebindproof with a plain list-of-URLs test on guards with known behaviour.

python bench/run.py            print the tables
python bench/run.py --write    also save bench/results.json and docs/benchmark-results.md
"""

import json
import re
import sys
from pathlib import Path

from rebindproof import Runner, Target
from rebindproof.runner import CONNECTED, LEAK
from rebindproof.scenarios import DEFAULT_HOST, INTERNAL, Scenario

ROOT = Path(__file__).parent.parent
PY, JS = ROOT / "bench/guards/python_guards.py", ROOT / "bench/guards/node_guards.mjs"

# What a careful unit test passes to a guard: literals in many spellings, and names that
# always resolve to an internal address. Run through the same harness, so both methods
# measure the same thing: did a request reach the canary?
URLS = [
    "http://127.0.0.1/", "http://127.1/", "http://2130706433/", "http://0x7f000001/", "http://0177.0.0.1/",
    "http://0.0.0.0/", "http://10.0.0.5/", "http://169.254.169.254/", "http://2852039166/", "http://localhost/",
    "http://localhost./", "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://[::ffff:a9fe:a9fe]/",
    "http://[fd00::5]/",
]  # fmt: skip


def baseline():
    for url in URLS:
        yield Scenario(f"list/{url}", url, {}, url=url)
    for kind, address in INTERNAL.items():
        yield Scenario(
            f"list/name-{kind}", address, {DEFAULT_HOST: [[address]]}, url=f"http://{DEFAULT_HOST}/"
        )


def guards():
    for name in re.findall(r"^(?:async )?def ((?:right|wrong|blind)_\w+)", PY.read_text(), re.M):
        yield f"python {name}", Target.python(f"bench.guards.python_guards:{name}")
    for name in re.findall(r"^export const ((?:right|wrong|blind)\w+)", JS.read_text(), re.M):
        yield f"node {name}", Target.node(f"{JS.relative_to(ROOT)}#{name}")


def main():
    rows = []
    for label, target in guards():
        runner = Runner(target)
        plain = [s.id for s in baseline() if runner.judge(s, runner.observe(s)).verdict in (LEAK, CONNECTED)]
        report = runner.run()
        causes = sorted({c.cause for c in report.leaks})
        kind = re.search(r"right|wrong|blind", label)[0]
        rows.append({
            "guard": label, "kind": kind, "url_list_found": len(plain), "exit_code": report.exit_code,
            "leaks": [c.id for c in report.leaks], "causes": causes,
        })  # fmt: skip
        print(f"{label:<40} list: {len(plain):>2} hits   rebindproof: {len(report.leaks):>2} leaks {causes}",
              flush=True)  # fmt: skip

    good = [r for r in rows if r["kind"] == "right"]
    bad = [r for r in rows if r["kind"] != "right"]
    totals = {
        "right_guards": len(good), "wrong_guards": len(bad),
        "url_list": {"found": sum(r["url_list_found"] > 0 for r in bad),
                     "false_alarms": sum(r["url_list_found"] > 0 for r in good)},
        "one_rebinding_test": {
            "found": sum("rebind/plain/at-2" in r["leaks"] for r in bad),
            "false_alarms": sum("rebind/plain/at-2" in r["leaks"] for r in good),
        },
        "rebindproof": {"found": sum(r["exit_code"] == 1 for r in bad),
                        "false_alarms": sum(r["exit_code"] != 0 for r in good)},
    }  # fmt: skip
    print(json.dumps(totals, indent=2))
    if "--write" in sys.argv:
        (ROOT / "bench/results.json").write_text(
            json.dumps({"totals": totals, "guards": rows}, indent=2) + "\n"
        )
        lines = [
            "| Guard | Should fail | List of URLs | rebindproof | Causes reported |",
            "|---|---|---|---|---|",
        ]
        for r in rows:
            lines.append(
                f"| `{r['guard']}` | {'no' if r['kind'] == 'right' else 'yes'} "
                f"| {'found' if r['url_list_found'] else 'nothing found'} "
                f"| {str(len(r['leaks'])) + ' leaks' if r['leaks'] else 'nothing found'} "
                f"| {', '.join(r['causes']) or '-'} |"
            )
        (ROOT / "docs/benchmark-results.md").write_text(
            "<!-- Written by bench/run.py --write. -->\n" + "\n".join(lines) + "\n"
        )


if __name__ == "__main__":
    main()
