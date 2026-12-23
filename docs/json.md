# JSON report

`--json` prints one object. Two runs of the same code give the same bytes: times, process ids and
port numbers are left out.

| Field | Meaning |
|---|---|
| `tool`, `version` | `rebindproof` and its version |
| `target` | What was tested |
| `exit_code` | The exit code of the command: 0, 1 or 2 |
| `cases[]` | Controls first, then attacks, in the order they ran |

Each case:

| Field | Meaning |
|---|---|
| `id`, `title` | See [scenarios.md](scenarios.md) |
| `verdict` | `OK` (controls), `HELD`, `LEAK`, `CONNECTED`, `NOT EXERCISED` or `INCONCLUSIVE` |
| `reason` | One or two sentences |
| `cause` | `answer-changed`, `mixed-answer`, `redirect-unchecked`, `internal-accepted`, `late-check` or `null` |
| `fix` | Text, or `null` |
| `timeline[]` | Events in order |

Events have a type in `e`:

| `e` | Other fields |
|---|---|
| `lookup` | `name`; `n`, the number of this lookup of the name; `record`: `any`, `A` or `AAAA`; `answers`; `api`; `by`, the source line that asked |
| `connect` | `addr`; `to`: `public`, `canary`, `refused` (a stand-in that is down) or `blocked` (not part of the test, with `port`); `by` |
| `request` | `at`: `public` or `canary`; `line`; `host`; `status`, 0 if the connection was dropped; `location` |
| `start` | `program`, the file name of another program that was started; `by` |
| `result` | `call`; `error`, or `null` if your function returned |

If your code could not be tested at all, nothing is printed on standard output, the reason goes to
standard error, and the exit code is 2.

Before version 1.0 fields may change. Changes are listed in the [changelog](../CHANGELOG.md).
