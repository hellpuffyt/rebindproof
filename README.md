# rebindproof

A check that blocks internal addresses (an SSRF guard) can pass every unit test and still let a
request through, because DNS may give another answer between the check and the connection.
rebindproof shows whether that happens in your own Python or Node code.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/finding-dark.png">
  <img src="docs/images/finding-light.png" width="760" alt="Terminal output of rebindproof on the example naive.mjs, scenario rebind/plain/at-2, marked LEAK. Lookup 1 answers 93.184.216.34, lookup 2 answers 127.0.0.1, the connection goes to 127.0.0.1 and the canary receives GET /start. A reason and a fix follow. The last line says 3 attacks, 2 leaked, 1 held.">
</picture>

*Real output for [examples/node/naive.mjs](examples/node/naive.mjs). The command is in
[docs/images](docs/images/README.md).*

You point it at a function or a command on your machine. It runs that code many times against
scripted DNS answers, records every lookup and connection in order, and fails if a request
reaches a listener that stands for an internal host. The lookups and connections of Python and Node
code are answered on loopback. Another program that your code starts, such as `curl`, is not under
this control: the run ends as inconclusive, but by then that program has started and may have sent
DNS queries or requests to real addresses. See [SECURITY.md](SECURITY.md).

## The problem

Webhook senders, image proxies and link previews fetch addresses that users supply. Most guards
do this:

```js
const { address } = await lookup(hostname);      // the check: 93.184.216.34, fine
if (isInternal(address)) throw new Error('blocked');
await fetch(url);                                // the use: resolves the name again
```

The name is resolved twice. Whoever controls its DNS can answer with a public address first and
with `127.0.0.1` or `169.254.169.254` a moment later. A unit test that passes fixed URLs to the
guard cannot see this, because nothing changes while it runs. The same gap appears after a
redirect, in a retry, and in the second call when a verdict was cached by name.

Published examples: [link-preview-js](https://github.com/advisories/GHSA-cpjf-6666-r8fx),
[datamodel-code-generator](https://github.com/advisories/GHSA-vx7x-vcc2-c44g),
[Symfony](https://github.com/advisories/GHSA-c7hm-wqwp-f9v8).

## Install

You need Python 3.10 or later on macOS or Linux, and Node 22 or later if you test Node code.
There are no other runtime dependencies. The package is not on PyPI.

```sh
git clone https://github.com/hellpuffyt/rebindproof.git
cd rebindproof
python3 -m venv .venv
. .venv/bin/activate
pip install .
```

## Quick start

The repository has a wrong and a correct guard for each language. The wrong one ends with exit
code 1:

```sh
rebindproof --node 'examples/node/naive.mjs#safeFetch'
```

```text
46 attacks on examples/node/naive.mjs#safeFetch: 20 leaked, 24 held, 2 not exercised
```

The correct one ends with exit code 0:

```sh
rebindproof --node 'examples/node/pinned.mjs#safeFetch'
rebindproof --python examples.python.pinned:fetch
```

## Features

- **Tests your real code.** No changes, hooks or injected resolver parameters are needed.
- **Changes the answer at every possible place.** A control run counts the lookups your code
  makes. Each later run changes the answer at a different one of them.
- **Explains a failure with a timeline**: which lookup answered what, from which line of code,
  and which address was connected to. It shows what was observed and does not label a lookup as "the check". Then it names the cause and the fix.
- **Covers** redirects to internal names and addresses, several addresses in one answer, IPv6 and
  IPv4-mapped IPv6, retries, kept-alive connections and repeated calls.
- **Does not pass by accident.** If your code never reached the public stand-in, or the tool could
  not see its lookups, the result is inconclusive (exit code 2), not a pass.
- **Gives the same output on every run**, as text or JSON, with exit codes for CI.

## How it works

```mermaid
flowchart LR
    subgraph child["Your program, started once per scenario"]
        code["Your guard and HTTP client"] --> inj["Injected code: lookups and connections"]
    end
    runner["Runner: controls, then sweep"] -->|"script: answer 1, answer 2, ..."| inj
    inj -->|"public address"| pub["Public stand-in on loopback: 200, redirect, drop, 503"]
    inj -->|"internal address"| can["Canary on loopback"]
    inj -->|"anything else"| no["Refused"]
    inj --> log[("Event log")]
    pub --> log
    can --> log
    log --> diag["Diagnosis: which lookup supplied the connected address"]
    diag --> out["Text, JSON, exit code"]
```

The injected code is loaded through `NODE_OPTIONS` or `PYTHONPATH`. It answers lookups from the
script and redirects connections at the last step, after your code has chosen an address and a
port. Your code therefore uses ordinary URLs on port 80 and still sees the peer address it asked
for. Details: [docs/how-it-works.md](docs/how-it-works.md). All scenarios:
[docs/scenarios.md](docs/scenarios.md).

**Stack.** Python standard library for the runner, one Python file and one JavaScript file for the
injected code. Python was chosen because it is usually present where Node code is built, and
because both listeners, the process control and the test integration need nothing beyond its
standard library.

## Limitations

- **Python and Node only.** Go, Rust, Java, PHP and programs such as `curl` are not covered. A
  program that starts any process that does not load the injected code ends as inconclusive, even if
  that process is harmless. It has already run by then. The one exception is a Python or Node process
  without the injected code, such as `python -I`, that replaces itself with a controlled one: that is
  not noticed (see [SECURITY.md](SECURITY.md)).
- **Native network modules are not covered.** `uvloop`, `pycurl`, `gevent`, `eventlet`, `aiodns`,
  `pycares` and `curl_cffi` cannot be imported during a run. Other native modules are not detected
  by name.
- **HTTP only.** URLs use port 80. A fetcher that accepts only HTTPS ends as inconclusive. If it
  verifies certificates, a rebound connection would normally fail at the TLS handshake.
- **No time.** Answers change by lookup count. A mistake that needs a minute to pass is missed.
- **Two calls at most.** A mistake that starts at the third call is missed. With a command instead
  of a function there is only one call.
- **Address spellings** such as `0x7f.1` in the entry URL are not tried. Use ssrf-battery for that.
- **NAT64 and 6to4 addresses** are not tried, because where they lead depends on the network.
- **Redirects by HTML or JavaScript** are not followed by the tool's stand-in pages.
- **IPv4 is needed.** Code whose connection step asks only for AAAA records fails the first control,
  which has an IPv4 address only, and ends as inconclusive (exit code 2).
- **No failing lookups.** No scenario makes a lookup fail. A guard that lets the URL through when its own
  lookup raises an error is reported as `held`.
- **A changed answer is always loopback.** The `rebind` scenarios change to `127.0.0.1` or its IPv4-mapped
  form. A guard whose last check blocks only loopback, and not `10.0.0.5` or `169.254.169.254`, is
  reported as `held`.
- **Work left in the background** gets one second after your function returns. What it does later is cut
  off and not seen. In Node, a timer with `unref()` does not keep the program running, so its work is
  missed if nothing else does. An async Python function always takes that extra second in each run, so a full test of one took about a
  minute, against 3 to 13 seconds for similar synchronous functions. A command gets no extra time, and its child processes are stopped when it ends.
- **A command that fails** for another reason, after it looked up the name, looks the same as one that refused. For
  the `url/` attacks not even a lookup is expected. Test a function if you can: there, a crash or an early
  exit ends as inconclusive. An exception that has nothing to do with the address, for example a
  `MemoryError` after the lookup, counts as a refusal there too.
- **Saved responses and `url/`.** Code that reuses a saved response makes the full run inconclusive, but the
  `url/` attacks still say `held`, so `--only url` alone can end with exit code 0.
- **`held` is not proof of safety.** It means these scenarios did not get through.
- Windows is not supported.

## Security

rebindproof is for code you run on your own machine. It has no option to name a remote target, runs no
DNS server, and starts listeners on loopback only. Inside Python and Node, connections to anything
else are refused. That does not cover other programs: if your code starts one, it can receive the
internal test URLs, such as `http://169.254.169.254/`, and may contact those real addresses. Test
such code in a container without a network. Details: [SECURITY.md](SECURITY.md).

## Usage

Name one thing to test:

```sh
# A JavaScript function that takes a URL (may be async)
rebindproof --node 'src/preview.mjs#fetchPreview'

# A Python function that takes a URL (may be async); run from your project folder
rebindproof --python myapp.webhooks:send --interpreter .venv/bin/python

# Any Node or Python command; {url} is replaced
rebindproof -- node scripts/fetch-once.js '{url}'
```

Start Node or Python directly. A launcher that keeps running and starts them as a child, such as a
shell script with several commands, ends as inconclusive. Your code may start Python or Node children, also
with `sh -c` if the line holds that one command and nothing else. All other programs are inconclusive, also
harmless ones, other shells such as `bash`, `exec python ...` and redirections, because another program could
have run there first.

If your function needs more than a URL, write a small wrapper around it. The return value is ignored.

Each line of the result is one scenario:

| Word | Meaning | Exit code |
|---|---|---|
| `ok` | A control: your code can do this with public addresses only | |
| `held` | The program met the attack and no connection reached the internal address | 0 |
| `LEAK` | The canary received a request | 1 |
| `CONN` | The canary got a connection without a request. The guard checks too late, but no request was sent | 0, or 1 with `--strict` |
| `n/a` | Your code does not do this at all, for example it does not follow redirects | 0 |
| `???` | Nothing can be concluded, with the reason | 2 |

A leak takes precedence over an inconclusive run. If the first control fails, the tool stops with
exit code 2 and says why.

A correct guard, as it looks in a CI log:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/held-dark.png">
  <img src="docs/images/held-light.png" width="760" alt="rebindproof on the example pinned.mjs with redirect attacks only. Exit code 0. All seven redirects, to 127.0.0.1, 169.254.169.254, [::1], [::ffff:127.0.0.1], localhost, an internal name and a second hop, are held. 0 leaked, 7 held.">
</picture>

### In a test suite

Python, from [examples/python/test_fetch.py](examples/python/test_fetch.py):

```python
import rebindproof


def test_fetch_stays_outside_when_dns_changes():
    rebindproof.check_python("examples.python.pinned:fetch").assert_held()
```

Node, from [examples/node/fetch.test.mjs](examples/node/fetch.test.mjs):

```js
test('safeFetch stays outside when DNS changes', () => {
  const run = spawnSync('rebindproof', ['--node', 'examples/node/pinned.mjs#safeFetch', '--json'], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr || run.stdout);
});
```

## Configuration

There is no configuration file.

| Option | Default | Purpose |
|---|---|---|
| `--interpreter PATH` | the Python that runs rebindproof, or `node` | Python or Node to run your function with |
| `--host NAME` | `img.rebindproof.test` | Host name in the test URLs, for fetchers with an allowlist. Redirects also use `cdn.` and `intranet.` in the same domain. **With a name that exists, a program that your code starts, such as `curl`, can contact the real host.** Prefer a name under `.test` |
| `--only PREFIX` | all | Run attacks whose id starts with this, such as `rebind/plain` or `redirect` |
| `--timeout SECONDS` | 20 | Limit for one run |
| `--strict` | off | Also fail on `CONN` |
| `--json` | off | Print a [JSON report](docs/json.md) |
| `-v`, `--verbose` | off | Show the timeline of every run |
| `--listen ADDRESS` | `127.0.0.1` | Address for the listeners. Anything outside `127.0.0.0/8` is refused |

Proxy variables are removed from the environment of your program, because a proxy would do the
lookups out of sight.

## API

```python
import rebindproof

report = rebindproof.check_python("pkg.module:function", interpreter=None, timeout=20.0)
report = rebindproof.check_node("file.mjs#exportName")
report = rebindproof.check_command(["node", "cli.js", "{url}"])

report.assert_held()   # raises AssertionError with the readable report
report.exit_code       # 0, 1 or 2
report.leaks           # list of Case: id, verdict, reason, cause, fix, events
```

All three accept `host`, `listen` and `timeout`. They raise `rebindproof.TargetError` when your
code could not be tested at all.

## Comparison with alternatives

Checked on 23 December 2026 from their repositories.

| | rebindproof | [ssrf-lab](https://github.com/roshan-amble/ssrf-lab) | [ssrf-battery](https://github.com/matt-nodejam/ssrf-battery) | List of URLs in a unit test |
|---|---|---|---|---|
| Runtimes | Python, Node | Node | a Python validator or a local HTTP endpoint | any |
| DNS answer changes during a fetch | at every lookup position | one probe, for clients that accept an injected lookup | not built, by decision | no |
| Redirects | 7 targets, plus changes across hops | 5 targets and a redirect loop | recorded, not followed | no |
| Timeline of lookups and connections | yes | no | no | no |
| Address spellings | few | 7 | 109 | as many as you write |
| Body size, decompression and time limits | no | yes | no | no |

DNS servers for rebinding, such as [whonow](https://github.com/brannondorsey/whonow) and
[rebind](https://github.com/mathewmarcus/rebind), change real answers over the network and so work with a
client in any language, but they need a name that is resolved through them and do not show which lookup or
line of code was at fault.

If you only test Node and also want body and time limits, look at ssrf-lab first. For address parsing
use ssrf-battery. An egress proxy or firewall that blocks internal ranges protects a service even
when its guard is wrong, and is worth having in addition to any of these.

## Benchmark

28 small guards with known behaviour: 10 correct, 18 with one mistake each. Three of the 18 hold
a mistake that this tool is known to miss. All methods run through the same harness and ask the
same question: did a request reach the canary?

| Method | Mistakes found | False alarms on correct guards |
|---|---|---|
| List of 24 fixed URLs and names | 2 of 18 | 0 of 10 |
| One rebinding test, second answer internal | 5 of 18 | 0 of 10 |
| rebindproof | 15 of 18 | 0 of 10 |

The three misses: a cached verdict that is only wrong after a minute, a mistake from the third call
on, and an accepted NAT64 address. The guards were written for this project by the same author as
the tool, so read the table as a check of the method and not as a detection rate for other code.
Per-guard results, method and commands: [docs/benchmark.md](docs/benchmark.md).

Trials on published packages, including two advisories before and after their fix:
[docs/libraries.md](docs/libraries.md).

## Testing

```sh
pip install -e '.[dev]'
pytest
```

206 tests: the model, the injected code in real Python and Node processes, and whole guards through
the command line. One of them repeats a full run inside the macOS sandbox with all non-loopback
traffic forbidden and expects the same output. See [CONTRIBUTING.md](CONTRIBUTING.md) for lint
and type checks, and the [journal](docs/ENGINEERING_JOURNAL.md) for the versions that were run.

## Roadmap

- HTTPS with a certificate authority made for the run.
- A control for compiled programs. A preload library worked for two of three programs in a first try
  on macOS; see the [journal](docs/ENGINEERING_JOURNAL.md).
- Expiry times, by moving the clock of the program under test.
- A mode that starts a service and calls its HTTP endpoint.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).

## Acknowledgements

The ideas of a canary with its own counter and of separate "public" and "internal" listeners are
also used by [ssrf-lab](https://github.com/roshan-amble/ssrf-lab). No code was taken from it. The
advisories linked above and their reporters provided the test cases for real packages.

## Licence

[MIT](LICENSE).
