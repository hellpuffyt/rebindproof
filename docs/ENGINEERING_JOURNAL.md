# Engineering journal

Decisions, rejected approaches, bugs and evidence for version 0.1.0, December 2026.

## 1. Is there room for this tool?

The search was repeated on the day the work started (GitHub repositories, npm, PyPI, web).

- **ssrf-battery** covers address spellings. Its README describes rebinding as a documented recipe
  that is deliberately not built.
- **ssrf-lab** is the closest. It tests Node fetchers with two loopback servers and a hit counter, and
  has one rebinding probe. That probe swaps an injected lookup function, so it reports "not
  applicable" for a client without such a hook, and plain `fetch` is one of those. It has no Python
  support and no record of lookups and connections. The source of that probe was read to confirm
  this (`probes.ts`, `flipLookup.ts`), and its check for custom fetchers reports rebinding as out of scope. Its own findings and its body and time limit probes go beyond this project.
- Several protective libraries have scripted resolver tests for their own code.

Result: continue, with a narrow claim. New here are the sweep over every lookup position, the
timeline that links lookups to connections, and support for unchanged Python and Node code. GitHub's
repository search did not return ssrf-lab for any of fourteen general queries; a web search did. "No tool
found" would have been wrong, so the comparison names its date.

## 2. Where to take control

| Option | Decision |
|---|---|
| Ask users to inject a resolver | Rejected. It changes the code under test, and the gap often is in the part that ignores the injected resolver |
| A real DNS server on loopback | Rejected for now. It needs the system resolver to be pointed at it, which takes administrator rights on macOS, and it cannot redirect connections to "public" addresses |
| Replace lookup functions only | Not enough. A correct guard connects to the public address it checked, so that connection has to arrive somewhere, or a correct guard cannot be shown to work |
| Replace lookups and the last step of connecting | Chosen |

Working at the last step has a useful effect: the program can use port 80, because the port is mapped
together with the address. While repeating results by hand without the tool, on random ports, two
libraries refused to run because they allow only standard ports.

In Node the last step is `TCP.prototype.connect` of the internal `tcp_wrap` binding, reached through
`process.binding`. That is an old interface, but every route passes it: `net`, `http`, both kinds of
`fetch`, custom lookup hooks and parallel address attempts. If it disappears, the injected code
stops the program with exit code 97 instead of running it without control.

## 3. Why the answer changes at every position

The first version changed the answer at the second lookup. A guard that asks for A and AAAA
separately makes two lookups before it connects, so the internal answer arrives during the check, the
guard refuses it, and the real gap at the third lookup stays hidden. Counting lookups in a control
run and then trying each position solved this.

The first sweep began at lookup 2. That missed code which resolves, then validates the name with a
second lookup, then connects to the first result. "Internal at lookup 1 only" was added, together with
the guard `wrong_checks_second_lookup`. With a single request it leaks only in that new scenario.

## 4. Ordering events without clocks

Comparing clocks of two processes was avoided. Both sides append to one file and write before they
act. This also made the file usable as the lookup counter, so that a check in one process and a fetch
in a child process continue the same sequence.

Evidence: 12 repetitions of three targets, run three at a time, gave three distinct checksums in
total, one per target.

## 5. Bugs found on the way

- **Wrong explanation.** A guard that looked only at A records, followed by a client that preferred
  AAAA, was reported as "answer changed". The answer had not changed; half of it had not been looked
  at. A test that named the expected cause for each wrong guard found it. The mixed case is now
  decided first.
- **Controls labelled "held".** On a screenshot this looked like seven attacks that had been stopped.
  Controls now say `ok`.
- **A program that never exits** passed the first control and then spent the full time limit on
  every scenario. It now stops at the first control.
- **Native modules.** With `uvloop`, lookups would go through Python and connections would not. The
  import now fails during a run, so optional users fall back and others stop with a message.
- **An address that cannot be used.** `--listen 127.0.0.2` is loopback, but macOS does not have it by
  default. The tool crashed with exit code 1, which means "leak". It now ends with exit code 2.
- **A chosen host name can be real.** With `--host`, a program that ignores the injected code would
  have sent a request to that host. A first run now uses a `.test` name, which cannot exist. This does
  not help against a program started only for the chosen name or only after an error.
- **Other programs were not noticed.** The runner only checked that some process had loaded the control.
  A guard that ran `curl` after an exception was reported as held, and `curl` received the internal URLs.
  Each start is now recorded with its process id, and that process has to report. Python's audit hook was
  considered for this. It fires before the start, without a process id and also for starts that fail,
  so the functions that start programs are wrapped instead.
- **Runs that proved nothing counted as held.** An unguarded function that saved its first response on disk, or
  crashed from the second start on, made no lookup in the attack runs. That was reported as held. A function
  now has to finish every call, and the program has to look the name up as often as in the control, up to the
  changed answer, and to fetch the page that redirects.
- **Late work was cut off.** A retry that started after the function had returned was stopped with the
  program and not seen. Such work now gets one second. The first version waited only for asyncio tasks and
  missed `loop.call_later`; the second also missed callbacks from other threads. The event loop now always
  runs for the full second.
- **An error in the injected code looked like a refusal.** A host name given as bytes was decoded with
  `decode("idna", "replace")`, which Python's idna codec rejects. `httpx.AsyncClient` passes names that way and
  could not be tested, and a guard that hid the error was reported as held. Unexpected errors in the injected
  code are now written to the log and make the run inconclusive.
- **Shells differ.** On Debian, `/bin/sh` is dash, which waits for its command instead of being replaced by it.
  A controlled child behind it was reported as uncontrolled. The tests had only been run on macOS and Alpine.
  The first fix accepted any shell with a reporting child, also one that ran a script file with other programs
  in it. The second checked only shells started as `sh -c TEXT`, so `bash -c "curl ...; exec python ..."` still
  passed, and a failed start erased the mark. The rule is now the other way round: only a program named like
  Python or Node, or an `sh -c` line that was checked, can count as controlled. The approval of such a line first
  belonged to the process id. On macOS the shell becomes Python under the same id, so when that Python replaced
  itself with bash, bash was approved too. It now belongs to one start.
- **Two forms of a lookup were answered wrongly.** `AI_V4MAPPED` was ignored, and a name with full-width letters was
  not found, although Python and Node turn them into plain letters. Later the same was found for `resolveAny` in
  Node, which always answered "no data".
- **Ways around the socket functions.** `socket.SocketType` was the unpatched base class, a stream socket could
  connect through `sendto` or `sendmsg` with an address, and a datagram sent to a name was checked with
  the scripted answer but then resolved again by the system.

## 6. Is anything sent out?

- Tests in both languages try TCP and UDP to unrelated addresses, other ports of the stand-in address
  and IPv6, and expect a refusal.
- A full run inside the macOS sandbox, with all non-loopback traffic denied, gives byte-identical
  output. If the public stand-in were really contacted, the controls would fail there.
- The full suite passed in an Alpine Linux container after its network had been disconnected.

What remains open is in [SECURITY.md](../SECURITY.md).

## 7. Compiled programs

A small library loaded with `DYLD_INSERT_LIBRARIES` replaced `getaddrinfo` and `connect`:

| Program on macOS (arm64) | Result |
|---|---|
| Go 1.27 binary, with and without cgo | Both calls were seen and redirected |
| curl from Homebrew | Both calls were seen and redirected |
| `/usr/bin/curl` | Not affected: the system removes the variable for protected binaries |

It works for locally built programs. It was left out all the same: it needs a compiled library for
each platform, on Linux a Go binary normally does not use the C library, and nothing beyond one request
was tried. The tool therefore does not claim it.

## 8. HTTPS

Left out of this version. It needs a certificate authority made for each run, and trust settings for
each client. The risk is also smaller: after rebinding, an internal service would have to present a
valid certificate for the attacker's name.

## 9. Versions that were run

Most of these runs were made while messages, examples and documents were still changing, not on the
release commit. The CI workflow is set up to repeat a part of the matrix. It had not run yet when this was written.

The first run with Node 22 had one failure, in the test that compares two runs, one of them inside the
macOS sandbox. The source files were being edited during that run, which probably explains it. It was not
reproduced: the second full run passed, and so did three repetitions of that test.

| System | Python | Node | Result |
|---|---|---|---|
| macOS 27, arm64 | 3.12 | 24 | 87 passed |
| macOS 27, arm64 | 3.10, 3.13, 3.14, 3.15 | 24 | 87 passed each |
| macOS 27, arm64 | 3.12 | 22, 26 | 87 passed each |
| Alpine 3.20, no network | 3.12 | 20 | 86 passed, 1 skipped (macOS sandbox) |

After the starts of other programs were added to the log, `tests/test_inject.py` (47 tests) was run again on macOS:
with Node 24 and Python 3.10, 3.11, 3.12, 3.14 and 3.15, and with Python 3.12 and Node 22 and 26. All passed.

After the rules for runs that prove nothing were added, the full suite of 150 tests was run in parts. All passed on
macOS (Python 3.12, Node 24). In an Alpine 3.20 container without a network (Python 3.12, Node 20), 149 passed and the macOS sandbox test was skipped. That includes the test
that a stream socket cannot connect through `sendto` or `sendmsg`, which uses `MSG_FASTOPEN` on Linux.

After the rule for other programs was turned round, the full suite of 200 tests was run in parts. On macOS (Python
3.12, Node 24) all passed. In a Debian 13 container without a network (Python 3.12, Node 22, not as root,
`/bin/sh` is dash) 199 passed and the macOS sandbox test was skipped. `tests/test_inject.py` (93 tests) also passed
on macOS with Node 26. With Python 3.10, 3.11, 3.13 and 3.14 only the example guard was run, with 0 leaks each.
Alpine was not repeated, and nothing was run on Ubuntu itself.

After a checked shell line was tied to one start, the suite has 206 tests. On macOS (Python 3.12, Node 24) all passed,
in parts, and the benchmark gave the same 28 rows. In the same Debian container 195 passed and the macOS sandbox test
was skipped. The other 10, which run the correct guards through every attack, were not repeated on Debian; they had
passed there before this change. Other versions of Python and Node were not repeated.

## 10. Benchmark

The simpler methods find 2 and 5 of 18 wrong guards, the sweep 15. The three misses were put in on
purpose. That they are real mistakes was checked: with a third call, with the age limit set to zero, and
by looking at the connection attempt to the NAT64 address. Limits of this comparison are in
[benchmark.md](benchmark.md).

The benchmark was repeated in parts after each of these changes: the log of started programs, the rules for runs
that prove nothing, the changes for bytes host names and shells, and the turned-round rule for other programs.
Each time all 28 rows were the same as in [results.json](../bench/results.json).
