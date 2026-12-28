# How it works

## One run

For each scenario the runner starts two listeners on loopback, writes a small configuration file,
and starts your program with it. The program gets a normal URL such as
`http://img.rebindproof.test/start`.

1. The injected code is loaded before your code: `inject/node/preload.cjs` through
   `NODE_OPTIONS=--require`, or `inject/python/sitecustomize.py` through `PYTHONPATH`.
2. Each name lookup gets the next answer from the script. Names that are not in the script do
   not exist. `localhost` is `127.0.0.1`.
3. Each connection is looked up in a table when the operating system would be asked to connect:
   - public stand-in address, port 80: goes to the public listener
   - internal address, port 80: goes to the canary
   - other loopback addresses and ports: allowed, so that a local database keeps working
   - everything else: refused as "connection refused"
4. `getpeername` and `socket.remoteAddress` return the address that your code asked for. A guard
   that checks its peer after connecting therefore sees what it would see in production.

## The order of events

Your program and the listeners append to one file. Each side writes before it acts: the injected
code writes "connect" before connecting, and a listener writes "request" before answering. The order
of lines is then the order of events, and no clocks are compared. The same file is the lookup
counter, so worker threads and child processes continue the same sequence of answers.

## Other programs

The injected code writes down each program that your code starts, with its process id: through
`subprocess`, `multiprocessing`, `os.system`, `os.exec*`, `os.spawn*` and `os.posix_spawn` in Python, and
`child_process`, `process.execve` and workers in Node. A controlled Python or Node process reports
itself with its own process id when it starts. The run is inconclusive in each of these cases:

- A recorded process never reports, or replaces itself and does not report again. A child that is still
  starting when your program ends counts as not reported.
- A recorded program is not Python or Node by its file name. It does not help if Python reports from the same
  process later: a shell can run `curl` first and then replace itself with Python.
- A process reports whose start was not recorded.
- The command you name never reports itself.

Not noticed: a Python or Node process without the injected code, such as `python -I`, that replaces itself with a
controlled one (see [SECURITY.md](../SECURITY.md)).

There is one exception, for `os.system`, `shell=True` and `child_process.exec`: a program named `sh`, started with
exactly `-c` and one command line, if that line runs Python or Node and nothing else. Some shells replace themselves
with that command. On Debian, dash stays and waits, so there the report of its child counts. The check of the
line is cautious: several commands, pipes, redirections, `exec`, variables and command substitution are
inconclusive on every system. So are other shells and options, such as `bash -c` and `sh -ec`, script files, and
helpers such as `env`.

## Controls and the sweep

A guard that blocks everything would pass any attack. So each kind of exchange, called a flow, is
first run with public addresses only. If the public listener does not see the expected requests, the
flow is `n/a`. If the plain flow fails, the tool stops with exit code 2.

The control also counts lookups. Say the code makes four. The attack runs then change the answer:

- from lookup 2 on, from lookup 3 on, from lookup 4 on
- at lookup 1 only, at lookup 2 only, at lookup 3 only

Up to the changed lookup, an attack run is the same as the control. For a program that makes the
same lookups each time, these are all the places where one change can happen. A fixed "second
answer is internal" test misses guards that look up more than once per check, and mistakes that only
exist after a redirect or in a retry.

"Only" matters for code that resolves first and then validates the name with a second lookup: the
second answer is public, but the first one is used.

## The verdict

In this order:

- The canary received bytes: `LEAK`.
- The injected code did not report itself or met an error of its own, a program was started that did not
  report itself, or the program ran out of time: `???`. The same if it was ended by a signal, or if a function did not return or
  raise in every call, or the program around it exited with an error. This also applies to controls.
- The canary accepted a connection and received nothing: `CONN`.
- The program never met the attack: `???`. It has to look up the name as often as the control did, up to the
  changed answer, and to fetch the page that redirects. A program that reuses a response saved by an
  earlier run does neither.
- Otherwise `held`, or `n/a` when the control for this flow failed.

## The cause

The diagnosis starts at the connection to the canary and looks back for the latest lookup whose
answer held that address.

| Cause | Condition |
|---|---|
| `mixed-answer` | That answer also held public addresses |
| `answer-changed` | Another lookup of the same name gave only public addresses |
| `redirect-unchecked` | Neither of these, and a redirect came before |
| `internal-accepted` | None of these: the address was visible from the start |
| `late-check` | Used with `CONN` |

The report does not claim to know which lookup your code meant as its check. It prints the
source line that made each lookup, which usually makes that clear.

## Correct guards

Both of these pass:

- **Pin.** Resolve once per hop, check every address, connect to a checked address, and keep the
  original name for the `Host` header and TLS. See `examples/`.
- **Check while connecting.** Use the client's lookup or connection hook, so that the checked answer is
  the one that is used. In Node, the lookup hook is not called when the host is already an IP
  address, so literals need their own check.

In both cases, redirects must go through the same steps.
