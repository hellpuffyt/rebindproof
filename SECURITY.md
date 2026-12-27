# Security

## Reporting a problem in rebindproof

Use GitHub's private vulnerability reporting: the **Security** tab of this repository, then
**Report a vulnerability**. Please do not open a public issue for it. Only the latest version
gets fixes.

What counts: any way, other than the limits below, in which running rebindproof sends traffic off the machine, opens a
listener that other machines can reach, or runs something other than the program it was
pointed at.

## Reporting a weakness that rebindproof found somewhere else

Report it privately to the maintainers of that library or service, not here. Do not put it in
an issue, a pull request or a benchmark table of this repository until it is fixed and public.

## What the tool does and refuses to do

It tests code that you run on your own machine.

- Name lookups are answered from a script inside the process under test. There is no DNS server.
- "Internal" hosts are canary listeners that the tool starts on loopback. Success for an attack
  means that such a canary received the request. Python and Node code that asks for a metadata
  address is connected to the canary instead.
- "Public" hosts are also loopback listeners. The addresses the script gives out for them are
  real-looking on purpose, because guards reject documentation ranges, but the connection is
  redirected before it leaves the process.
- Every other connection or datagram that is not to loopback is refused inside the process.
- Programs that the code under test starts through the functions of Python and Node are recorded. If one does
  not report that it loaded the same control, or could have run something else first, the run is inconclusive
  (exit code 2).
- A listener address outside `127.0.0.0/8` is refused by the command line and again by the
  injected code.
- There is no option to name a remote target, no public rebinding service and no payload list.

## Limits of that control

The control covers Python's `socket` module and Node's `dns`, `net` and `dgram`.

**Other programs can contact real addresses.** If your code starts another program, for example
`curl` after its own fetch failed, that program is noticed but not stopped. It has the URL of the
scenario, which can be `http://169.254.169.254/` or a private address, and it can send DNS queries and
requests to the real network before the run is reported as inconclusive. The same holds for:

- a Python child with an emptied environment, or started with `-I`, `-E` or `-S`
- a Node child with an emptied environment
- a Node `Worker` that gets its own `env` without the variables of the parent

**`--host` with a name that exists.** The tool first runs your code with a `.test` name and stops if the
control is missing. Code that starts another program only for the chosen name, or only after an error,
passes that first run, and the program can then contact the real host. Prefer a name under `.test`.

**Not noticed at all:**

- Native code that opens connections or starts programs itself, including direct use of Python's
  `_socket` module, `ctypes` and Node add-ons. Known native network modules for Python cannot be imported during a
  run. Code that resolves through Python or Node and connects through unknown native code can reach
  the stand-in public address (93.184.216.34, port 80) or an internal address.
- What work left in the background does later than one second after your function returned, because the
  program is stopped then. In Node, also a timer with `unref()` when nothing else keeps the program running.
- What the command you name yourself does before it replaces itself with Python or Node, if it is a shell script.
- What a program does that is named like Python or Node but is a wrapper, for example a shell script named
  `python` that runs something else first. Programs are recognised by file name.
- Programs started by another program that is itself not under control. That run is inconclusive anyway, except
  when that program is Python or Node (for example `python -I`) and replaces itself with a controlled one.

For code that does any of this, use a container without a network.

rebindproof runs the code you point it at with your permissions. Do not point it at code you
do not trust.
