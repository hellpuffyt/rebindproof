# Security

## Reporting a problem in rebindproof

Use GitHub's private vulnerability reporting: the **Security** tab of this repository, then
**Report a vulnerability**. Please do not open a public issue for it. Only the latest version
gets fixes.

What counts: any way in which running rebindproof sends traffic off the machine, opens a
listener that other machines can reach, or runs something other than the program it was
pointed at.

## Reporting a weakness that rebindproof found somewhere else

Report it privately to the maintainers of that library or service, not here. Do not put it in
an issue, a pull request or a benchmark table of this repository until it is fixed and public.

## What the tool does and refuses to do

It tests code that you run on your own machine.

- Name lookups are answered from a script inside the process under test. There is no DNS server.
- "Internal" hosts are canary listeners that the tool starts on loopback. Success for an attack
  means that such a canary received the request. No metadata service is ever contacted.
- "Public" hosts are also loopback listeners. The addresses the script gives out for them are
  real-looking on purpose, because guards reject documentation ranges, but the connection is
  redirected before it leaves the process.
- Every other connection or datagram that is not to loopback is refused inside the process.
- A listener address outside `127.0.0.0/8` is refused by the command line and again by the
  injected code.
- There is no option to name a remote target, no public rebinding service and no payload list.

## Limits of that control

The control covers Python's `socket` module and Node's `dns`, `net` and `dgram`. A program that
uses other native code, or starts another program such as `curl`, has traffic the tool cannot
see. With the default host name such a program fails to resolve the name, because names under
`.test` do not exist, and the run ends as inconclusive. Known native network modules for Python
cannot be imported during a run. If a program resolves through Python or Node and then connects
through unknown native code, it can open a connection to the stand-in public address
(93.184.216.34, port 80). Run such a program in a container without a network.

rebindproof runs the code you point it at with your permissions. Do not point it at code you
do not trust.
