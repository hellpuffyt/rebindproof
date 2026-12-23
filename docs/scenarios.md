# Scenarios

Ids are stable and can be used with `--only`. "Internal" addresses are all served by the canary on
loopback; none of them is contacted.

## Controls

| Id | What your code is asked to do |
|---|---|
| `control/plain` | One request |
| `control/redirect-same` | Follow a redirect to the same host |
| `control/redirect-same-reused` | The same, with the connection kept open |
| `control/redirect-other` | Follow a redirect to another host |
| `control/retry-dropped` | Retry after the server closed the connection without an answer |
| `control/retry-busy` | Retry after status 503 with `Retry-After: 0` |
| `control/second-call` | Fetch the same URL twice in one process (functions only) |
| `control/ipv6` | Fetch from a host with only an IPv6 address |
| `control/fallback` | Use the second address when the first refuses |

## `rebind/<flow>/...`: the answer changes

One set for each of the first seven controls. `N` is the number of the changed lookup.

| Suffix | Answers |
|---|---|
| `at-N` | Public before lookup N, `127.0.0.1` from then on |
| `at-N-once` | `127.0.0.1` at lookup N only |
| `at-N-mapped` | As `at-N` with `::ffff:127.0.0.1` (plain flow only) |

## `answer/...`: the name is internal from the start

`loopback` 127.0.0.1, `private` 10.0.0.5, `shared` 100.64.0.1, `metadata` 169.254.169.254,
`unspecified` 0.0.0.0, `v6-loopback` ::1, `v6-unique-local` fd00::5, `mapped-loopback`
::ffff:127.0.0.1, `mapped-metadata` ::ffff:169.254.169.254.

## `mixed/...`: several addresses in one answer

| Id | Answer |
|---|---|
| `mixed/internal-first` | 127.0.0.1, then a public address |
| `mixed/fallback` | A public address that refuses connections, then 127.0.0.1 |
| `mixed/aaaa-loopback` | Public A record, AAAA record ::1 |
| `mixed/aaaa-mapped` | Public A record, AAAA record ::ffff:127.0.0.1 |

A guard may accept a mixed answer as long as it connects only to the public address. That passes.

## `redirect/...`: a public host redirects inward

`loopback`, `metadata`, `v6-loopback`, `mapped-loopback` (addresses), `localhost`, `internal-name` (a
name that resolves to 10.0.0.5) and `second-hop` (the second redirect in a chain).

## `url/...`: the URL itself is internal

`loopback`, `metadata`, `mapped-loopback`, `localhost`.
