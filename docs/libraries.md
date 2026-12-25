# Trials on published packages

Run on 23 December 2026 with Python 3.12 and Node 24 on macOS, with each package called
through its documented interface. Because the tool uses plain HTTP and redirects, some defaults were
changed: HTTP and followed redirects were allowed for @atproto-labs/fetch-node, HTTP for
@microsoft/antissrf, and redirects for requests-hardened and safehttpx. The calls are in
[bench/libraries/targets.mjs](../bench/libraries/targets.mjs) and
[library_targets.py](../bench/libraries/library_targets.py).

## Packages that held

| Library | Version | Licence | Result |
|---|---|---|---|
| request-filtering-agent (with node-fetch) | 3.3.2 | MIT | 0 leaked, 33 held, 2 not exercised |
| ssrf-req-filter (with node-fetch) | 1.1.1 | MIT | 0 leaked, 33 held, 2 not exercised |
| guarded-fetch | 0.3.0 | Apache-2.0 | 0 leaked, 81 held, 12 not exercised |
| ssrf-guard | 2.3.0 | MIT | 0 leaked, 33 held, 2 not exercised |
| @atproto-labs/fetch-node | 0.7.0 | MIT | 0 leaked, 47 held, 4 not exercised |
| @microsoft/antissrf (with node-fetch) | 1.0.0 | MIT | 0 leaked, 33 held, 2 not exercised |
| advocate | 1.0.0 | Apache-2.0 | 0 leaked, 28 held, 6 not exercised |
| drawbridge | 0.1.2 | MIT | 0 leaked, 32 held, 3 not exercised |
| requests-hardened | 1.3.0 | BSD-3-Clause | 0 leaked, 32 held, 3 not exercised |
| safehttpx (with `follow_redirects=True`) | 0.2.3 | MIT | 0 leaked, 32 held, 3 not exercised |

The number of attacks differs because the sweep depends on how many lookups a package makes.
"Not exercised" is mostly retries, which none of them did. advocate did not fetch from a host with only an
IPv6 address, and drawbridge, requests-hardened and safehttpx did not try a second address.

This is not a ranking and not a list of everything that exists. A package that is missing here was
not necessarily tested. "Held" covers the scenarios of this tool and nothing else.

## Published advisories, before and after the fix

| Library | Version | Licence | Result |
|---|---|---|---|
| link-preview-js, [GHSA-cpjf-6666-r8fx](https://github.com/advisories/GHSA-cpjf-6666-r8fx) | 4.0.3 | MIT | 11 leaked, 19 held, 12 not exercised |
| link-preview-js, fixed | 4.0.4 | MIT | 0 leaked, 20 held, 13 not exercised |
| datamodel-code-generator, [GHSA-vx7x-vcc2-c44g](https://github.com/advisories/GHSA-vx7x-vcc2-c44g) | 0.62.0 | MIT | 14 leaked, 35 held, 2 not exercised |
| datamodel-code-generator, fixed | 0.63.0 | MIT | 0 leaked, 33 held, 2 not exercised |

link-preview-js is called with its documented `resolveDNSHost` option and its default redirect
setting, which is to refuse redirects.

## Check by hand

The plain rebinding case was repeated for every row without rebindproof: a short script replaced
the lookup function of the runtime (first answer public, later answers `127.0.0.1`), one listener
ran on loopback, and the macOS sandbox blocked all other traffic. The two affected versions reached
the listener. All other rows did not. An unprotected fetch in the same script reached it each time.

## Repeat it

```sh
bench/libraries/run.sh
```

Needs network access, `uv` and `npm`, and about 150 MB in a temporary folder that it removes.
Install scripts of the npm packages are not run.

The script uses the default `.test` host name. @atproto-labs/fetch-node refuses that name, and also
`.example` and `example.com`. Its row comes from a run with another host name and is not part of the script.

After rebindproof began to record started programs, and to count runs that never met the attack as
inconclusive, every row except @atproto-labs/fetch-node was run again, with the same results.
