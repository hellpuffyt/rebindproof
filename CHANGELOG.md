# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-28

### Added

- Scripted name lookups and loopback-only connections inside Python and Node programs.
- A sweep that changes the DNS answer at every lookup a program makes.
- Scenarios for redirects, several addresses in one answer, IPv6 and IPv4-mapped addresses,
  retries, connection reuse and repeated calls.
- A timeline of lookups, connections and requests, with the cause and a suggested fix.
- Runs end as inconclusive when the code starts a program that is not, or not surely, under control (each start is
  judged on its own), or when it never met
  the attack: it crashed, ended early or used a saved response.
- Command line with exit codes and JSON, and a Python API.
- A benchmark of 28 guards, and trials on 12 published packages.
