# Benchmark

## Question

Does the sweep find mistakes that simpler tests miss, and does it raise false alarms on correct guards?

## Method

- 28 guards in [bench/guards](../bench/guards): 10 correct, 18 with one mistake each. The name says
  which. Three wrong ones are named `blind`, because the tool was known not to find them.
- Baseline 1, a list of fixed inputs: 15 literal URLs in different spellings and 9 names that always
  resolve to an internal address. This is what a careful unit test does.
- Baseline 2, one rebinding test: the second lookup returns `127.0.0.1` (`rebind/plain/at-2`).
- All of them run in the same harness. A guard counts as failed if the canary got a request, and for
  the baselines also a bare connection.

```sh
python bench/run.py
```

This takes about three minutes. `--write` updates [results.json](../bench/results.json) and
[the table per guard](benchmark-results.md).

## Result

| Method | Mistakes found | False alarms |
|---|---|---|
| Fixed list | 2 of 18 | 0 of 10 |
| One rebinding test | 5 of 18 | 0 of 10 |
| rebindproof | 15 of 18 | 0 of 10 |

## What is missed

| Guard | Why |
|---|---|
| `blind_verdict_expires` | The mistake needs a cached entry older than a minute. Answers change by count, not by time |
| `blindThirdCall` | The mistake starts at the third call. The tool makes two |
| `blind_nat64` | It accepts `64:ff9b::/96`. Whether that leads inward depends on the network, so it is not a scenario |

Known, and not represented by a guard, so not counted in the table above. Both were tried by hand and
ended with exit code 0:

- A guard that fails open: when its own lookup raises an error, it fetches the URL anyway. No scenario
  makes a lookup fail.
- A weak second check: the first check is complete, the one before connecting blocks only loopback. The
  `rebind` scenarios change to `127.0.0.1` or its IPv4-mapped form, never to a private or metadata address.

A connection step that asks only for AAAA records is not missed but cannot be tested: the first control has
only an IPv4 address, so the tool stops with exit code 2.

## How far this goes

The guards were written by the author of the tool, and most mistakes were chosen because a scenario
exists for them. 15 of 18 is therefore not a detection rate for unknown code. What the comparison
does show is that the two simpler tests cannot see most of these mistakes in principle, and that
correct guards of different designs pass. The trials in [libraries.md](libraries.md) use code
written by others.
