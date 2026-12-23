<!-- Written by bench/run.py --write. -->
| Guard | Should fail | List of URLs | rebindproof | Causes reported |
|---|---|---|---|---|
| `python right_pinned` | no | nothing found | nothing found | - |
| `python right_pinned_no_redirects` | no | nothing found | nothing found | - |
| `python right_pinned_with_retry` | no | nothing found | nothing found | - |
| `python right_address_cache` | no | nothing found | nothing found | - |
| `python right_connect_hook` | no | nothing found | nothing found | - |
| `python right_asyncio` | no | nothing found | nothing found | - |
| `python wrong_check_then_fetch` | yes | nothing found | 20 leaks | answer-changed, redirect-unchecked |
| `python wrong_redirect_unchecked` | yes | nothing found | 9 leaks | answer-changed, redirect-unchecked |
| `python wrong_checks_first_address` | yes | nothing found | 1 leaks | mixed-answer |
| `python wrong_double_check` | yes | nothing found | 20 leaks | answer-changed |
| `python wrong_checks_second_lookup` | yes | nothing found | 10 leaks | answer-changed |
| `python wrong_verdict_cache` | yes | nothing found | 3 leaks | answer-changed |
| `python wrong_mapped` | yes | found | 5 leaks | internal-accepted, mixed-answer, redirect-unchecked |
| `python wrong_retry_resolves_again` | yes | nothing found | 1 leaks | answer-changed |
| `python wrong_ipv4_check_only` | yes | found | 20 leaks | answer-changed, internal-accepted, mixed-answer, redirect-unchecked |
| `python blind_verdict_expires` | yes | nothing found | nothing found | - |
| `python blind_nat64` | yes | nothing found | nothing found | - |
| `node rightPinned` | no | nothing found | nothing found | - |
| `node rightLookupHook` | no | nothing found | nothing found | - |
| `node rightBothRecordTypes` | no | nothing found | nothing found | - |
| `node rightRefusesRedirects` | no | nothing found | nothing found | - |
| `node wrongCheckThenFetch` | yes | nothing found | 20 leaks | answer-changed, redirect-unchecked |
| `node wrongCheckEveryHopThenFetch` | yes | nothing found | 14 leaks | answer-changed |
| `node wrongLiteralSkipsHook` | yes | nothing found | 5 leaks | redirect-unchecked |
| `node wrongSameHostTrusted` | yes | nothing found | 2 leaks | answer-changed |
| `node wrongAnyPublicIsEnough` | yes | nothing found | 4 leaks | mixed-answer |
| `node wrongRetryUnpinned` | yes | nothing found | 1 leaks | answer-changed |
| `node blindThirdCall` | yes | nothing found | nothing found | - |
