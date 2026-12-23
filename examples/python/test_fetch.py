"""How to use rebindproof in a pytest suite: pytest examples/python/test_fetch.py"""

import rebindproof


def test_fetch_stays_outside_when_dns_changes():
    rebindproof.check_python("examples.python.pinned:fetch").assert_held()
