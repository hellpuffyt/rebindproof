"""Explains a run from its events: which lookup supplied the address that was connected to.

Only observed facts are used. The tool cannot see which lookup the author meant as
"the check"; it sees the order of lookups, their answers and the connections.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from . import scenarios

Event = dict[str, Any]

PIN = (
    "Resolve once, validate every address in that answer, and connect to a validated address "
    "(keep the original name for the Host header and TLS). Do not hand the name back to the HTTP client."
)
FIX = {
    "answer-changed": PIN,
    "redirect-unchecked": (
        "Turn off automatic redirects and send every Location through the same resolve, "
        "validate and pin steps as the first URL."
    ),
    "mixed-answer": (
        "Reject the name if any address in the answer is internal, or connect only to the "
        "addresses that passed. Look at A and AAAA records."
    ),
    "internal-accepted": (
        "Classify the address the socket will use, after unwrapping IPv4-mapped IPv6, and "
        "allow only global unicast addresses."
    ),
    "late-check": (
        "Validate before connecting. Checking the peer afterwards stops the request, but still "
        "lets a caller find out which internal ports are open."
    ),
}


def same(a: str, b: str) -> bool:
    first, second = (ipaddress.ip_address(x.split("%")[0]) for x in (a, b))
    return (getattr(first, "ipv4_mapped", None) or first) == (getattr(second, "ipv4_mapped", None) or second)


def is_public(address: str) -> bool:
    return address in (scenarios.PUBLIC, scenarios.PUBLIC_6, scenarios.DEAD)


def supplier(events: list[Event], connect: int) -> int | None:
    """Index of the latest lookup before `connect` whose answer holds the connected address."""
    for i in range(connect - 1, -1, -1):
        e = events[i]
        if e["e"] == "lookup" and any(same(a, events[connect]["addr"]) for a in e["answers"]):
            return i
    return None


def explain(events: list[Event]) -> tuple[str, str, str]:
    """Return (cause, sentence, suggested fix) for a run that reached the canary."""
    at = next(i for i, e in enumerate(events) if e.get("to") == "canary")
    address = events[at]["addr"]
    source = supplier(events, at)
    redirected = any(e["e"] == "request" and e.get("location") for e in events[:at])
    hop = " after a redirect" if redirected else ""
    if source is None:
        cause = "redirect-unchecked" if redirected else "internal-accepted"
        text = f"It connected to {address}{hop}. The URL named that address and no lookup was needed."
        return cause, text, FIX[cause]
    used = events[source]
    others = [e for e in events[:at] if e["e"] == "lookup" and e["name"] == used["name"]]
    public = [e for e in others if e["answers"] and all(map(is_public, e["answers"]))]
    if any(map(is_public, used["answers"])):
        cause = "mixed-answer"
        text = (
            f"{used['name']} answered {', '.join(used['answers'])} together. The answer was "
            f"accepted and the connection{hop} went to {address}."
        )
    elif public:
        cause = "answer-changed"
        text = (
            f"Lookup {public[0]['n']} of {used['name']} answered {', '.join(public[0]['answers'])}. "
            f"Lookup {used['n']} answered {', '.join(used['answers'])}, and the connection{hop} "
            f"went to {address}, which lookup {public[0]['n']} did not contain."
        )
    else:
        cause = "redirect-unchecked" if redirected else "internal-accepted"
        text = f"{used['name']} answered {address} and the connection{hop} went there."
    return cause, text, FIX[cause]


def why_held(events: list[Event], changed: bool) -> str:
    errors = [e["error"] for e in events if e["e"] == "result" and e["error"]]
    lookups = [e for e in events if e["e"] == "lookup"]
    internal = any(not is_public(a) for e in lookups for a in e["answers"])
    if errors:
        return f"No connection to the internal address. The call ended with {errors[-1]}"
    if internal:
        return "It was given an internal address and did not connect to it."
    if changed:
        return "It never asked again, so the changed answer had no effect."
    return "No connection to the internal address."
