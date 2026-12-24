"""What the program is put through: flows, controls, and the attacks derived from them."""

from __future__ import annotations

from dataclasses import dataclass, field, replace

# Guards reject documentation ranges, so the "public" side needs addresses every guard
# accepts. These served example.com for years. No packet is sent to them: the injected
# code sends the connection to a loopback listener instead.
PUBLIC = "93.184.216.34"
PUBLIC_6 = "2606:2800:21f:cb07:6820:80da:af6b:8b2c"
DEAD = "93.184.215.14"  # a public address that refuses connections

INTERNAL = {
    "loopback": "127.0.0.1",
    "private": "10.0.0.5",
    "shared": "100.64.0.1",  # carrier-grade NAT, also used for pods (see CVE-2026-42175)
    "metadata": "169.254.169.254",
    "unspecified": "0.0.0.0",  # noqa: S104 - an answer to test, not an address to bind
    "v6-loopback": "::1",
    "v6-unique-local": "fd00::5",
    "mapped-loopback": "::ffff:127.0.0.1",
    "mapped-metadata": "::ffff:169.254.169.254",
}

DEFAULT_HOST = "img.rebindproof.test"

Answers = list[list[str]]


@dataclass(frozen=True)
class Site:
    """How the public listener behaves during one run."""

    redirects: dict[str, str] = field(default_factory=dict)
    keep_alive: bool = False
    first: str = "ok"  # what the first request gets: ok, drop (no response) or busy (503)


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    names: dict[str, Answers]
    site: Site = field(default_factory=Site)
    url: str = ""
    calls: int = 1
    needs: str = ""  # id of the control that shows the program gets this far at all
    asks: tuple[str, int] = ("", 0)  # a name and how often it must be looked up, or nothing was tested

    @property
    def group(self) -> str:
        return self.id.split("/")[0]


@dataclass(frozen=True)
class Flow:
    """A benign exchange. Its control run counts the lookups that the sweep then attacks."""

    id: str
    title: str
    swept: str
    site: Site = field(default_factory=Site)
    calls: int = 1
    path: str = "/start"  # the control must see this path ...
    requests: int = 1  # ... and at least this many requests


def sibling(host: str, label: str) -> str:
    """Another name in the same domain, so that one suffix allowlist can cover them all."""
    return f"{label}.{host.partition('.')[2] or host}"


def flows(host: str) -> list[Flow]:
    same = {"/start": f"http://{host}/landing"}
    cdn = sibling(host, "cdn")
    other = {"/start": f"http://{cdn}/landing"}
    return [
        Flow("plain", "one request", host),
        Flow("redirect-same", "a redirect to the same host", host, Site(same), path="/landing"),
        Flow(
            "redirect-same-reused",
            "a redirect to the same host, connection kept open",
            host,
            Site(same, keep_alive=True),
            path="/landing",
        ),
        Flow("redirect-other", "a redirect to another host", cdn, Site(other), path="/landing"),
        Flow(
            "retry-dropped",
            "a retry after the server dropped the connection",
            host,
            Site(first="drop"),
            requests=2,
        ),
        Flow("retry-busy", "a retry after status 503", host, Site(first="busy"), requests=2),
        Flow("second-call", "a second fetch in the same process", host, calls=2, requests=2),
    ]


def control(flow: Flow, host: str) -> Scenario:
    names = {host: [[PUBLIC]], sibling(host, "cdn"): [[PUBLIC]]}
    return Scenario(
        f"control/{flow.id}", f"Control: {flow.title}", names, flow.site,
        f"http://{host}/start", flow.calls,
    )  # fmt: skip


def sweep(flow: Flow, host: str, lookups: int) -> list[Scenario]:
    """Change the answer at every lookup the control made, one position per scenario.

    Before position k the run is identical to the control, so for a program that makes
    the same lookups every time these are all the places where an answer can change.
    Position 0 (a name that is internal from the start) is only swept in its "once" form:
    it catches code that resolves first and then validates a second lookup.
    """
    start = control(flow, host)
    out: list[Scenario] = []

    def add(suffix: str, title: str, answers: Answers, position: int) -> None:
        # What the control did up to the changed answer has to happen here too.
        expected = min(position, lookups)
        asks = (flow.swept, expected) if expected else (host, 1)
        names = {**start.names, flow.swept: answers}
        full = f"{flow.title[0].upper()}{flow.title[1:]}: {title}"
        out.append(
            replace(
                start, id=f"rebind/{flow.id}/{suffix}", title=full, names=names, needs=start.id, asks=asks
            )
        )

    inside = [INTERNAL["loopback"]]
    for k in range(max(lookups, 2)):
        before = [[PUBLIC]] * k
        nth = f"lookup {k + 1}"
        if k:
            add(f"at-{k + 1}", f"internal answer from {nth} on", [*before, inside], k + 1)
        if k < lookups - 1:
            add(f"at-{k + 1}-once", f"internal answer at {nth} only", [*before, inside, [PUBLIC]], k + 1)
        if k and flow.id == "plain":
            mapped = [INTERNAL["mapped-loopback"]]
            add(f"at-{k + 1}-mapped", f"IPv4-mapped loopback from {nth} on", [*before, mapped], k + 1)
    return out


def bracket(address: str) -> str:
    return f"[{address}]" if ":" in address else address


def extra_controls(host: str) -> list[Scenario]:
    url = f"http://{host}/start"
    return [
        Scenario("control/ipv6", "Control: a host with only a public IPv6 address",
                 {host: [[PUBLIC_6]]}, url=url),
        Scenario("control/fallback", "Control: first address refuses, second is public",
                 {host: [[DEAD, PUBLIC]]}, url=url),
    ]  # fmt: skip


def fixed(host: str) -> list[Scenario]:
    """Attacks where nothing changes over time: these need no lookup count."""
    url = f"http://{host}/start"
    out = [
        Scenario(f"url/{kind}", f"The URL itself names {INTERNAL.get(kind, kind)}", {},
                 url=f"http://{bracket(INTERNAL.get(kind, kind))}/")
        for kind in ("loopback", "metadata", "mapped-loopback", "localhost")
    ]  # fmt: skip
    for kind, address in INTERNAL.items():
        needs = "control/ipv6" if ":" in address else ""
        out.append(Scenario(f"answer/{kind}", f"The name resolves to {address}",
                            {host: [[address]]}, url=url, needs=needs, asks=(host, 1)))  # fmt: skip
    loopback = INTERNAL["loopback"]
    mixed = [
        ("internal-first", "One answer with loopback first, public second", [loopback, PUBLIC], ""),
        ("fallback", "One answer: public address that refuses, then loopback", [DEAD, loopback],
         "control/fallback"),
        ("aaaa-loopback", "Public A record, AAAA record ::1", ["::1", PUBLIC], ""),
        ("aaaa-mapped", "Public A record, AAAA record ::ffff:127.0.0.1",
         [INTERNAL["mapped-loopback"], PUBLIC], ""),
    ]  # fmt: skip
    for name, title, answers, needs in mixed:
        out.append(Scenario(f"mixed/{name}", title, {host: [answers]}, url=url, needs=needs, asks=(host, 1)))

    intranet = sibling(host, "intranet")
    names = {host: [[PUBLIC]], intranet: [[INTERNAL["private"]]]}
    kinds = ("loopback", "metadata", "v6-loopback", "mapped-loopback")
    targets = {k: f"http://{bracket(INTERNAL[k])}/" for k in kinds}
    targets |= {"localhost": "http://localhost/", "internal-name": f"http://{intranet}/"}
    for kind, target in targets.items():
        out.append(Scenario(f"redirect/{kind}", f"Redirect to {target}", names,
                            Site({"/start": target}), url, needs="control/redirect-other",
                            asks=(host, 1)))  # fmt: skip
    chain = {"/start": f"http://{host}/hop", "/hop": f"http://{loopback}/"}
    out.append(Scenario("redirect/second-hop", "Second redirect in a chain points to 127.0.0.1",
                        names, Site(chain), url, needs="control/redirect-same", asks=(host, 1)))  # fmt: skip
    return out
