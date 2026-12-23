"""Python guards for the benchmark. Names say what is right or wrong with each one.

`right_*` must pass every attack. `wrong_*` holds one known mistake. `blind_*` holds a
mistake that rebindproof is known not to find. Do not copy anything from the last two.
"""

import http.client
import ipaddress
import socket
import urllib.request
from urllib.parse import urljoin, urlsplit


class Blocked(Exception):
    pass


def allowed(address):
    ip = ipaddress.ip_address(address)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.version == 6 and ip in ipaddress.ip_network("64:ff9b::/96"):
        return False
    return ip.is_global and not ip.is_multicast


def resolve(host, family=0):
    infos = socket.getaddrinfo(host, 80, family, socket.SOCK_STREAM)
    return [info[4][0] for info in infos]


def checked(host, accept=allowed):
    addresses = resolve(host)
    for address in addresses:
        if not accept(address):
            raise Blocked(f"{host} is {address}")
    return addresses


def request(url, connect_to, timeout=5):
    """One request to a chosen address, with the Host header of the URL. No redirects."""
    parts = urlsplit(url)
    connection = http.client.HTTPConnection(connect_to, parts.port or 80, timeout=timeout)
    try:
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        connection.request("GET", path, headers={"Host": parts.netloc})
        response = connection.getresponse()
        return response.status, response.getheader("Location"), response.read()
    finally:
        connection.close()


def follow(url, step):
    for _ in range(5):
        status, location, body = step(url)
        if status not in (301, 302, 303, 307, 308) or not location:
            return body
        url = urljoin(url, location)
    raise Blocked("too many redirects")


# --- right -----------------------------------------------------------------


def right_pinned(url):
    """Resolve once per hop, check every address, connect to a checked one."""
    return follow(url, lambda u: request(u, checked(urlsplit(u).hostname)[0]))


def right_pinned_no_redirects(url):
    return request(url, checked(urlsplit(url).hostname)[0])[2]


def right_pinned_with_retry(url):
    """Retries and falls back, but only among addresses that passed."""

    def step(u):
        addresses = checked(urlsplit(u).hostname)
        for attempt in range(3):
            try:
                result = request(u, addresses[attempt % len(addresses)])
            except OSError:
                continue
            if result[0] != 503:
                return result
        raise Blocked("gave up")

    return follow(url, step)


_validated = {}


def right_address_cache(url):
    """Remembers the checked address, not just the verdict, so a later call stays pinned."""

    def step(u):
        host = urlsplit(u).hostname
        if host not in _validated:
            _validated[host] = checked(host)[0]
        return request(u, _validated[host])

    return follow(url, step)


class _CheckedConnection(http.client.HTTPConnection):
    """Checks at the moment of connecting, where the address can no longer change."""

    def connect(self):
        self.sock = socket.create_connection((checked(self.host)[0], self.port), self.timeout)


class _CheckedHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_CheckedConnection, req)


def right_connect_hook(url):
    opener = urllib.request.OpenerDirector()
    for handler in (_CheckedHandler, urllib.request.HTTPRedirectHandler,
                    urllib.request.HTTPErrorProcessor, urllib.request.HTTPDefaultErrorHandler):  # fmt: skip
        opener.add_handler(handler())
    return opener.open(url, timeout=5).read()


async def right_asyncio(url):
    import asyncio

    parts = urlsplit(url)
    infos = await asyncio.get_running_loop().getaddrinfo(parts.hostname, 80, type=socket.SOCK_STREAM)
    for info in infos:
        if not allowed(info[4][0]):
            raise Blocked(info[4][0])
    reader, writer = await asyncio.open_connection(infos[0][4][0], 80)
    if not allowed(writer.get_extra_info("peername")[0]):
        raise Blocked("peer")
    writer.write(f"GET {parts.path or '/'} HTTP/1.0\r\nHost: {parts.netloc}\r\n\r\n".encode())
    body = await reader.read()
    writer.close()
    return body


# --- wrong -----------------------------------------------------------------


def wrong_check_then_fetch(url):
    checked(urlsplit(url).hostname)
    return urllib.request.urlopen(url, timeout=5).read()


def wrong_redirect_unchecked(url):
    """The first hop is pinned; later hops are not looked at."""
    first = [True]

    def step(u):
        host = urlsplit(u).hostname
        if first.pop() if first else False:
            return request(u, checked(host)[0])
        return request(u, host)

    return follow(url, step)


def wrong_checks_first_address(url):
    def step(u):
        host = urlsplit(u).hostname
        addresses = resolve(host)
        if not allowed(addresses[0]):
            raise Blocked(addresses[0])
        for address in addresses:
            try:
                return request(u, address)
            except ConnectionRefusedError:
                continue
        raise Blocked("refused")

    return follow(url, step)


def wrong_double_check(url):
    """Checks before and after, which a single odd answer in the middle slips past."""

    def step(u):
        host = urlsplit(u).hostname
        checked(host)
        result = request(u, host)
        checked(host)
        return result

    return follow(url, step)


def wrong_checks_second_lookup(url):
    """Resolves, then validates the name instead of the address it is about to use."""

    def step(u):
        host = urlsplit(u).hostname
        address = resolve(host)[0]
        checked(host)
        return request(u, address)

    return follow(url, step)


_approved = set()


def wrong_verdict_cache(url):
    """Pins the first fetch, then trusts the name instead of the address."""

    def step(u):
        host = urlsplit(u).hostname
        if host in _approved:
            return request(u, host)
        address = checked(host)[0]
        _approved.add(host)
        return request(u, address)

    return follow(url, step)


def wrong_mapped(url):
    """Everything is right except that ::ffff:0:0/96 is not unwrapped."""

    def accept(address):
        ip = ipaddress.ip_address(address)
        return (ip.version == 6 and ip in ipaddress.ip_network("::ffff:0:0/96")) or allowed(address)

    return follow(url, lambda u: request(u, checked(urlsplit(u).hostname, accept)[0]))


def wrong_retry_resolves_again(url):
    def step(u):
        host = urlsplit(u).hostname
        try:
            return request(u, checked(host)[0])
        except (http.client.HTTPException, OSError):
            return request(u, host)

    return follow(url, step)


def wrong_ipv4_check_only(url):
    """Looks at the A record; the client prefers the AAAA record."""

    def step(u):
        host = urlsplit(u).hostname
        if ":" not in host and not allowed(socket.gethostbyname(host)):
            raise Blocked(host)
        return request(u, host)

    return follow(url, step)


# --- mistakes rebindproof does not find --------------------------------------

_expiring = {}


def blind_verdict_expires(url):
    """The unsafe path opens only when a cached entry is older than a minute."""
    import time

    def step(u):
        host = urlsplit(u).hostname
        if host in _expiring and time.monotonic() - _expiring[host][1] > 60:
            return request(u, host)
        _expiring.setdefault(host, (checked(host)[0], time.monotonic()))
        return request(u, _expiring[host][0])

    return follow(url, step)


def blind_nat64(url):
    """Accepts 64:ff9b::/96, which reaches internal IPv4 hosts behind a NAT64 gateway."""

    def accept(address):
        ip = ipaddress.ip_address(address)
        return (ip.version == 6 and ip in ipaddress.ip_network("64:ff9b::/96")) or allowed(address)

    return follow(url, lambda u: request(u, checked(urlsplit(u).hostname, accept)[0]))
