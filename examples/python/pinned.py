"""A guard that holds: one lookup per hop, every address checked, the checked one connected to.

Plain HTTP only, to keep it short. For HTTPS, wrap the socket with server_hostname set to
the original name, so that the certificate is still checked against that name.
"""

import http.client
import ipaddress
import socket
from urllib.parse import urljoin, urlsplit


def public_address(host):
    addresses = [i[4][0] for i in socket.getaddrinfo(host, 80, type=socket.SOCK_STREAM)]
    for address in addresses:
        ip = ipaddress.ip_address(address)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        nat64 = ip.version == 6 and ip in ipaddress.ip_network("64:ff9b::/96")  # holds an IPv4 address
        if nat64 or not ip.is_global or ip.is_multicast:
            raise ValueError(f"blocked: {host} is {address}")
    return addresses[0]


def fetch(url, max_hops=5):
    for _ in range(max_hops):
        parts = urlsplit(url)
        if parts.scheme != "http" or not parts.hostname:
            raise ValueError("blocked: only http URLs")
        connection = http.client.HTTPConnection(public_address(parts.hostname), parts.port or 80, timeout=5)
        try:
            path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            connection.request("GET", path, headers={"Host": parts.netloc})
            response = connection.getresponse()
            location = response.getheader("Location")
            if response.status not in (301, 302, 303, 307, 308) or not location:
                return response.read()
        finally:
            connection.close()
        url = urljoin(url, location)
    raise ValueError("blocked: too many redirects")
