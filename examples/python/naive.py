"""WRONG on purpose: checks the name, then lets the HTTP client resolve it again."""

import ipaddress
import socket
import urllib.request
from urllib.parse import urlsplit


def fetch(url):
    host = urlsplit(url).hostname
    for info in socket.getaddrinfo(host, 80, type=socket.SOCK_STREAM):
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise ValueError(f"blocked: {host} is {info[4][0]}")
    return urllib.request.urlopen(url, timeout=5).read()
