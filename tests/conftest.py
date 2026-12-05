"""Shared test setup.

Every test runs with outbound network refused: a socket may connect only to a
loopback address. P3's server-chain tests serve generated chains on loopback.
"""

import ipaddress
import socket
from collections.abc import Iterator
from typing import Any

import pytest


class OutboundNetworkError(RuntimeError):
    """A test tried to reach something other than loopback."""


def _is_loopback(address: Any) -> bool:
    if isinstance(address, str):
        # AF_UNIX path: local by definition.
        return True
    if not (isinstance(address, tuple) and address):
        return False
    host = address[0]
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def _no_outbound_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex

    def guarded_connect(self: socket.socket, address: Any) -> None:
        if not _is_loopback(address):
            raise OutboundNetworkError(f"tests may not connect to {address!r}")
        real_connect(self, address)

    def guarded_connect_ex(self: socket.socket, address: Any) -> int:
        if not _is_loopback(address):
            raise OutboundNetworkError(f"tests may not connect to {address!r}")
        return real_connect_ex(self, address)

    real_getaddrinfo = socket.getaddrinfo

    def guarded_getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
        if host is not None and not _is_loopback((host if isinstance(host, str) else "",)):
            raise OutboundNetworkError(f"tests may not resolve {host!r}")
        return real_getaddrinfo(host, *args, **kwargs)

    def refuse_lookup(host: Any, *args: Any, **kwargs: Any) -> Any:
        raise OutboundNetworkError(f"tests may not resolve {host!r}")

    def guarded_sendto(self: socket.socket, data: Any, *args: Any) -> int:
        address = args[-1]
        if not _is_loopback(address):
            raise OutboundNetworkError(f"tests may not send to {address!r}")
        return real_sendto(self, data, *args)

    real_sendto = socket.socket.sendto
    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
    monkeypatch.setattr(socket.socket, "sendto", guarded_sendto)
    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)
    monkeypatch.setattr(socket, "gethostbyname", refuse_lookup)
    monkeypatch.setattr(socket, "gethostbyname_ex", refuse_lookup)
    yield
