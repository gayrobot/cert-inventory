"""Checks on the repo itself: network guard, pinned hooks and actions."""

import re
import socket
from pathlib import Path

import pytest

from tests.conftest import OutboundNetworkError

ROOT = Path(__file__).resolve().parent.parent


def test_outbound_connection_is_refused() -> None:
    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s,
        pytest.raises(OutboundNetworkError),
    ):
        s.connect(("192.0.2.1", 443))  # TEST-NET-1, never routed


def test_loopback_connection_is_allowed() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.connect(server.getsockname())


def test_precommit_remote_repos_are_pinned_to_full_shas() -> None:
    text = (ROOT / ".pre-commit-config.yaml").read_text()
    repos = re.findall(r"-\s*repo:\s*(\S+)", text)
    revs = re.findall(r"rev:\s*(\S+)", text)
    remote = [r for r in repos if r not in ("local", "meta")]
    assert len(revs) == len(remote)
    for rev in revs:
        assert re.fullmatch(r"[0-9a-f]{40}", rev), rev


def test_workflow_actions_are_pinned_to_full_shas() -> None:
    for wf in (ROOT / ".github" / "workflows").glob("*.yml"):
        for ref in re.findall(r"uses:\s*(\S+)", wf.read_text()):
            assert re.fullmatch(r"[^@]+@[0-9a-f]{40}", ref), f"{wf.name}: {ref}"
