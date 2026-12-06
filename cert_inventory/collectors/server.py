"""Records from the TLS chains servers send.

Connects only to hosts named on the command line. The connection does not
verify the chain: this inspects, it doesn't judge trust. No AIA fetching, no
redirects, nothing else is contacted.

Each host is probed up to three times, so a server holding both an ECDSA and an
RSA certificate shows both chains: TLS 1.2 offering only ECDSA suites, TLS 1.2
offering only RSA suites, then the default. TLS 1.3 gives the client no
standard-library way to ask for a key type, so a TLS 1.3-only server is
reported as "one chain seen" rather than guessed about.

Requires Python 3.13 (ssl.SSLSocket.get_unverified_chain) and `cryptography`.
"""

import ipaddress
import re
import socket
import ssl
from dataclasses import dataclass, field

from cryptography import x509

from cert_inventory import x509util
from cert_inventory.normalize import KeyInfo, normalize_key
from cert_inventory.record import Record, derive_role
from cert_inventory.rootstore import Snapshot

COLLECTOR = "server"

PROBES: tuple[tuple[str, str | None], ...] = (
    (
        "TLS 1.2, ECDSA suites",
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA",
    ),
    (
        "TLS 1.2, RSA suites",
        "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305:"
        "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:"
        "AES128-SHA:AES256-SHA",
    ),
    ("default", None),
)

PRIVATE_ROOT = "private or unknown root"

_LABEL = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?")
_NUMERIC_LABEL = re.compile(r"(?:0x[0-9A-Fa-f]*|[0-9]+)")


def _valid_hostname(host: str) -> bool:
    """Plain LDH hostname, checked label by label; no numeric IPv4 shorthands."""
    name = host[:-1] if host.endswith(".") else host
    if not 0 < len(name) <= 253:
        return False
    labels = name.split(".")
    if not all(_LABEL.fullmatch(label) for label in labels):
        return False
    # "127.1", "0x7f.1", "2130706433" resolve as addresses: refuse, so what's
    # shown is what's contacted.
    return not _NUMERIC_LABEL.fullmatch(labels[-1])


class TargetError(ValueError):
    """A host argument that isn't a hostname or IP address with optional port."""


@dataclass(frozen=True)
class Target:
    host: str
    port: int

    @property
    def label(self) -> str:
        return f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"


def parse_target(arg: str) -> Target:
    host, port = arg, 443
    if arg.startswith("["):
        m = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?", arg)
        if not m:
            raise TargetError(f"not a host: {arg!r}")
        host, port = m.group(1), int(m.group(2) or 443)
    elif arg.count(":") == 1:
        host, _, p = arg.partition(":")
        if not p.isdigit():
            raise TargetError(f"not a port: {arg!r}")
        port = int(p)
    if not 0 < port < 65536:
        raise TargetError(f"port out of range: {arg!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _valid_hostname(host):
            raise TargetError(f"not a hostname or IP address: {arg!r}") from None
    return Target(host, port)


@dataclass
class Chain:
    probe: str
    records: list[Record]
    root_status: str
    notes: list[str] = field(default_factory=list)


@dataclass
class HostResult:
    target: Target
    chains: list[Chain]
    error: str = ""
    notes: list[str] = field(default_factory=list)


def _context(ciphers: str | None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # inspect, don't judge
    if ciphers is None:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    else:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(ciphers + ":@SECLEVEL=0")
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def fetch_chain(target: Target, ciphers: str | None, timeout: float) -> list[bytes]:
    """One handshake; the DER certificates the server sent, in its order.

    Raises OSError when the host can't be reached, ssl.SSLError when the
    handshake for this probe is refused.
    """
    ctx = _context(ciphers)
    sni = None if _is_ip(target.host) else target.host
    with (
        socket.create_connection((target.host, target.port), timeout=timeout) as raw,
        ctx.wrap_socket(raw, server_hostname=sni) as tls,
    ):
        return [bytes(c) for c in (tls.get_unverified_chain() or [])]


def _record(
    target: Target,
    probe: str,
    fields: x509util.CertFields,
    where: str,
    problems: tuple[str, ...] = (),
) -> Record:
    key = normalize_key(fields.key_algorithm, fields.key_parameter)
    probs = list(problems)
    if key.problem:
        probs.append(key.problem)
    return Record(
        collector=COLLECTOR,
        source_kind="served-chain",
        host=target.label,
        location=f"{probe}; {where}",
        common_name=fields.common_name,
        issuer=fields.issuer,
        is_ca=fields.is_ca,
        self_signed=fields.self_issued,
        key=key,
        key_algorithm_raw=fields.key_algorithm,
        key_parameter_raw=fields.key_parameter,
        signing_algorithm=fields.signing_algorithm,
        key_usage=fields.key_usage,
        expires=fields.expires,
        fingerprint=fields.sha1,
        role=derive_role(fields.is_ca, fields.self_issued, fields.key_usage),
        problems=tuple(probs),
    )


def _unseen_root(target: Target, probe: str, issuer: str, why: str) -> Record:
    """A placeholder for a root that wasn't served and couldn't be looked up."""
    return Record(
        collector=COLLECTOR,
        source_kind="served-chain",
        host=target.label,
        location=f"{probe}; root not served",
        common_name="(root not served)",
        issuer=issuer,
        is_ca=True,
        self_signed=True,
        key=KeyInfo("unknown", problem=why),
        key_algorithm_raw="",
        key_parameter_raw="",
        signing_algorithm="",
        key_usage="",
        expires=None,
        fingerprint="",
        role="root CA",
        problems=(why,),
    )


def build_chain(target: Target, probe: str, ders: list[bytes], store: Snapshot) -> Chain:
    """Order the served certificates into a path and find the root.

    The leaf is the first certificate (TLS requires it). The rest are linked
    by name and signature, not by the order the server sent them. Anything
    left over is reported as served but not in the path.
    """
    records: list[Record] = []
    notes: list[str] = []
    parsed: list[tuple[x509.Certificate, x509util.CertFields]] = []
    for i, der in enumerate(ders):
        try:
            cert = x509.load_der_x509_certificate(der)
            parsed.append((cert, x509util.fields(cert)))
        except Exception as exc:  # any parse failure becomes a row, never a skip
            records.append(
                Record(
                    collector=COLLECTOR,
                    source_kind="served-chain",
                    host=target.label,
                    location=f"{probe}; served #{i}",
                    common_name="(unparseable certificate)",
                    issuer="",
                    is_ca=None,
                    self_signed=None,
                    key=KeyInfo("unknown", problem="certificate could not be parsed"),
                    key_algorithm_raw="",
                    key_parameter_raw="",
                    signing_algorithm="",
                    key_usage="",
                    expires=None,
                    fingerprint="",
                    role="unknown",
                    problems=(f"certificate could not be parsed ({exc.__class__.__name__})",),
                )
            )
    if not parsed:
        return Chain(probe, records, "no certificate parsed", ["nothing to build a path from"])

    path = [parsed[0]]
    rest = parsed[1:]
    while True:
        child = path[-1][0]
        if child.subject == child.issuer:
            break
        nxt = next((p for p in rest if x509util.issued_by(child, p[0])), None)
        if nxt is None:
            break
        path.append(nxt)
        rest.remove(nxt)

    anchor_at: int | None = None
    for depth, (_cert, f) in enumerate(path):
        where = "leaf" if depth == 0 else f"served, path depth {depth}"
        anchor = store.by_key(f) if depth > 0 else None
        if anchor is not None and anchor_at is None:
            anchor_at = depth
            where += "; key is a Chrome Root Store anchor"
        records.append(_record(target, probe, f, where))
    for _cert, f in rest:
        records.append(_record(target, probe, f, "served, not in path"))
        notes.append(f"served but not in path: {f.subject}")

    if anchor_at is not None:
        status = f"root in {store.label}"
        if anchor_at < len(path) - 1:
            notes.append(
                "a served intermediate's key is a store anchor, so Chrome may end the path "
                "there rather than at the served top"
            )
        return Chain(probe, records, status, notes)

    top_cert, top = path[-1]
    if top.self_issued:
        # The server sent a self-issued top certificate that isn't an anchor.
        return Chain(probe, records, PRIVATE_ROOT, notes)

    candidates = store.issuers_of(top_cert)
    if len(candidates) == 1:
        a = candidates[0]
        records.append(_record(target, probe, a.fields, f"root not served; from {store.label}"))
        return Chain(probe, records, f"root in {store.label}", notes)
    if len(candidates) > 1:
        why = f"{len(candidates)} store anchors could have issued the top certificate"
        records.append(_unseen_root(target, probe, top.issuer, why))
        return Chain(probe, records, "root ambiguous", notes)
    records.append(
        _unseen_root(target, probe, top.issuer, f"{PRIVATE_ROOT}: issuer not in {store.label}")
    )
    return Chain(probe, records, PRIVATE_ROOT, notes)


def collect(target: Target, store: Snapshot, timeout: float = 10.0) -> HostResult:
    result = HostResult(target, [])
    seen: set[tuple[bytes, ...]] = set()
    seen_leaves: set[bytes] = set()
    refused: list[str] = []
    for probe, ciphers in PROBES:
        try:
            ders = fetch_chain(target, ciphers, timeout)
        except ssl.SSLError as exc:
            refused.append(f"{probe}: handshake refused ({exc.reason or exc.__class__.__name__})")
            continue
        except (OSError, UnicodeError, ValueError) as exc:
            if result.chains:
                # A chain was already read; keep it and say this probe failed.
                result.notes.append(f"{probe}: couldn't connect ({exc.__class__.__name__})")
                continue
            result.error = f"couldn't connect: {exc.__class__.__name__}"
            result.notes.extend(refused)
            return result
        # Skip only an identical chain. The same leaf with different
        # intermediates is kept, so every certificate served gets a row.
        if not ders or tuple(ders) in seen:
            continue
        if ders[0] in seen_leaves:
            result.notes.append(f"{probe}: same leaf as an earlier probe, different chain")
        seen.add(tuple(ders))
        seen_leaves.add(ders[0])
        result.chains.append(build_chain(target, probe, ders, store))

    result.notes.extend(refused)
    if not result.chains:
        result.error = "no handshake succeeded"
    elif len(result.chains) == 1:
        tls12 = [p for p, c in PROBES if c is not None]
        if all(any(r.startswith(p) for r in refused) for p in tls12):
            result.notes.append(
                "one chain seen: TLS 1.2 refused, so the tool can't ask for the other key "
                "type; the server may hold another certificate"
            )
        else:
            result.notes.append("one chain seen")
    return result
