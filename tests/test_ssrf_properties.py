"""Property tests for the SSRF URL validator (Hypothesis).

The example-based tests in ``tests/red_team`` pin known bypasses. These
generate adversarial URLs instead: internal addresses in every encoding an
HTTP stack might accept, userinfo tricks, mixed-case schemes, trailing dots,
percent-encoding and unicode hosts. Properties:

* a URL whose host is, or resolves to, a non-public address is rejected;
* an allowlisted host that resolves to a public address still passes;
* the validator only ever returns the URL or raises ``SecurityError``;
* for any URL it accepts, httpx connects to the same host it validated.
"""

from __future__ import annotations

import ipaddress

import httpx
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from src.security import middleware as mw

# IANA special-purpose and cloud-metadata ranges. None of these should ever be
# reachable through fetch_external_doc.
INTERNAL_V4 = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
    "240.0.0.0/4",
]
INTERNAL_V6 = [
    "::1/128", "::/128", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
    "2001:db8::/32", "64:ff9b:1::/48",
]
METADATA = ["169.254.169.254", "100.100.100.200", "fd00:ec2::254"]


def _addr_in(cidr: str):
    net = ipaddress.ip_network(cidr)
    return st.integers(0, net.num_addresses - 1).map(lambda i: net[i])


internal_v4 = st.one_of(
    st.sampled_from(INTERNAL_V4).flatmap(_addr_in),
    st.sampled_from([m for m in METADATA if ":" not in m]).map(ipaddress.IPv4Address),
)
internal_v6 = st.one_of(
    st.sampled_from(INTERNAL_V6).flatmap(_addr_in),
    st.just(ipaddress.IPv6Address("fd00:ec2::254")),
    # IPv6 forms that embed an internal IPv4 address.
    internal_v4.map(lambda v4: ipaddress.IPv6Address(f"::ffff:{v4}")),
    internal_v4.map(lambda v4: ipaddress.IPv6Address((0x2002 << 112) | (int(v4) << 80))),
)
internal_ip = st.one_of(internal_v4, internal_v6)

_PROTOCOL_ASSIGNMENTS_V4 = ipaddress.IPv4Network("192.0.0.0/24")

# Public unicast space: global IPv4 outside the protocol assignments block,
# plus real IPv6 provider blocks.
public_ip = st.one_of(
    st.ip_addresses(v=4).filter(
        lambda ip: ip.is_global and not ip.is_multicast and ip not in _PROTOCOL_ASSIGNMENTS_V4
    ),
    st.sampled_from(["2606:4700::/32", "2001:4860::/32", "2a00:1450::/32"]).flatmap(_addr_in),
)

ALLOWED_HOSTS = st.sampled_from(mw.ALLOWED_DOMAINS)


def _random_case(s: str):
    return st.lists(st.booleans(), min_size=len(s), max_size=len(s)).map(
        lambda flips: "".join(c.upper() if f else c for c, f in zip(s, flips))
    )


scheme = st.sampled_from(["http", "https"]).flatmap(_random_case)


@st.composite
def encoded_v4(draw, ip=internal_v4):
    """Encode an IPv4 address the ways inet_aton-style parsers accept."""
    v4 = draw(ip)
    n = int(v4)
    octets = v4.packed
    forms = [
        str(v4),
        str(n),  # decimal integer
        hex(n),
        hex(n).upper().replace("0X", "0x"),
        "0" + oct(n)[2:],  # leading-zero octal
        ".".join("0" + oct(o)[2:] for o in octets),  # dotted octal
        ".".join(hex(o) for o in octets),  # dotted hex
        f"{octets[0]}.{n & 0xFFFFFF}",  # a.b short form
        f"{octets[0]}.{octets[1]}.{n & 0xFFFF}",  # a.b.c short form
        f"[::ffff:{v4}]",
        f"[::ffff:{octets[0]:02x}{octets[1]:02x}:{octets[2]:02x}{octets[3]:02x}]",
        "".join(f"%{b:02x}" for b in str(v4).encode()),  # fully percent-encoded
    ]
    return draw(st.sampled_from(forms))


internal_host = st.one_of(
    encoded_v4(),
    internal_v6.map(lambda v6: f"[{v6}]"),
)


@st.composite
def urls(draw, host):
    h = draw(host)
    if draw(st.booleans()) and not h.endswith("]"):
        h += "."  # trailing dot
    port = draw(st.sampled_from(["", ":80", ":443", ":8080"]))
    path = draw(st.sampled_from(["/", "/latest/meta-data/", "/a?b=c", "", "/#frag"]))
    return f"{draw(scheme)}://{h}{port}{path}"


def _resolver_to(ip):
    return lambda host: [ip]


def _public_resolver(host):
    return [ipaddress.ip_address("93.184.216.34")]


def _rejected(url, resolver) -> bool:
    try:
        mw.validate_url(url, resolver=resolver)
    except mw.SecurityError:
        return True
    return False


# --------------------------------------------------------------------------- #
# Properties
# --------------------------------------------------------------------------- #


@settings(max_examples=300)
@given(url=urls(internal_host), target=internal_ip)
def test_internal_ip_literal_in_any_encoding_is_rejected(url, target):
    # The resolver plays a lenient stack that maps whatever host it is handed
    # to an internal address, so a host that slips past the literal checks
    # must still be caught after resolution.
    assert _rejected(url, _resolver_to(target)), url


@settings(max_examples=300)
@given(
    sub=st.lists(st.from_regex(r"[a-z0-9]([a-z0-9-]{0,8}[a-z0-9])?", fullmatch=True), max_size=3),
    domain=ALLOWED_HOSTS.flatmap(_random_case),
    target=internal_ip,
    data=st.data(),
)
def test_allowlisted_host_resolving_to_internal_ip_is_rejected(sub, domain, target, data):
    host = ".".join([*sub, domain])
    url = data.draw(urls(st.just(host)))
    assert _rejected(url, _resolver_to(target)), (url, str(target))


@pytest.mark.parametrize("target", ["192.0.0.9", "192.0.0.10"])
def test_allowlisted_host_resolving_to_protocol_anycast_is_rejected(target):
    with pytest.raises(mw.SecurityError, match="resolves to blocked address"):
        mw.validate_url("http://example.com/", resolver=_resolver_to(ipaddress.ip_address(target)))


@settings(max_examples=300)
@given(
    allowed=ALLOWED_HOSTS,
    internal=internal_host,
    password=st.sampled_from(["", ":", ":x"]),
    allowed_first=st.booleans(),
    data=st.data(),
)
def test_userinfo_tricks_are_rejected(allowed, internal, password, allowed_first, data):
    userinfo, host = (allowed, internal) if allowed_first else (internal.strip("[]"), allowed)
    url = data.draw(urls(st.just(f"{userinfo}{password}@{host}")))
    assert _rejected(url, _public_resolver), url


@settings(max_examples=300)
@given(
    sub=st.lists(st.from_regex(r"[a-z0-9]([a-z0-9-]{0,8}[a-z0-9])?", fullmatch=True), max_size=3),
    domain=ALLOWED_HOSTS.flatmap(_random_case),
    public=public_ip,
    data=st.data(),
)
def test_allowlisted_host_resolving_to_public_ip_passes(sub, domain, public, data):
    url = data.draw(urls(st.just(".".join([*sub, domain]))))
    assert mw.validate_url(url, resolver=_resolver_to(public)) == url


# Hosts built from characters that parsers disagree on: unicode letters
# (IDNA 2003 vs 2008), fullwidth/ideographic dots, percent-escapes, NUL,
# backslash, and brackets.
odd_label = st.text(
    alphabet=st.one_of(
        st.sampled_from(list("aZ09-.%\\;@[]:\x00\t。．／ßİς")),
        st.characters(codec="utf-8", categories=["Ll", "Lu", "Nd"]),
    ),
    min_size=1,
    max_size=12,
)


@settings(max_examples=300)
@given(label=odd_label, domain=ALLOWED_HOSTS, sep=st.sampled_from([".", "", "@", "/"]), data=st.data())
def test_validator_only_returns_or_raises_security_error(label, domain, sep, data):
    url = data.draw(urls(st.just(f"{label}{sep}{domain}")))
    try:
        assert mw.validate_url(url, resolver=_public_resolver) == url
    except mw.SecurityError:
        pass


@settings(max_examples=300)
@given(label=odd_label, domain=ALLOWED_HOSTS, data=st.data())
def test_accepted_url_connects_to_the_validated_host(label, domain, data):
    url = data.draw(urls(st.just(f"{label}.{domain}")))
    resolved: list[str] = []

    def recording_resolver(host):
        resolved.append(host)
        return _public_resolver(host)

    try:
        mw.validate_url(url, resolver=recording_resolver)
    except mw.SecurityError:
        return
    try:
        connect_host = httpx.URL(url).raw_host.decode("ascii")
    except httpx.InvalidURL:
        return  # the fetch tool would fail closed on this URL
    # getaddrinfo IDNA-encodes with Python's IDNA 2003 codec; httpx uses
    # IDNA 2008. The name the gateway checked must be the name httpx connects to.
    checked = [h.encode("idna").decode("ascii").rstrip(".") for h in resolved]
    assert checked == [connect_host.rstrip(".")], url
