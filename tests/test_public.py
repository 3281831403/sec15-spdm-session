"""Public smoke tests for the SPDM session exercise."""

from __future__ import annotations

import hashlib

import pytest

from spdmsess import (
    STAGES,
    binding,
    heartbeat,
    negotiate,
    parse_capabilities,
    profile,
    transcript,
)

CANON = ("chunk", "heartbeat", "key_exchange", "mutual_auth", "psk")
R1 = hashlib.sha256(b"requester-random").hexdigest()[:32]
R2 = hashlib.sha256(b"responder-random").hexdigest()[:32]
SID = hashlib.sha256(b"session-id").hexdigest()[:8]
V = "1.2"


def expected_transcript(caps, requester=R1, responder=R2, version=V):
    ordered = [item for item in CANON if item in caps]
    return "|".join((version, "+".join(ordered), requester, responder))


def expected_binding(caps, requester=R1, responder=R2, version=V):
    material = "spdm-binding|" + expected_transcript(caps, requester, responder, version)
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def exchange(caps, requester=R1, responder=R2, version=V):
    return {
        "version": version,
        "capabilities": list(caps),
        "requester_random": requester,
        "responder_random": responder,
    }


def test_profile_and_version_negotiation():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["versions"] == ["1.0", "1.1", "1.2"]
    assert prof["max_offer"] == 4
    assert negotiate(["1.0", "1.2"], ["1.0", "1.2"]) == "1.2"
    assert negotiate(["1.0"], ["1.0", "1.2"]) == "1.0"
    with pytest.raises(ValueError):
        negotiate(["1.2"], ["1.1"])
    with pytest.raises(ValueError):
        negotiate(["1.2", "1.2"], ["1.2"])


def test_capability_validation():
    folded = parse_capabilities(["heartbeat", "key_exchange"], "1.2")
    assert folded["flags"] == ["heartbeat", "key_exchange"]
    assert folded["heartbeat"] is True and folded["psk"] is False
    assert parse_capabilities(["key_exchange", "psk"], "1.1")["psk"] is True
    with pytest.raises(ValueError):
        parse_capabilities(["key_exchange", "psk"], "1.0")
    with pytest.raises(ValueError):
        parse_capabilities(["key_exchange", "unknown"])
    with pytest.raises(ValueError):
        parse_capabilities(["heartbeat"])


def test_transcript_layout():
    caps = ("psk", "key_exchange", "heartbeat")
    assert transcript(exchange(caps)) == expected_transcript(caps)
    with pytest.raises(ValueError):
        transcript(exchange(caps, requester=R1.upper()))
    with pytest.raises(ValueError):
        transcript(exchange(caps, responder=R1))


def test_binding_vector():
    caps = ("mutual_auth", "key_exchange")
    got = binding(exchange(caps))
    assert got == expected_binding(caps)
    assert len(got) == 64
    assert got == binding(exchange(caps))


def test_heartbeat_limits():
    session = {"state": "established", "key": "ab" * 32}
    alive = heartbeat(session, {"last": 100, "now": 160, "sequence": 7})
    assert alive["state"] == "alive" and alive["sequence"] == 8
    assert alive["key"] == session["key"] and alive["limit"] == 60
    expired = heartbeat(session, {"last": 100, "now": 161, "sequence": 7})
    assert expired["state"] == "expired"
    assert expired["key"] == "" and expired["sequence"] == 0