"""SPDM session establishment: negotiation, transcript binding, key schedule."""

from __future__ import annotations

import hashlib

__all__ = (
    "CAPABILITIES",
    "HEARTBEAT_LIMIT",
    "POLICIES",
    "STAGES",
    "VERSIONS",
    "binding",
    "derive_key",
    "heartbeat",
    "negotiate",
    "open_session",
    "parse_capabilities",
    "profile",
    "transcript",
)

ERROR = "invalid spdm session"
STAGES = ("version", "capability", "key", "binding", "session")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
VERSIONS = ("1.0", "1.1", "1.2")
CAPABILITIES = ("chunk", "heartbeat", "key_exchange", "mutual_auth", "psk")
MAX_OFFER = 4
MAX_FLAGS = 5
HEX = frozenset("0123456789abcdef")
LABELS = {"aead": "spdm-session-aead", "mac": "spdm-session-mac"}
POLICY_LABEL = {"strict": "aead", "relaxed": "mac"}
HEARTBEAT_LIMIT = {"strict": 60, "relaxed": 300}
EXCHANGE_FIELDS = frozenset(
    {"version", "capabilities", "requester_random", "responder_random"}
)
REQUEST_FIELDS = frozenset(
    {
        "offer",
        "supported",
        "capabilities",
        "requester_random",
        "responder_random",
        "session_id",
        "binding",
    }
)
TICK_FIELDS = frozenset({"last", "now", "sequence"})


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _random(value):
    text = _hex(value, 32)
    if set(text) == {"0"}:
        raise ValueError(ERROR)
    return text


def _version(value):
    if not isinstance(value, str) or value not in VERSIONS:
        raise ValueError(ERROR)
    return value


def _rank(version):
    return VERSIONS.index(version)


def _count(value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(ERROR)
    return value


def _listing(values, limit):
    if not isinstance(values, (list, tuple)):
        raise ValueError(ERROR)
    if not 1 <= len(values) <= limit:
        raise ValueError(ERROR)
    items = []
    for item in values:
        _version(item)
        if item in items:
            raise ValueError(ERROR)
        items.append(item)
    return items


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary, the stages and the negotiation budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "versions": list(VERSIONS),
        "capabilities": list(CAPABILITIES),
        "max_offer": MAX_OFFER,
        "max_flags": MAX_FLAGS,
        "heartbeat_limit": dict(HEARTBEAT_LIMIT),
    }


def negotiate(offer, supported=VERSIONS):
    """Pick the highest version both sides list."""
    offered = _listing(offer, MAX_OFFER)
    agreed = _listing(supported, MAX_OFFER)
    common = [item for item in VERSIONS if item in offered and item in agreed]
    if not common:
        raise ValueError(ERROR)
    return common[-1]


def parse_capabilities(flags, version=VERSIONS[-1]):
    """Validate one capability list against a negotiated version."""
    current = _version(version)
    if not isinstance(flags, (list, tuple)):
        raise ValueError(ERROR)
    if not 1 <= len(flags) <= MAX_FLAGS:
        raise ValueError(ERROR)
    chosen = set()
    for flag in flags:
        if not isinstance(flag, str) or flag not in CAPABILITIES:
            raise ValueError(ERROR)
        if flag in chosen:
            raise ValueError(ERROR)
        chosen.add(flag)
    if "key_exchange" not in chosen:
        raise ValueError(ERROR)
    if "psk" in chosen and _rank(current) < _rank("1.1"):
        raise ValueError(ERROR)
    ordered = [flag for flag in CAPABILITIES if flag in chosen]
    return {
        "version": current,
        "flags": ordered,
        "psk": "psk" in chosen,
        "heartbeat": "heartbeat" in chosen,
        "mutual_auth": "mutual_auth" in chosen,
    }


def transcript(exchange):
    """Join the negotiated exchange into its canonical transcript form."""
    if not isinstance(exchange, dict) or set(exchange) != EXCHANGE_FIELDS:
        raise ValueError(ERROR)
    version = _version(exchange["version"])
    caps = parse_capabilities(exchange["capabilities"], version)
    requester = _random(exchange["requester_random"])
    responder = _random(exchange["responder_random"])
    if requester == responder:
        raise ValueError(ERROR)
    joined = "+".join(caps["flags"])
    return "|".join((version, joined, requester, responder))


def binding(exchange):
    """Fold the transcript into the binding octets."""
    material = "spdm-binding|" + transcript(exchange)
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def derive_key(exchange, policy=DEFAULT_POLICY):
    """Derive the session key for one policy label."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    label = LABELS[POLICY_LABEL[policy]]
    material = "|".join((label, _version(exchange["version"]), binding(exchange)))
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "version": "",
        "session": "",
        "key": "",
        "confirmed": False,
    }


def open_session(request, policy=DEFAULT_POLICY):
    """Walk version, capability, key, binding and session."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
        raise ValueError(ERROR)
    try:
        version = negotiate(request["offer"], request["supported"])
    except (ValueError, TypeError):
        return _reject("version", "version_unsupported")
    try:
        parse_capabilities(request["capabilities"], version)
    except (ValueError, TypeError):
        return _reject("capability", "capability_invalid")
    try:
        requester = _random(request["requester_random"])
        responder = _random(request["responder_random"])
        if requester == responder:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("key", "key_invalid")
    exchange = {
        "version": version,
        "capabilities": request["capabilities"],
        "requester_random": requester,
        "responder_random": responder,
    }
    try:
        claimed = _hex(request["binding"], 64)
        if claimed != binding(exchange):
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("binding", "binding_mismatch")
    try:
        session_id = _hex(request["session_id"], 8)
        if set(session_id) == {"0"}:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("session", "session_invalid")
    return {
        "state": "established",
        "stage": "session",
        "reason": "",
        "stages": list(STAGES[:5]),
        "version": version,
        "session": session_id,
        "key": derive_key(exchange, policy),
        "confirmed": True,
    }


def heartbeat(session, tick, policy=DEFAULT_POLICY):
    """Advance one heartbeat interval and expire stale sessions."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(session, dict) or session.get("state") != "established":
        raise ValueError(ERROR)
    if not isinstance(tick, dict) or set(tick) != TICK_FIELDS:
        raise ValueError(ERROR)
    last = _count(tick["last"])
    now = _count(tick["now"])
    sequence = _count(tick["sequence"])
    if now < last:
        raise ValueError(ERROR)
    elapsed = now - last
    limit = HEARTBEAT_LIMIT[policy]
    if elapsed > limit:
        return {
            "state": "expired",
            "sequence": 0,
            "key": "",
            "elapsed": elapsed,
            "limit": limit,
        }
    return {
        "state": "alive",
        "sequence": sequence + 1,
        "key": session["key"],
        "elapsed": elapsed,
        "limit": limit,
    }