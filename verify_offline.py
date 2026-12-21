#!/usr/bin/env python3
"""Stage 3 offline evidence-pack verifier (Fixes #1-#5). Standalone.

Verification contract (what exit 0 means):
  * Every artifact listed in manifest.json hashes to its listed SHA-256 and
    carries its canonical kind; unlisted files are findings.
  * The CFO mandate's 3-way custody separation verifies (issuer != witness
    != caller), under optional --policy-cfo-kid / --policy-receipt-kid pins.
  * The numbered notebook hash-chain and hourly stubs verify (seq, prev
    links, quiet hours, two-notebooks, tail truncation), each entry/stub
    replayed against the mandate version it claims.
  * Fix #4 (keys/receipt_key_history.json present): keys are pinned by the
    ordered history; mandate_seq never rolls back; revocation timing is
    decided by the anchored stub time (3-state: clean / disputed / revoked).
  * Fix #5: anchor times come from real OpenTimestamps (.ots) proofs over
    the stub/mandate digests plus 80-byte Bitcoin block headers (merkle
    root + proof-of-work target checked offline; nTime is the anchor time).
    Synthetic .anchor.json fixtures are REFUSED unless
    --allow-fixture-anchors is passed (then WARN_FIXTURE_ANCHOR_MODE is
    always emitted). --allow-synthetic-pow waives the PoW target check for
    local test headers only (WARN_SYNTHETIC_POW_MODE always emitted).

Honesty boundary: cryptographic checks prove signature integrity and
pre-anchor existence only. They never prove a live key was not silently
copied before discovery; bank reconciliation remains the backstop. Exit 0
is mechanical consistency, not a compliance grade. A Bitcoin attestation
without its supplied 80-byte header is reported
bitcoin_attestation_claimed_unverified_offline and is NEVER used as a
proven timestamp.

Run: python verify_offline.py [PACK_DIR] [--format text|json]
     [--external-stubs-dir DIR] [--external-mandates-dir DIR]
     [--bitcoin-headers PATH] [--allow-fixture-anchors]
     [--allow-synthetic-pow]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import struct
import sys
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
# === Section 1: constants and error codes ==================================

V = 1
OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
OTS_BTC_ATTEST_TAG = bytes.fromhex("0588960d73d71901")
OTS_PENDING_ATTEST_TAG = bytes.fromhex("83dfe30d2ef90c8e")
OTS_CRYPTO_OPS = {0x02: ("sha1", 20), 0x03: ("ripemd160", 20),
                  0x08: ("sha256", 32), 0x67: ("keccak256", 32)}
# Fix #5 error/warning codes (all fail-closed except WARN_* markers):
#   ERR_OTS_INVALID, ERR_OTS_TARGET_MISMATCH, ERR_OTS_HEADER_MISMATCH,
#   ERR_OTS_HEADER_POW_INVALID, ERR_OTS_UNCONFIRMED,
#   ERR_FIXTURE_ANCHOR_DISALLOWED, WARN_FIXTURE_ANCHOR_MODE,
#   WARN_SYNTHETIC_POW_MODE
KNOWN_RECEIPT_TYP = ("metrecept-receipt+jws", "ohm-receipt+jws")
ATTEST_TYP = "metrecept-attest+jws"
AMOUNT_RE = re.compile(r"^(0|[1-9][0-9]*)\.([0-9]{2})$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MANDATE_TYP = "metrecept-mandate+jws"
NOTEBOOK_TYP = "metrecept-notebook-entry+jws"
STUB_TYP = "metrecept-hourly-stub+jws"
WITNESS_ROLE = "independent_witness"
MANDATE_ROLE = "insured_mandate_authority"
CALLER2_ROLE = "payment_caller"
ZERO64 = "0" * 64
HOUR_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}Z$")
MANDATE_PAYLOAD_KEYS = (
    "v", "mandate_id", "mandate_sha256", "insured_id", "signer_role",
    "effective_from_utc", "effective_until_utc", "max_single_payment_gbp",
)
MANDATE_V2_PAYLOAD_KEYS = MANDATE_PAYLOAD_KEYS + ("mandate_seq", "prev_mandate_sha256", "authorized_caller_kids")
ENTRY_BASE_KEYS = {
    "v", "tenant_sha256", "seq", "prev_entry_sha256", "entry_kind",
    "hour_utc", "iat", "mandate_sha256",
}
ENTRY_EXTRA_KEYS = {
    "allow": {"control_check_sha256", "receipt_sha256", "end_to_end_id", "amount_gbp", "currency"},
    "deny": {"control_check_sha256", "end_to_end_id", "reason_code", "amount_gbp", "currency"},
    "heartbeat": {"crossings_in_hour"},
}
ENTRY_FIX4_KEYS = {"mandate_seq", "payee_id", "caller_kid"}
STUB_PAYLOAD_KEYS = {
    "v", "tenant_sha256", "hour_utc", "last_seq", "last_entry_sha256",
    "prev_stub_sha256", "entries_in_hour", "crossings_in_hour", "iat",
}
STUB_FIX4_KEYS = {"mandate_seq", "active_receipt_kid", "next_kid_sha256"}
RECEIPT_KEY_HISTORY_KEYS = {"tenant_sha256", "keys"}
RECEIPT_KEY_RECORD_KEYS = {
    "key_seq", "jwk", "status", "active_from_utc", "retired_at_utc",
    "suspected_compromise_utc", "revoked_at_utc", "next_kid_sha256",
}
RECEIPT_JWK_KEYS = {"crv", "kid", "kty", "role", "x"}
STUB_ANCHOR_KEYS = {"stub_sha256", "anchor_type", "external_anchor_utc"}
MANDATE_ANCHOR_KEYS = {"external_anchor_utc", "mandate_sha256"}
MANDATE_VERSION_RE = re.compile(r"^mandate/mandate_([0-9]{4})\.(jws|json)$")
STUB_KIND = "stub_anchor"            # .anchor.json fixture files only
STUB_OTS_KIND = "stub_ots_proof"     # .ots detached proofs over stub digests
MANDATE_OTS_KIND = "mandate_ots_proof"  # .ots proofs over mandate JWS digests
BTC_HEADERS_KIND = "bitcoin_headers"
NOT_ESTABLISHED_STAGE3 = [
    "Bundled JWKS proves signature consistency, not the legal identity or custody of the signer.",
    "The CFO approver and the mandate authority are self-asserted.",
    "Control evaluation is performed by the synthetic scenario harness, not a shipped Metrecept payment governor.",
    "The bank statement is a synthetic external assertion, not independently authenticated bank evidence.",
    "A sealed leaf list can reveal unexplained coverage gaps; it cannot identify missing payload contents before later reveal.",
    "No offline pack can prove the absence of every out-of-band route around the witnessed pipe.",
    "No artifact proves inline prevention or kill-switch effectiveness.",
    "The offline verifier does not parse the OpenTimestamps timestamp path; a Bitcoin block-header attestation is carried by the container, and confirmation requires the standard OpenTimestamps client against a Bitcoin block header.",
    "That the presented notebook is the client's only notebook: only the stubs cross-check presented against each other (two-notebooks) and against the presented notebook tail (tail-truncation).",
]
ANCHORS_OFFLINE_NOTE = (
    "OpenTimestamps (.ots) detached proofs are parsed offline; Bitcoin anchor "
    "times are taken from supplied 80-byte block headers (merkle root and "
    "proof-of-work target checked) or are reported unverified when the header "
    "was not supplied."
)
SUFFICIENCY_NOTE = (
    "The verifier establishes mechanical consistency only; whether this evidence "
    "is sufficient is for the reader to decide."
)
HONESTY_STATEMENT_FIX4 = (
    "Cryptographic checks prove signature integrity and pre-anchor existence "
    "only; they never prove that a live key was not silently copied before "
    "discovery. Bank reconciliation remains the non-cryptographic backstop."
)

# === Section 2: core primitives =========================================

class EvidenceError(Exception):
    """Evidence that cannot be read as the shape it claims to be."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(detail)

class Find:
    """Mechanical integrity findings: any entry makes the run exit 1."""

    def __init__(self) -> None:
        self.items: list[dict[str, str]] = []

    def add(self, code: str, detail: str) -> None:
        self.items.append({"code": code, "detail": detail})

    def codes(self) -> list[str]:
        return sorted({f["code"] for f in self.items})

def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

def b64u(text: bytes) -> str:
    return base64.urlsafe_b64encode(text).rstrip(b"=").decode("ascii")

def canonical_compact(obj: Any) -> bytes:
    """Sorted compact UTF-8 JSON with non-ASCII unescaped."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def load_jws(text: str) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    parts = (text or "").strip().split(".")
    if len(parts) != 3 or not all(parts):
        raise EvidenceError("SCHEMA_INVALID", "not a compact JWS")
    try:
        header = json.loads(b64u_decode(parts[0]))
        payload = json.loads(b64u_decode(parts[1]))
        sig = b64u_decode(parts[2])
    except Exception as exc:  # noqa: BLE001 - any decode failure is malformed evidence
        raise EvidenceError("SCHEMA_INVALID", f"JWS segments do not decode: {exc}") from None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise EvidenceError("SCHEMA_INVALID", "JWS header and payload must be JSON objects")
    return header, payload, (parts[0] + "." + parts[1]).encode("ascii"), sig

def thumbprint(jwk: dict[str, Any]) -> str:
    """RFC 7638 over the OKP required members only: crv, kty, x."""
    members = {"crv": jwk.get("crv"), "kty": jwk.get("kty"), "x": jwk.get("x")}
    canonical = json.dumps(members, separators=(",", ":"), sort_keys=True)
    return b64u(hashlib.sha256(canonical.encode("ascii")).digest())

def parse_json(data: bytes, label: str) -> dict[str, Any]:
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceError("MALFORMED_JSON", f"{label}: {exc}") from None
    if not isinstance(obj, dict):
        raise EvidenceError("SCHEMA_INVALID", f"{label}: top-level value must be an object")
    return obj

def parse_amount(text: Any, label: str) -> Decimal:
    if not isinstance(text, str) or not AMOUNT_RE.match(text):
        raise EvidenceError(
            "SCHEMA_INVALID", f"{label}: amount must be a string with exactly two decimals"
        )
    try:
        return Decimal(text)
    except InvalidOperation:  # pragma: no cover - regex already rejects this
        raise EvidenceError("SCHEMA_INVALID", f"{label}: amount is not a decimal") from None

def require(cond: bool, detail: str, code: str = "SCHEMA_INVALID") -> None:
    if not cond:
        raise EvidenceError(code, detail)

def _keys_from_jwks(jwks_doc: dict[str, Any]) -> dict[str, Ed25519PublicKey]:
    keys: dict[str, Ed25519PublicKey] = {}
    for jwk in jwks_doc.get("keys") or []:
        if (
            isinstance(jwk, dict)
            and jwk.get("kty") == "OKP"
            and jwk.get("crv") == "Ed25519"
            and isinstance(jwk.get("kid"), str)
            and isinstance(jwk.get("x"), str)
        ):
            if jwk["kid"] in keys:
                raise EvidenceError("DUPLICATE_JWKS_KEY_ID", f"jwks.json: duplicate kid {jwk['kid']!r}")
            try:
                keys[jwk["kid"]] = Ed25519PublicKey.from_public_bytes(b64u_decode(jwk["x"]))
            except Exception as exc:  # noqa: BLE001 - malformed JWK is malformed evidence
                raise EvidenceError("SCHEMA_INVALID", f"jwks.json: unusable key {jwk.get('kid')!r}: {exc}") from None
    return keys

def _load_single_jwk(data: bytes, label: str, expected_role: str) -> tuple[dict[str, Any], Ed25519PublicKey, bytes]:
    doc = parse_json(data, label)
    require(doc.get("kty") == "OKP" and doc.get("crv") == "Ed25519", f"{label}: must be an OKP Ed25519 key")
    require(isinstance(doc.get("kid"), str) and bool(doc["kid"]), f"{label}: kid missing")
    require(doc.get("role") == expected_role, f"{label}: role must be {expected_role!r}")
    require(isinstance(doc.get("x"), str) and bool(doc["x"]), f"{label}: x missing")
    require(doc["kid"] == thumbprint(doc), f"{label}: kid must be the RFC 7638 thumbprint of x")
    try:
        raw = b64u_decode(doc["x"])
        pub = Ed25519PublicKey.from_public_bytes(raw)
    except Exception as exc:  # noqa: BLE001 - malformed JWK is malformed evidence
        raise EvidenceError("SCHEMA_INVALID", f"{label}: unusable public key: {exc}") from None
    require(len(raw) == 32, f"{label}: Ed25519 public key must be 32 bytes")
    return doc, pub, raw

def _fix4_caller_raws(
    by_kind: dict[str, list[dict[str, Any]]],
    attest_pubkeys: dict[str, bytes],
) -> dict[str, bytes]:
    raws = dict(attest_pubkeys)
    for e in by_kind.get("caller2_pubkey") or []:
        _d, _p, raw = _load_single_jwk(e["data"], "keys/caller2_pubkey.jwk", CALLER2_ROLE)
        raws[_d["kid"]] = raw
    return raws

def _jws_digest(text: str) -> str:
    """The one chain digest: SHA-256 of stripped compact JWS bytes."""
    return hashlib.sha256(text.strip().encode("ascii")).hexdigest()

def _merge_mechanical(doc: dict[str, Any], findings: Find) -> dict[str, Any]:
    doc["mechanical_findings"] = list(findings.items)
    doc["facts"]["mechanical_integrity_findings"] = findings.codes()
    disputes = (doc.get("key_history") or {}).get("disputes") or []
    # WARN_* codes are honesty markers (Fix #5 fixture/synthetic-PoW modes):
    # always visible in the output, never by themselves an integrity failure.
    hard = [f for f in findings.items if not f["code"].startswith("WARN_")]
    doc["facts"]["exit_code"] = 1 if (hard or disputes) else 0
    doc["mechanical_integrity"] = "INVALID" if hard else ("DISPUTED" if disputes else "VALID")
    return doc

def _base_doc(pack_kind: str, facts: dict[str, Any], not_established: list[str]) -> dict[str, Any]:
    return {
        "v": V,
        "kind": "metrecept_evidence_verification",
        "pack_kind": pack_kind,
        "mechanical_integrity": "VALID",
        "sufficiency": SUFFICIENCY_NOTE,
        "facts": facts,
        "mechanical_findings": [],
        "evidence_findings": [],
        "anchors": {
            "anchor_confirmation": "not_established",
            "anchor_state": "unknown",
            "note": ANCHORS_OFFLINE_NOTE,
        },
        "artifacts": [],
        "not_established": list(not_established),
        "key_history": {"tenant_sha256": None, "keys": [], "disputes": [], "status": "invalid"},
        "external_anchor_warnings": [],
        "honesty_statement": HONESTY_STATEMENT_FIX4,
    }

def _strings_in(obj: Any, out: list[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k))
            _strings_in(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _strings_in(v, out)
    elif isinstance(obj, str):
        out.append(obj)

def _stage2_empty_facts() -> dict[str, Any]:
    return {
        "anchored_root_matches": False,
        "slot_leaf_count": 0,
        "presented_explained_leaf_count": 0,
        "unexplained_sealed_leaf_count": 0,
        "session_signed_event_count": None,
        "presented_api_receipt_count": 0,
        "ledger_rows_without_presented_receipt": 0,
        "bank_row_count": 0,
        "bank_rows_matched_to_presented_receipt": 0,
        "bank_rows_without_presented_receipt": 0,
        "denied_without_dispatch_count": 0,
    }

def _safe_rel_path(root: Path, rel: Any) -> Path:
    if not isinstance(rel, str) or not rel.strip():
        raise EvidenceError("PATH_TRAVERSAL", f"manifest path is not a non-empty string: {rel!r}")
    if rel.startswith(("/", "\\")) or "\\" in rel or ":" in rel:
        raise EvidenceError("PATH_TRAVERSAL", f"absolute or non-posix manifest path: {rel!r}")
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise EvidenceError("PATH_TRAVERSAL", f"unsafe manifest path: {rel!r}")
    root_resolved = root.resolve()
    target = (root_resolved / rel).resolve()
    if root_resolved not in target.parents:
        raise EvidenceError("PATH_TRAVERSAL", f"manifest path escapes the pack root: {rel!r}")
    return target

def _expected_artifact_kind(rel: str) -> str | None:
    exact = {
        "mandate.json": "mandate",
        "jwks.json": "jwks",
        "ledger_snapshot.json": "ledger_snapshot",
        "bank_statement.json": "bank_statement",
        "clock_proof.json": "clock_proof",
        "answer_key.sha256": "answer_key_commitment",
    }
    if rel in exact:
        return exact[rel]
    exact_fix1 = {
        "keys/witness_pubkey.jwk": "witness_pubkey",
        "keys/insured_mandate_pubkey.jwk": "mandate_pubkey",
        "keys/attest_pubkey.jwk": "attest_pubkey",
        "keys/caller2_pubkey.jwk": "caller2_pubkey",
        "keys/receipt_key_history.json": "receipt_key_history",
        "mandate/mandate.jws": "mandate_signature",
    }
    if rel in exact_fix1:
        return exact_fix1[rel]
    m = MANDATE_VERSION_RE.match(rel)
    if m:
        return "mandate_version_signature" if m.group(2) == "jws" else "mandate_version_doc"
    if rel.startswith("stubs/") and rel.endswith(".anchor.json"):
        return "stub_anchor"
    if rel.startswith("stubs/") and rel.endswith(".ots"):
        return "stub_ots_proof"
    if rel == "stubs/bitcoin_headers.json":
        return BTC_HEADERS_KIND
    for prefix, kind in (
        ("control_checks/", "control_check"),
        ("instructions/", "instruction"),
        ("attestations/", "attestation"),
        ("receipts/", "receipt"),
        ("notebook/", "notebook_entry"),
        ("stubs/", "hourly_stub"),
    ):
        if rel.startswith(prefix):
            return kind
    return None

def _load_manifest(root: Path, findings: Find) -> list[dict[str, Any]]:
    mpath = root / "manifest.json"
    if not mpath.is_file():
        raise EvidenceError("ARTIFACT_MISSING", "manifest.json not found")
    man = parse_json(mpath.read_bytes(), "manifest.json")
    require(
        man.get("v") == V and man.get("kind") == "metrecept_stage2_pack_manifest",
        "manifest.json: unexpected kind or version",
    )
    arts = man.get("artifacts")
    require(isinstance(arts, list) and bool(arts), "manifest.json: artifacts missing")
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for ent in arts:
        require(isinstance(ent, dict), "manifest.json: artifact entry must be an object")
        rel = ent.get("path")
        kind = ent.get("kind")
        digest = ent.get("sha256")
        require(isinstance(kind, str) and bool(kind), f"manifest.json: artifact {rel!r} has no kind")
        require(
            isinstance(digest, str) and bool(HEX64_RE.match(digest)),
            f"manifest.json: artifact {rel!r} has no sha256",
        )
        target = _safe_rel_path(root, rel)
        expected_kind = _expected_artifact_kind(rel)
        if expected_kind is None:
            findings.add(
                "ARTIFACT_KIND_MISMATCH",
                f"{rel}: path has no canonical artifact kind",
            )
        elif kind != expected_kind:
            findings.add(
                "ARTIFACT_KIND_MISMATCH",
                f"{rel}: manifest kind {kind!r} does not match required kind {expected_kind!r}",
            )
            kind = expected_kind
        if rel in seen:
            findings.add("DUPLICATE_MANIFEST_ENTRY", rel)
            continue
        seen.add(rel)
        if not target.is_file():
            raise EvidenceError("ARTIFACT_MISSING", f"manifest lists a missing file: {rel}")
        data = target.read_bytes()
        if sha256_hex(data) != digest:
            findings.add("MANIFEST_DIGEST_MISMATCH", rel)
        out.append({"path": rel, "kind": kind, "sha256": digest, "data": data})
    for sub in ("control_checks", "instructions", "attestations", "receipts", "keys", "mandate", "notebook", "stubs"):
        d = root / sub
        if d.is_dir():
            for f in sorted(d.rglob("*")):
                if f.is_file():
                    rel = f.relative_to(root).as_posix()
                    if rel not in seen:
                        findings.add("UNLISTED_ARTIFACT", rel)
    return out

# === Section 3: OpenTimestamps wire parser + Bitcoin headers =========

class _OtsCursor:
    def __init__(self, data: bytes) -> None:
        self.data, self.pos = data, 0

    def read(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise EvidenceError("ERR_OTS_INVALID", "truncated .ots binary")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def varuint(self) -> int:
        value, shift = 0, 0
        for _ in range(9):
            byte = self.read(1)[0]
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
            shift += 7
        raise EvidenceError("ERR_OTS_INVALID", "varuint exceeds 9 bytes")

    def varbytes(self, max_len: int) -> bytes:
        size = self.varuint()
        if size > max_len:
            raise EvidenceError("ERR_OTS_INVALID", f"varbytes length {size} > {max_len}")
        return self.read(size)

def _ots_apply_op(cur: _OtsCursor, msg: bytes) -> bytes:
    tag = cur.read(1)[0]
    if tag in OTS_CRYPTO_OPS:
        name, _ln = OTS_CRYPTO_OPS[tag]
        if name == "sha256":
            return hashlib.sha256(msg).digest()
        if name == "sha1":
            return hashlib.sha1(msg).digest()
        raise EvidenceError("ERR_OTS_INVALID", f"unsupported crypto op {name!r}")
    if tag in (0xF0, 0xF1):  # append / prepend, varbytes arg
        arg = cur.varbytes(4096)
        if not arg:
            raise EvidenceError("ERR_OTS_INVALID", "empty append/prepend arg")
        return msg + arg if tag == 0xF0 else arg + msg
    if tag == 0xF2:  # reverse
        if not msg:
            raise EvidenceError("ERR_OTS_INVALID", "reverse of empty message")
        return msg[::-1]
    if tag == 0xF3:  # hexlify
        if not msg:
            raise EvidenceError("ERR_OTS_INVALID", "hexlify of empty message")
        return msg.hex().encode("ascii")
    raise EvidenceError("ERR_OTS_INVALID", f"unknown op tag 0x{tag:02x}")

def _ots_read_attestation(cur: _OtsCursor, msg: bytes, out: list[dict[str, Any]]) -> None:
    tag = cur.read(8)
    payload = cur.varbytes(8192)
    if tag == OTS_BTC_ATTEST_TAG:
        sub = _OtsCursor(payload)
        height = sub.varuint()
        if sub.pos != len(payload) or height > 2**32 - 1:
            raise EvidenceError("ERR_OTS_INVALID", "malformed Bitcoin attestation")
        out.append({"kind": "bitcoin", "height": height, "derived": bytes(msg)})
    elif tag == OTS_PENDING_ATTEST_TAG:
        out.append({"kind": "pending", "uri": payload.decode("utf-8", "replace"),
                    "derived": bytes(msg)})
    else:
        out.append({"kind": "unknown", "tag": tag.hex(), "derived": bytes(msg)})

def _ots_walk(cur: _OtsCursor, msg: bytes, depth: int, out: list[dict[str, Any]]) -> None:
    if depth > 256 or len(msg) > 4096:
        raise EvidenceError("ERR_OTS_INVALID", "timestamp too deep or message too long")
    while True:
        tag = cur.read(1)[0]
        if tag == 0xFF:  # branch prefix: another sibling item follows
            nxt = cur.read(1)[0]
            if nxt == 0x00:
                _ots_read_attestation(cur, msg, out)
            else:
                cur.pos -= 1
                _ots_walk(cur, _ots_apply_op(cur, msg), depth + 1, out)
        elif tag == 0x00:  # terminal attestation
            _ots_read_attestation(cur, msg, out)
            return
        else:  # terminal op
            cur.pos -= 1
            _ots_walk(cur, _ots_apply_op(cur, msg), depth + 1, out)
            return

def parse_ots_detached(data: bytes) -> dict[str, Any]:
    """Parse a DetachedTimestampFile. Raises ERR_OTS_INVALID when malformed."""
    cur = _OtsCursor(data)
    if cur.read(len(OTS_MAGIC)) != OTS_MAGIC:
        raise EvidenceError("ERR_OTS_INVALID", "bad OTS magic")
    if cur.read(1)[0] != 1:
        raise EvidenceError("ERR_OTS_INVALID", "unsupported OTS major version")
    op_tag = cur.read(1)[0]
    if op_tag not in OTS_CRYPTO_OPS:
        raise EvidenceError("ERR_OTS_INVALID", f"bad file hash op 0x{op_tag:02x}")
    name, digest_len = OTS_CRYPTO_OPS[op_tag]
    if name != "sha256":
        raise EvidenceError("ERR_OTS_INVALID", f"file hash op must be sha256, got {name!r}")
    target = cur.read(digest_len)
    attestations: list[dict[str, Any]] = []
    _ots_walk(cur, target, 0, attestations)
    if cur.pos != len(data):
        raise EvidenceError("ERR_OTS_INVALID", "trailing bytes after timestamp")
    return {"target_sha256": target.hex(),
            "bitcoin": [a for a in attestations if a["kind"] == "bitcoin"],
            "pending": [a for a in attestations if a["kind"] == "pending"],
            "unknown": [a for a in attestations if a["kind"] == "unknown"]}

def _btc_pow_target(nbits: int) -> int:
    exponent, mantissa = nbits >> 24, nbits & 0x7FFFFF
    if exponent <= 3:
        return mantissa >> (8 * (3 - exponent))
    return mantissa << (8 * (exponent - 3))

def _check_bitcoin_header(raw: bytes, derived_root: bytes, label: str,
                          findings: Find, *, allow_synthetic_pow: bool) -> tuple[int | None, bool]:
    """Verify one 80-byte header vs an OTS-derived root. Returns (nTime, pow_waived).

    Merkle: header bytes 36..68 (wire order) must equal the derived digest.
    PoW: double-SHA256(header) as little-endian int <= target(nBits), unless
    allow_synthetic_pow (unit tests only; the waiver is always findings-noted).
    """
    if len(raw) != 80:
        findings.add("ERR_OTS_INVALID", f"{label}: block header must be 80 bytes")
        return None, False
    if raw[36:68] != derived_root:
        findings.add("ERR_OTS_HEADER_MISMATCH",
                     f"{label}: header merkle_root != OTS derived root")
        return None, False
    nbits = struct.unpack("<I", raw[72:76])[0]
    digest = hashlib.sha256(hashlib.sha256(raw).digest()).digest()
    if int.from_bytes(digest, "little") > _btc_pow_target(nbits):
        if not allow_synthetic_pow:
            findings.add("ERR_OTS_HEADER_POW_INVALID",
                         f"{label}: header proof-of-work fails nBits target "
                         "(pass --allow-synthetic-pow only for local test headers)")
            return None, False
        return struct.unpack("<I", raw[68:72])[0], True
    return struct.unpack("<I", raw[68:72])[0], False

def _load_bitcoin_headers(root: Path, external_dirs: list[Path | None],
                          cli_path: Path | None, findings: Find) -> dict[int, bytes]:
    """{height: 80-byte header} from --bitcoin-headers (only), else merged
    across stubs/bitcoin_headers.json (pack) and every external dir's
    bitcoin_headers.json -- stub and mandate heights can live in different
    files, so all present files contribute."""
    candidates: list[Path] = []
    if cli_path is not None:
        candidates.append(cli_path)
    else:
        candidates.append(root / "stubs" / "bitcoin_headers.json")
        for d in external_dirs:
            if d is not None:
                candidates.append(d / "bitcoin_headers.json")
    headers: dict[int, bytes] = {}
    for path in candidates:
        if not path.is_file():
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            findings.add("ERR_OTS_INVALID", f"{path.name}: unreadable headers file: {exc}")
            continue
        if not isinstance(doc, dict):
            findings.add("ERR_OTS_INVALID", f"{path.name}: headers file must be an object")
            continue
        for key, value in sorted(doc.items()):
            try:
                height = int(key)
                raw = bytes.fromhex(value) if isinstance(value, str) else b""
            except (TypeError, ValueError):
                findings.add("ERR_OTS_INVALID", f"{path.name}: bad entry for height {key!r}")
                continue
            if len(raw) != 80:
                findings.add("ERR_OTS_INVALID", f"{path.name}: header {height} is not 80 bytes")
                continue
            if height in headers and headers[height] != raw:
                findings.add("ERR_OTS_INVALID",
                             f"{path.name}: conflicting header for height {height}")
                continue
            headers[height] = raw
    return headers

class _AnchorCtx:
    """Fix #5 resolution context threaded through the Stage 3 verify path."""

    def __init__(self, *, allow_fixture_anchors: bool, allow_synthetic_pow: bool,
                 headers: dict[int, bytes]) -> None:
        self.allow_fixture_anchors = allow_fixture_anchors
        self.allow_synthetic_pow = allow_synthetic_pow
        self.headers = headers
        self.fixture_used = False
        self.pow_synthetic_used = False
        self.details: list[dict[str, Any]] = []

def _resolve_ots_anchor(data: bytes, expected_sha256: str, label: str, ctx: _AnchorCtx,
                        findings: Find) -> tuple[int | None, str]:
    """Resolve one .ots proof. Returns (epoch|None, state). Fail-closed:
    parse/target/header errors add findings and yield no epoch; a Bitcoin
    attestation without its header yields NO epoch (unverified), never an
    invented timestamp; pending-only yields state ots_pending_only."""
    try:
        parsed = parse_ots_detached(data)
    except EvidenceError as exc:
        findings.add(exc.code, f"{label}: {exc.detail}")
        ctx.details.append({"subject": label, "state": "ots_invalid"})
        return None, "ots_invalid"
    if parsed["target_sha256"] != expected_sha256:
        findings.add("ERR_OTS_TARGET_MISMATCH",
                     f"{label}: .ots target {parsed['target_sha256']} != expected {expected_sha256}")
        ctx.details.append({"subject": label, "state": "ots_target_mismatch",
                            "bitcoin_heights": [a["height"] for a in parsed["bitcoin"]]})
        return None, "ots_target_mismatch"
    if not parsed["bitcoin"]:
        ctx.details.append({"subject": label, "state": "ots_pending_only",
                            "pending_uris": [a["uri"] for a in parsed["pending"]]})
        return None, "ots_pending_only"
    for att in parsed["bitcoin"]:
        height = att["height"]
        raw = ctx.headers.get(height)
        if raw is None:
            ctx.details.append({"subject": label, "height": height,
                                "state": "bitcoin_attestation_claimed_unverified_offline",
                                "derived_merkle_root": att["derived"].hex()})
            return None, "bitcoin_attestation_claimed_unverified_offline"
        epoch, waived = _check_bitcoin_header(raw, att["derived"], f"{label} height {height}",
                                              findings, allow_synthetic_pow=ctx.allow_synthetic_pow)
        if epoch is None:
            ctx.details.append({"subject": label, "height": height, "state": "ots_header_invalid"})
            return None, "ots_header_invalid"
        ctx.pow_synthetic_used = ctx.pow_synthetic_used or waived
        ctx.details.append({"subject": label, "height": height, "state": "bitcoin_header_verified",
                            "external_anchor_utc_epoch": epoch,
                            "derived_merkle_root": att["derived"].hex(),
                            "pow_check": "synthetic_waived" if waived else "passed"})
        return epoch, "bitcoin_header_verified"
    return None, "ots_pending_only"  # unreachable; loop always returns

# === Section 4: policy pins, 3-way custody, receipt key history ============


def _parse_utc(text: Any, label: str) -> int:
    require(isinstance(text, str) and bool(text), f"{label}: must be an ISO-8601 UTC string")
    try:
        return int(datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        raise EvidenceError("SCHEMA_INVALID", f"{label}: not YYYY-MM-DDTHH:MM:SSZ: {text!r}") from None


def _parse_opt_utc(value: Any, label: str, findings: Find) -> int | None:
    if value is None:
        return None
    try:
        return _parse_utc(value, label)
    except EvidenceError as exc:
        findings.add(exc.code, exc.detail)
        return None


def _hour_epoch(hour: Any, label: str) -> int:
    require(isinstance(hour, str) and bool(HOUR_RE.match(hour)), f"{label}: must be YYYY-MM-DDTHHZ")
    try:
        dt = datetime.strptime(hour, "%Y-%m-%dT%H%z")
    except ValueError:
        raise EvidenceError("SCHEMA_INVALID", f"{label}: invalid hour {hour!r}") from None
    return int(dt.replace(tzinfo=timezone.utc).timestamp())


def _check_key_use(
    *,
    rel: str,
    signer_kid: Any,
    by_kid: dict[str, dict[str, Any]],
    iat: Any,
    anchor_epoch: int | None,
    disputes: list[dict[str, Any]],
    findings: Find,
    anchor_state: str | None = None,
) -> None:
    """Fix #4: retired-at/after use, and 3-state revocation by anchor utc.
    Fix #5: a pending-only .ots can never establish pre-revocation timing."""
    rec = by_kid.get(signer_kid) if isinstance(signer_kid, str) else None
    if rec is None:
        return
    if isinstance(iat, int) and not isinstance(iat, bool) and rec.get("retired_at") is not None and iat >= rec["retired_at"]:
        findings.add("ERR_KEY_RETIRED_USED", f"{rel}: signed by retired receipt kid {signer_kid!r} at/after retired_at_utc")
    suspected, revoked_at = rec.get("suspected"), rec.get("revoked_at")
    if suspected is None and revoked_at is None:
        return
    if anchor_epoch is None:
        if anchor_state == "ots_pending_only":
            findings.add("ERR_OTS_UNCONFIRMED",
                         f"{rel}: receipt kid {signer_kid!r} has suspect/revoke window but its .ots proof is calendar-pending only (no Bitcoin attestation)")
        findings.add("ERR_KEY_REVOKED", f"{rel}: receipt kid {signer_kid!r} has suspect/revoke window but no external anchor")
        return
    if revoked_at is not None and anchor_epoch > revoked_at:
        findings.add("ERR_KEY_REVOKED", f"{rel}: receipt kid {signer_kid!r} anchored after revoked_at_utc")
        return
    if suspected is not None and anchor_epoch >= suspected and (revoked_at is None or anchor_epoch <= revoked_at):
        disputes.append({
            "code": "DISPUTED_COMPROMISE_WINDOW", "kid": signer_kid,
            "key_seq": rec.get("key_seq"), "path": rel,
            "external_anchor_utc_epoch": anchor_epoch,
        })


def _policy_receipt_check(key_history: dict[str, Any], policy_receipt_kid: str | None,
                          findings: Find) -> None:
    """--policy-receipt-kid must equal history key_seq 1's kid (Fix #4)."""
    if policy_receipt_kid is None:
        return
    first_kid = next((k["kid"] for k in key_history.get("keys", []) if k.get("key_seq") == 1), None)
    if policy_receipt_kid != first_kid:
        findings.add("ERR_POLICY_RECEIPT_MISMATCH", f"--policy-receipt-kid {policy_receipt_kid!r} != history key_seq 1 kid {first_kid!r}")

def _verify_mandate_custody(
    by_kind: dict[str, list[dict[str, Any]]],
    *,
    mandate: dict[str, Any],
    mandate_digest: str,
    attest_pubkeys: dict[str, bytes],
    jwks_keys: dict[str, Ed25519PublicKey],
    findings: Find,
    fix4: bool = False,
    policy_cfo_kid: str | None = None,
) -> dict[str, Any] | None:
    """Fix #1: 3-way key separation + CFO-signed mandate + window.

    ERR_SHARED_CUSTODY_KEY: mandate pubkey equals the witness pubkey or
    any payment-caller (attest) pubkey, or mandate.jws verifies under
    either instead of the insured mandate key. The witness pubkey must
    also byte-equal the jwks.json key behind the receipt kid (kid is
    mechanically pinned to the RFC 7638 thumbprint in _load_single_jwk).
    ERR_MANDATE_HASH_MISMATCH: signed payload does not commit the
    recomputed mandate.json digest / cap.
    """
    w_entries = by_kind.get("witness_pubkey") or []
    m_entries = by_kind.get("mandate_pubkey") or []
    jws_entry = (by_kind.get("mandate_signature") or [None])[0]
    has_versions = bool(by_kind.get("mandate_version_signature"))
    # Fix #4: versioned mandates replace the single legacy mandate.jws.
    if len(w_entries) != 1 or len(m_entries) != 1 or (jws_entry is None and not (fix4 and has_versions)):
        findings.add("ERR_MANDATE_CUSTODY_MISSING", "keys/ + mandate/mandate.jws custody artifacts are required (exactly one each)")
        return None
    witness_doc, witness_pub, witness_raw = _load_single_jwk(w_entries[0]["data"], "keys/witness_pubkey.jwk", WITNESS_ROLE)
    mandate_doc, mandate_pub, mandate_raw = _load_single_jwk(m_entries[0]["data"], "keys/insured_mandate_pubkey.jwk", MANDATE_ROLE)
    if policy_cfo_kid is not None and policy_cfo_kid != mandate_doc["kid"]:
        findings.add("ERR_POLICY_CFO_MISMATCH", f"--policy-cfo-kid {policy_cfo_kid!r} != custody mandate_kid {mandate_doc['kid']!r}")

    jwks_witness = jwks_keys.get(witness_doc["kid"])
    if jwks_witness is None or jwks_witness.public_bytes_raw() != witness_raw:
        findings.add("WITNESS_KEY_BINDING_MISMATCH",
                     "keys/witness_pubkey.jwk does not byte-match the jwks.json key behind witness kid")

    same_witness = mandate_raw == witness_raw
    caller_hit = next((kid for kid, raw in attest_pubkeys.items() if raw == mandate_raw), None)
    if same_witness or caller_hit is not None:
        findings.add("ERR_SHARED_CUSTODY_KEY", "insured mandate public key equals "
                     + ("the Metrecept witness key" if same_witness else f"payment-caller attest key {caller_hit!r}"))

    if jws_entry is None and fix4 and has_versions:
        # Versioned-only pack: sig verified in _verify_mandate_versions;
        # custody window is read (unverified) from the seq-1 payload here.
        first = min(by_kind.get("mandate_version_signature") or [], key=(lambda e: (int(m.group(1)), e["path"]) if (m := MANDATE_VERSION_RE.match(e["path"])) else (0, e["path"])))
        eff_from = eff_until = None
        window: list[int] = [0, 0]
        try:
            _h, _p, _si, _s = load_jws(first["data"].decode("ascii", "replace").strip())
            eff_from, eff_until = _p.get("effective_from_utc"), _p.get("effective_until_utc")
            window = [_parse_utc(eff_from, "mandate_0001 effective_from_utc"),
                      _parse_utc(eff_until, "mandate_0001 effective_until_utc")]
        except Exception:  # noqa: BLE001 - chain findings are emitted by _verify_mandate_versions
            pass
        return {
            "witness_kid": witness_doc["kid"], "mandate_kid": mandate_doc["kid"],
            "mandate_id": mandate.get("mandate_id"), "mandate_sha256": mandate_digest,
            "effective_from_utc": eff_from, "effective_until_utc": eff_until,
            "window_unix": window, "signer_role": "CFO",
        }
    text = jws_entry["data"].decode("ascii", "replace").strip()
    try:
        header, payload, signing_input, sig = load_jws(text)
    except EvidenceError as exc:
        findings.add("ERR_MANDATE_SIGNATURE_INVALID", f"mandate/mandate.jws: {exc.detail}")
        return None
    shape_ok = (
        header.get("alg") == "EdDSA"
        and header.get("typ") == MANDATE_TYP
        and header.get("kid") == mandate_doc["kid"]
        and len(sig) == 64
        and set(payload) == set(MANDATE_PAYLOAD_KEYS)
        and payload.get("v") == V
        and payload.get("signer_role") == "CFO"
        and payload.get("mandate_id") == mandate.get("mandate_id")
        and payload.get("insured_id") == "insured_demo_01"
        and isinstance(payload.get("effective_from_utc"), str)
        and isinstance(payload.get("effective_until_utc"), str)
        and isinstance(payload.get("max_single_payment_gbp"), str)
    )
    if not shape_ok:
        findings.add("ERR_MANDATE_SIGNATURE_INVALID", "mandate/mandate.jws: header or payload shape invalid")
        return None

    verified_by: str | None = None
    candidates = (("insured_mandate_authority", mandate_pub), ("independent_witness", witness_pub)) + tuple(
        (f"payment_caller:{kid}", Ed25519PublicKey.from_public_bytes(raw)) for kid, raw in sorted(attest_pubkeys.items()))
    for label, pub in candidates:
        try:
            pub.verify(sig, signing_input)
            verified_by = label
            break
        except InvalidSignature:
            continue
    if verified_by != "insured_mandate_authority":
        findings.add("ERR_SHARED_CUSTODY_KEY" if verified_by is not None else "ERR_MANDATE_SIGNATURE_INVALID",
                     f"mandate/mandate.jws signature verifies under {verified_by or 'no presented key'}, not the insured mandate key")
        return None

    if payload.get("mandate_sha256") != mandate_digest:
        findings.add("ERR_MANDATE_HASH_MISMATCH", "mandate.jws payload mandate_sha256 != recomputed mandate.json digest")
    if payload.get("max_single_payment_gbp") != mandate.get("per_payment_cap"):
        findings.add("ERR_MANDATE_HASH_MISMATCH", "mandate.jws payload max_single_payment_gbp != mandate.json per_payment_cap")

    try:
        frm = _parse_utc(payload.get("effective_from_utc"), "mandate.jws effective_from_utc")
        until = _parse_utc(payload.get("effective_until_utc"), "mandate.jws effective_until_utc")
    except EvidenceError as exc:
        findings.add(exc.code, exc.detail)
        return None
    return {
        "witness_kid": witness_doc["kid"], "mandate_kid": mandate_doc["kid"],
        "mandate_id": payload.get("mandate_id"), "mandate_sha256": payload.get("mandate_sha256"),
        "effective_from_utc": payload.get("effective_from_utc"), "effective_until_utc": payload.get("effective_until_utc"),
        "window_unix": [frm, until], "signer_role": payload.get("signer_role"),
    }

def _load_receipt_key_history(
    by_kind: dict[str, list[dict[str, Any]]],
    *,
    cfo_raw: bytes,
    witness_raw: bytes,
    caller_raws: dict[str, bytes],
    findings: Find,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Fix #4 receipt key history: kid thumbprint, receipt_signer, seq 1..N,
    sha256(kid_k) == prior next_kid_sha256, no shared custody raws."""
    summary: dict[str, Any] = {"tenant_sha256": None, "keys": [], "disputes": [], "status": "invalid"}
    by_kid: dict[str, dict[str, Any]] = {}
    entries = by_kind.get("receipt_key_history") or []
    if len(entries) != 1:
        findings.add("ERR_MANDATE_CUSTODY_MISSING", "keys/receipt_key_history.json required (exactly one)")
        return summary, by_kid
    doc = parse_json(entries[0]["data"], "keys/receipt_key_history.json")
    if set(doc) != RECEIPT_KEY_HISTORY_KEYS:
        findings.add("ERR_UNROOTED_KEY_ROTATION", "keys/receipt_key_history.json: members invalid")
        return summary, by_kid
    summary["tenant_sha256"] = doc.get("tenant_sha256")
    records = doc.get("keys")
    if not isinstance(records, list) or not records:
        findings.add("ERR_UNROOTED_KEY_ROTATION", "keys/receipt_key_history.json: keys missing")
        return summary, by_kid
    seqs: list[Any] = []
    prev_next: str | None = None
    for rec in records:
        if not isinstance(rec, dict) or set(rec) != RECEIPT_KEY_RECORD_KEYS:
            findings.add("ERR_UNROOTED_KEY_ROTATION", "keys/receipt_key_history.json: key record members invalid")
            continue
        seqs.append(rec.get("key_seq"))
        jwk = rec.get("jwk")
        if not isinstance(jwk, dict) or set(jwk) != RECEIPT_JWK_KEYS:
            findings.add("ERR_UNROOTED_KEY_ROTATION", f"key_seq {rec.get('key_seq')}: jwk members invalid")
            continue
        kid = jwk.get("kid")
        if (
            jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519"
            or jwk.get("role") != "receipt_signer"
            or not isinstance(kid, str) or not bool(kid)
            or not isinstance(jwk.get("x"), str) or not bool(jwk.get("x"))
            or kid != thumbprint(jwk)
        ):
            findings.add("ERR_UNROOTED_KEY_ROTATION", f"key_seq {rec.get('key_seq')}: jwk shape/kid thumbprint invalid")
            continue
        try:
            raw = b64u_decode(jwk["x"])
            pub = Ed25519PublicKey.from_public_bytes(raw)
        except Exception:  # noqa: BLE001 - malformed history key is a finding
            findings.add("ERR_UNROOTED_KEY_ROTATION", f"key_seq {rec.get('key_seq')}: unusable public key")
            continue
        if len(raw) != 32:
            findings.add("ERR_UNROOTED_KEY_ROTATION", f"key_seq {rec.get('key_seq')}: Ed25519 public key must be 32 bytes")
            continue
        if raw == cfo_raw or raw == witness_raw or raw in caller_raws.values():
            findings.add("ERR_SHARED_CUSTODY_KEY", f"key_seq {rec.get('key_seq')}: receipt key equals CFO/witness/caller key")
        if prev_next is not None and sha256_hex(kid.encode("utf-8")) != prev_next:
            findings.add("ERR_UNROOTED_KEY_ROTATION", f"key_seq {rec.get('key_seq')}: sha256(kid) != prior next_kid_sha256")
        label = f"keys/receipt_key_history.json key_seq {rec.get('key_seq')}"
        by_kid[kid] = {
            "key_seq": rec.get("key_seq"), "kid": kid, "jwk": jwk, "pub": pub, "raw": raw,
            "status": rec.get("status"),
            "active_from": _parse_opt_utc(rec.get("active_from_utc"), f"{label} active_from_utc", findings),
            "retired_at": _parse_opt_utc(rec.get("retired_at_utc"), f"{label} retired_at_utc", findings),
            "suspected": _parse_opt_utc(rec.get("suspected_compromise_utc"), f"{label} suspected_compromise_utc", findings),
            "revoked_at": _parse_opt_utc(rec.get("revoked_at_utc"), f"{label} revoked_at_utc", findings),
            "next_kid_sha256": rec.get("next_kid_sha256"),
        }
        summary["keys"].append({"key_seq": rec.get("key_seq"), "kid": kid, "status": rec.get("status")})
        prev_next = rec.get("next_kid_sha256") if isinstance(rec.get("next_kid_sha256"), str) else None
    if seqs != list(range(1, len(seqs) + 1)):
        findings.add("ERR_UNROOTED_KEY_ROTATION", f"key_seq must be 1..N contiguous, got {seqs}")
    return summary, by_kid

# === Section 5: mandate versioning and unified mandate replay ================
#
# Versioned mandates (mandate/mandate_000N.jws, chained by
# prev_mandate_sha256 + mandate_seq anti-rollback) live in
# _verify_mandate_versions (copied verbatim below). Replay is unified:
# cap + currency always; payee/caller whenever the mandate/entry carries
# them (Fix #4 shape), ignored otherwise (Fix #2/#3 shape).


def _unified_replay(
    payload: dict[str, Any],
    version: dict[str, Any] | None,
    mandate: dict[str, Any],
    rel: str,
    findings: Find,
) -> None:
    """Replay one entry against its mandate (Fix #2/#3 + Fix #4 unified).

    amount <= per_payment_cap and currency must hold always. When the
    mandate version carries approved_payees / authorized_caller_kids (and
    the entry carries payee_id / caller_kid), those rules bind too:
    payee/cap/currency failures report ERR_MANDATE_REPLAY_MISMATCH;
    a caller-only failure reports ERR_UNAUTHORIZED_CALLER. allow must
    replay clean; deny must replay dirty.
    """
    doc = (version or {}).get("doc") or mandate
    amount = parse_amount(payload.get("amount_gbp"), f"{rel}: amount_gbp")
    cap = parse_amount(doc.get("per_payment_cap"), f"{rel}: mandate per_payment_cap")
    within = amount <= cap
    currency_ok = payload.get("currency") == doc.get("currency")
    # Payee/caller rules bind only when the ENTRY carries the fields (Fix #4
    # shape); legacy Fix #2/#3 entries have neither and must not be bound by
    # mandate-doc fields they never claimed.
    payees = doc.get("approved_payees")
    payee_ok = payees is None or "payee_id" not in payload or payload.get("payee_id") in payees
    callers = (version or {}).get("authorized_caller_kids")
    caller_ok = callers is None or "caller_kid" not in payload or payload.get("caller_kid") in callers
    replay_allow = within and currency_ok and payee_ok and caller_ok
    recorded = "allow" if payload.get("entry_kind") == "allow" else "deny"
    if (recorded == "allow") == replay_allow:
        return
    if not payee_ok or not within or not currency_ok:
        findings.add(
            "ERR_MANDATE_REPLAY_MISMATCH",
            f"{rel}: recorded {recorded} != replayed {'allow' if replay_allow else 'deny'} "
            f"(amount {payload.get('amount_gbp')} vs cap {doc.get('per_payment_cap')}, "
            f"currency {payload.get('currency')!r} vs mandate {doc.get('currency')!r}, "
            f"payee {payload.get('payee_id')!r} approved={payee_ok})")
    elif not caller_ok:
        findings.add("ERR_UNAUTHORIZED_CALLER", f"{rel}: caller_kid {payload.get('caller_kid')!r} not in authorized_caller_kids of mandate_seq {(version or {}).get('mandate_seq')}")
    else:
        findings.add(
            "ERR_MANDATE_REPLAY_MISMATCH",
            f"{rel}: recorded {recorded} != replayed {'allow' if replay_allow else 'deny'} "
            f"(amount {payload.get('amount_gbp')} vs cap {doc.get('per_payment_cap')}, "
            f"currency {payload.get('currency')!r} vs mandate {doc.get('currency')!r}, "
            f"payee {payload.get('payee_id')!r} approved={payee_ok})")

def _verify_mandate_versions(
    by_kind: dict[str, list[dict[str, Any]]],
    *,
    legacy_custody: dict[str, Any] | None,
    mandate_pub: Ed25519PublicKey,
    mandate_doc_kid: str,
    fix4: bool,
    findings: Find,
) -> dict[int, dict[str, Any]]:
    """Fix #4: mandate_000N chain; legacy pack keeps only mandate.jws (seq 1)."""
    versions: dict[int, dict[str, Any]] = {}
    sig_entries = sorted(
        [e for e in by_kind.get("mandate_version_signature") or []],
        key=(lambda e: (int(m.group(1)), e["path"]) if (m := MANDATE_VERSION_RE.match(e["path"])) else (0, e["path"])),
    )
    if not fix4 and not sig_entries:
        if legacy_custody is not None:
            versions[1] = {
                "mandate_seq": 1, "payload": None, "doc": None,
                "digest": legacy_custody.get("mandate_sha256"),
                "authorized_caller_kids": None,
            }
        return versions
    doc_by_seq: dict[int, tuple[str, dict[str, Any]]] = {}
    for e in by_kind.get("mandate_version_doc") or []:
        m = MANDATE_VERSION_RE.match(e["path"])
        if not m:
            continue
        seq = int(m.group(1))
        doc_by_seq[seq] = (e["path"], parse_json(e["data"], e["path"]))
    seqs = [int(MANDATE_VERSION_RE.match(e["path"]).group(1)) for e in sig_entries]  # type: ignore[union-attr]
    if seqs != list(range(1, len(seqs) + 1)):
        findings.add("ERR_MANDATE_CHAIN_BROKEN", f"mandate_000N seq must be 1..N contiguous, got {seqs}")
    prev_digest = ZERO64
    for e in sig_entries:
        m = MANDATE_VERSION_RE.match(e["path"])
        seq = int(m.group(1))  # type: ignore[union-attr]
        rel = e["path"]
        text = e["data"].decode("ascii", "replace").strip()
        digest = sha256_hex(text.encode("ascii"))
        entry_doc = doc_by_seq.get(seq)
        if entry_doc is None:
            findings.add("ERR_MANDATE_CHAIN_BROKEN", f"{rel}: mandate_{seq:04d}.json doc missing")
            prev_digest = digest
            continue
        doc_path, doc = entry_doc
        doc_digest = sha256_hex(canonical_compact(doc))
        try:
            header, payload, signing_input, sig = load_jws(text)
        except EvidenceError as exc:
            findings.add("ERR_MANDATE_SIGNATURE_INVALID", f"{rel}: {exc.detail}")
            prev_digest = digest
            continue
        shape_ok = (
            header.get("alg") == "EdDSA"
            and header.get("typ") == MANDATE_TYP
            and header.get("kid") == mandate_doc_kid
            and len(sig) == 64
            and set(payload) == set(MANDATE_V2_PAYLOAD_KEYS)
            and payload.get("v") == V
            and payload.get("signer_role") == "CFO"
            and payload.get("mandate_seq") == seq
            and payload.get("prev_mandate_sha256") == prev_digest
            and payload.get("mandate_id") == doc.get("mandate_id")
            and payload.get("insured_id") == "insured_demo_01"
            and isinstance(payload.get("effective_from_utc"), str)
            and isinstance(payload.get("effective_until_utc"), str)
            and isinstance(payload.get("max_single_payment_gbp"), str)
            and isinstance(payload.get("authorized_caller_kids"), list)
            and all(isinstance(x, str) and bool(x) for x in (payload.get("authorized_caller_kids") or []))
        )
        if not shape_ok:
            findings.add("ERR_MANDATE_CHAIN_BROKEN", f"{rel}: header or payload shape invalid")
            prev_digest = digest
            continue
        try:
            mandate_pub.verify(sig, signing_input)
            sig_ok = True
        except InvalidSignature:
            sig_ok = False
        if not sig_ok:
            findings.add("ERR_MANDATE_CHAIN_BROKEN", f"{rel}: bad CFO signature")
        if payload.get("mandate_sha256") != doc_digest:
            findings.add("ERR_MANDATE_HASH_MISMATCH", f"{rel}: payload mandate_sha256 != recomputed {doc_path} digest")
        if payload.get("max_single_payment_gbp") != doc.get("per_payment_cap"):
            findings.add("ERR_MANDATE_HASH_MISMATCH", f"{rel}: payload max_single_payment_gbp != {doc_path} per_payment_cap")
        versions[seq] = {
            "mandate_seq": seq, "payload": payload, "doc": doc,
            "digest": doc_digest, "jws_sha256": digest,
            "authorized_caller_kids": list(payload.get("authorized_caller_kids") or []),
            "path": rel,
        }
        prev_digest = digest
    return versions

# === Section 6: notebook chain, stubs, external cross-checks =======

def _resolve_fixture_stub_anchor(doc: dict[str, Any], rel: str, expected: str | None,
                                 ctx: _AnchorCtx, findings: Find) -> tuple[int | None, str]:
    """Synthetic .anchor.json resolution (Fix #5 default-deny gate)."""
    if set(doc) != STUB_ANCHOR_KEYS:
        findings.add("ERR_EXTERNAL_STUB_CONFLICT", f"{rel}: members invalid")
        return None, "fixture_invalid"
    if expected is None or doc.get("stub_sha256") != expected:
        findings.add("ERR_EXTERNAL_STUB_CONFLICT", f"{rel}: stub_sha256 != sha256(stripped stub bytes)")
    if not isinstance(doc.get("anchor_type"), str) or not bool(doc.get("anchor_type")):
        findings.add("ERR_EXTERNAL_STUB_CONFLICT", f"{rel}: anchor_type missing")
    if not ctx.allow_fixture_anchors:
        findings.add("ERR_FIXTURE_ANCHOR_DISALLOWED",
                     f"{rel}: synthetic .anchor.json refused without --allow-fixture-anchors")
        ctx.details.append({"subject": rel, "state": "fixture_anchor_disallowed"})
        return None, "fixture_anchor_disallowed"
    ctx.fixture_used = True
    epoch = _parse_opt_utc(doc.get("external_anchor_utc"), f"{rel} external_anchor_utc", findings)
    ctx.details.append({"subject": rel, "state": "fixture_anchor", "external_anchor_utc_epoch": epoch})
    return epoch, "fixture_anchor"

def _load_stub_anchors(
    by_kind: dict[str, list[dict[str, Any]]],
    stub_bytes_by_hour: dict[str, str],
    findings: Find,
    ctx: _AnchorCtx | None = None,
) -> tuple[dict[str, int | None], dict[str, str]]:
    """Fix #4/#5 in-pack anchors -> ({hour: epoch}, {hour: state}).

    A sibling .ots proof (same manifest kind, .ots path) takes precedence
    over the synthetic .anchor.json; the JSON is only consulted (and only
    with --allow-fixture-anchors) when no .ots proof exists for the hour.
    ctx=None preserves the legacy Fix #4 fixture behaviour (pre-Fix #5
    callers/tests that mint fixture anchors explicitly).
    """
    if ctx is None:
        ctx = _AnchorCtx(allow_fixture_anchors=True, allow_synthetic_pow=False, headers={})
    anchors: dict[str, int | None] = {}
    states: dict[str, str] = {}
    ots_by_hour = {e["path"][len("stubs/"):-len(".ots")]: e["data"]
                   for e in by_kind.get("stub_ots_proof") or [] if e["path"].endswith(".ots")}
    seen: set[str] = set()
    for e in by_kind.get("stub_anchor") or []:
        rel = e["path"]
        if rel.endswith(".ots"):
            continue
        hour = rel[len("stubs/"):-len(".anchor.json")]
        seen.add(hour)
        doc = parse_json(e["data"], rel)
        expected = stub_bytes_by_hour.get(hour)
        epoch, state = _resolve_fixture_stub_anchor(doc, rel, expected, ctx, findings)
        anchors[hour], states[hour] = epoch, state
    for hour, data in sorted(ots_by_hour.items()):
        seen.add(hour)
        expected = stub_bytes_by_hour.get(hour)
        label = f"stubs/{hour}.ots"
        if expected is None:
            findings.add("ERR_OTS_TARGET_MISMATCH", f"{label}: no stub for hour {hour!r}")
            anchors[hour], states[hour] = None, "ots_target_mismatch"
            continue
        epoch, state = _resolve_ots_anchor(data, expected, label, ctx, findings)
        if hour in anchors and anchors[hour] is not None and epoch is not None and anchors[hour] != epoch:
            findings.add("ERR_EXTERNAL_STUB_CONFLICT",
                         f"stubs/{hour}: .anchor.json epoch != .ots epoch")
            epoch = None
        anchors[hour], states[hour] = epoch, state
    for hour in stub_bytes_by_hour:
        if hour not in seen:
            anchors.setdefault(hour, None)
            states.setdefault(hour, "no_anchor<MASKED_SECRET_001>")
    return anchors, states

def _check_external_stubs(
    root: Path,
    external_dir: Path | None,
    pack_stubs: dict[str, bytes],
    findings: Find,
    ctx: _AnchorCtx | None = None,
) -> tuple[dict[str, int | None], dict[str, str]]:
    """Fix #4/#5 --external-stubs-dir: byte/SHA256 cross-check + anchors.

    Returns ({hour: epoch}, {hour: state}); a sibling <hour>.ots takes
    precedence over <hour>.anchor.json; the fixture gate applies to the
    JSON exactly as in-pack. ctx=None preserves legacy fixture behaviour.
    """
    if ctx is None:
        ctx = _AnchorCtx(allow_fixture_anchors=True, allow_synthetic_pow=False, headers={})
    anchors: dict[str, int | None] = {}
    states: dict[str, str] = {}
    if external_dir is None:
        return anchors, states
    if not external_dir.is_dir():
        findings.add("ERR_EXTERNAL_STUB_CONFLICT", f"--external-stubs-dir not a directory: {external_dir}")
        return anchors, states
    for f in sorted(external_dir.glob("*.jws")):
        hour = f.name[:-len(".jws")]
        data = f.read_bytes()
        pack_data = pack_stubs.get(hour)
        if pack_data is None or sha256_hex(data) != sha256_hex(pack_data) or data != pack_data:
            findings.add("ERR_EXTERNAL_STUB_CONFLICT", f"external stub {f.name}: differs from pack stubs/{f.name} or absent in pack")
            continue
        expected = sha256_hex(data.strip())
        ots_path = external_dir / f"{hour}.ots"
        if ots_path.is_file():
            epoch, state = _resolve_ots_anchor(ots_path.read_bytes(), expected, ots_path.name, ctx, findings)
            anchors[hour], states[hour] = epoch, state
            continue
        anchor_path = external_dir / f"{hour}.anchor.json"
        if anchor_path.is_file():
            doc = parse_json(anchor_path.read_bytes(), anchor_path.name)
            epoch, state = _resolve_fixture_stub_anchor(doc, anchor_path.name, expected, ctx, findings)
            anchors[hour], states[hour] = epoch, state
    for f in sorted(external_dir.glob("*.anchor.json")):
        hour = f.name[:-len(".anchor.json")]
        if not (external_dir / f"{hour}.jws").is_file():
            findings.add("ERR_EXTERNAL_STUB_CONFLICT", f"{f.name}: external anchor without external stub")
    for f in sorted(external_dir.glob("*.ots")):
        hour = f.name[:-len(".ots")]
        if not (external_dir / f"{hour}.jws").is_file():
            findings.add("ERR_OTS_TARGET_MISMATCH", f"{f.name}: external .ots without external stub")
    return anchors, states

def _check_external_mandates(
    external_dir: Path | None,
    *,
    mandate_versions: dict[int, dict[str, Any]],
    mandate_pub: Ed25519PublicKey,
    mandate_doc_kid: str,
    pack_by_rel: dict[str, bytes],
    findings: Find,
    ctx: _AnchorCtx | None = None,
) -> tuple[dict[int, int | None], dict[int, str]]:
    """Fix #4/#5 --external-mandates-dir: CFO sig + shape + optional pack match.

    Anchor resolution: sibling mandate_000N.ots (stamping sha256 of the
    stripped mandate JWS bytes) takes precedence over mandate_000N.
    anchor.json; the fixture gate applies to the JSON. ctx=None preserves
    legacy fixture behaviour. Returns ({seq: epoch}, {seq: state}).
    """
    if ctx is None:
        ctx = _AnchorCtx(allow_fixture_anchors=True, allow_synthetic_pow=False, headers={})
    anchors: dict[int, int | None] = {}
    states: dict[int, str] = {}
    if external_dir is None:
        return anchors, states
    if not external_dir.is_dir():
        findings.add("ERR_MANDATE_CHAIN_BROKEN", f"--external-mandates-dir not a directory: {external_dir}")
        return anchors, states
    for f in sorted(external_dir.glob("mandate_*.jws")):
        m = re.match(r"^mandate_([0-9]{4})\.jws$", f.name)
        if not m:
            findings.add("ERR_MANDATE_CHAIN_BROKEN", f"{f.name}: filename must be mandate_000N.jws")
            continue
        seq = int(m.group(1))
        text = f.read_text(encoding="utf-8", errors="replace").strip()
        prior = mandate_versions.get(seq)
        if prior is not None and pack_by_rel.get(f"mandate/mandate_{seq:04d}.jws") is not None:
            if sha256_hex(text.encode("ascii")) != prior.get("jws_sha256"):
                findings.add("ERR_MANDATE_CHAIN_BROKEN", f"{f.name}: differs from pack mandate_{seq:04d}.jws")
        try:
            header, payload, signing_input, sig = load_jws(text)
        except EvidenceError as exc:
            findings.add("ERR_MANDATE_SIGNATURE_INVALID", f"{f.name}: {exc.detail}")
            continue
        if not (
            header.get("alg") == "EdDSA" and header.get("typ") == MANDATE_TYP
            and header.get("kid") == mandate_doc_kid and len(sig) == 64
            and set(payload) == set(MANDATE_V2_PAYLOAD_KEYS)
            and payload.get("mandate_seq") == seq
        ):
            findings.add("ERR_MANDATE_CHAIN_BROKEN", f"{f.name}: header or payload shape invalid")
            continue
        try:
            mandate_pub.verify(sig, signing_input)
        except InvalidSignature:
            findings.add("ERR_MANDATE_CHAIN_BROKEN", f"{f.name}: bad CFO signature")
        ots_path = external_dir / f"mandate_{seq:04d}.ots"
        if ots_path.is_file():
            expected = sha256_hex(text.encode("ascii"))
            epoch, state = _resolve_ots_anchor(ots_path.read_bytes(), expected, ots_path.name, ctx, findings)
            anchors[seq], states[seq] = epoch, state
            continue
        anchor_path = external_dir / f"mandate_{seq:04d}.anchor.json"
        if anchor_path.is_file():
            doc = parse_json(anchor_path.read_bytes(), anchor_path.name)
            shape_ok = set(doc) <= MANDATE_ANCHOR_KEYS and "external_anchor_utc" in doc
            if not shape_ok:
                findings.add("ERR_MANDATE_CHAIN_BROKEN", f"{anchor_path.name}: members invalid")
                anchors[seq], states[seq] = None, "fixture_invalid"
                continue
            if "mandate_sha256" in doc and doc.get("mandate_sha256") != payload.get("mandate_sha256"):
                findings.add("ERR_MANDATE_HASH_MISMATCH", f"{anchor_path.name}: mandate_sha256 != payload mandate_sha256")
            if not ctx.allow_fixture_anchors:
                findings.add("ERR_FIXTURE_ANCHOR_DISALLOWED",
                             f"{anchor_path.name}: synthetic .anchor.json refused without --allow-fixture-anchors")
                ctx.details.append({"subject": anchor_path.name, "state": "fixture_anchor_disallowed"})
                anchors[seq], states[seq] = None, "fixture_anchor_disallowed"
                continue
            ctx.fixture_used = True
            epoch = _parse_opt_utc(doc.get("external_anchor_utc"), f"{anchor_path.name} external_anchor_utc", findings)
            ctx.details.append({"subject": anchor_path.name, "state": "fixture_anchor",
                                "external_anchor_utc_epoch": epoch})
            anchors[seq], states[seq] = epoch, "fixture_anchor"
    return anchors, states

def _verify_notebook_stubs(
    by_kind: dict[str, list[dict[str, Any]]],
    *,
    custody: dict[str, Any] | None,
    mandate_digest: str,
    mandate: dict[str, Any],
    witness_pub: Ed25519PublicKey,
    witness_kid: str,
    findings: Find,
    fix4: bool = False,
    mandate_versions: dict[int, dict[str, Any]] | None = None,
    receipt_by_kid: dict[str, dict[str, Any]] | None = None,
    key_history_summary: dict[str, Any] | None = None,
    mandate_anchor_epochs: dict[int, int | None] | None = None,
    anchor_ctx: _AnchorCtx | None = None,
    external_stub_anchors: dict[str, int | None] | None = None,
    external_stub_states: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Fix #2/#3: tenant/seq/chain/quiet-hour/stub/two-notebooks/truncation.

    Also replays the CFO mandate per crossing (ERR_MANDATE_REPLAY_MISMATCH):
    an entry_kind=allow requires amount <= per_payment_cap and currency
    matching the mandate; deny requires the replay to fail at least one rule.
    """
    entries_raw = by_kind.get("notebook_entry") or []
    stubs_raw = by_kind.get("hourly_stub") or []
    summary: dict[str, Any] = {"entry_count": 0, "stub_count": 0}
    if not entries_raw and not stubs_raw:
        return summary
    if custody is None:
        findings.add("ERR_MANDATE_CUSTODY_MISSING", "notebook/stubs require verified Fix #1 custody")
        return summary
    frm, until = custody["window_unix"]
    versions = mandate_versions or {}
    receipt_by_kid = receipt_by_kid or {}
    disputes: list[dict[str, Any]] = []
    stub_bytes_by_hour: dict[str, str] = {}
    for ent in stubs_raw:
        h = ent["path"][len("stubs/"):-len(".jws")]
        stub_bytes_by_hour[h] = _jws_digest(ent["data"].decode("ascii", "replace").strip())
    if fix4:
        anchor_by_hour, anchor_states = _load_stub_anchors(
            by_kind, stub_bytes_by_hour, findings, anchor_ctx)
        # Fix #5: external mirror anchors merge over in-pack ones; a
        # disagreement between independently-resolved epochs is a conflict.
        for hour, epoch in (external_stub_anchors or {}).items():
            if hour in anchor_by_hour and anchor_by_hour[hour] is not None \
                    and epoch is not None and anchor_by_hour[hour] != epoch:
                findings.add("ERR_EXTERNAL_STUB_CONFLICT",
                             f"stubs/{hour}: in-pack anchor epoch != external anchor epoch")
                continue
            if epoch is not None or hour not in anchor_by_hour:
                anchor_by_hour[hour] = epoch
            if hour in (external_stub_states or {}):
                anchor_states[hour] = (external_stub_states or {})[hour]
    else:
        anchor_by_hour, anchor_states = {}, {}
    tenants: set[str] = set()
    digest_by_seq: dict[int, str] = {}
    by_seq: dict[int, dict[str, Any]] = {}
    for ent in entries_raw:
        rel = ent["path"]
        text = ent["data"].decode("ascii", "replace").strip()
        try:
            header, payload, signing_input, sig = load_jws(text)
        except EvidenceError as exc:
            findings.add("ERR_NOTEBOOK_CHAIN_BROKEN", f"{rel}: {exc.detail}")
            continue
        kind = payload.get("entry_kind")
        version = None
        expected_digest: Any = mandate_digest
        if fix4:
            mseq = payload.get("mandate_seq")
            version = versions.get(mseq) if isinstance(mseq, int) and not isinstance(mseq, bool) else None
            expected_digest = version.get("digest") if version else None
        base_keys = ENTRY_BASE_KEYS | (ENTRY_FIX4_KEYS if fix4 else set())
        shape_ok = (
            header.get("alg") == "EdDSA" and header.get("typ") == NOTEBOOK_TYP
            and (header.get("kid") in receipt_by_kid if fix4 else header.get("kid") == witness_kid)
            and len(sig) == 64
            and kind in ENTRY_EXTRA_KEYS
            and set(payload) == base_keys | ENTRY_EXTRA_KEYS.get(kind, set())  # type: ignore[arg-type]
            and payload.get("v") == V
            and isinstance(payload.get("tenant_sha256"), str) and bool(HEX64_RE.match(payload.get("tenant_sha256") or ""))
            and isinstance(payload.get("seq"), int) and not isinstance(payload.get("seq"), bool)
            and isinstance(payload.get("prev_entry_sha256"), str)
            and isinstance(payload.get("hour_utc"), str) and bool(HOUR_RE.match(payload.get("hour_utc") or ""))
            and payload.get("mandate_sha256") == expected_digest
        )
        if fix4:
            shape_ok = shape_ok and isinstance(payload.get("mandate_seq"), int) \
                and not isinstance(payload.get("mandate_seq"), bool) and version is not None \
                and isinstance(payload.get("payee_id"), str) and isinstance(payload.get("caller_kid"), str)
            if kind in ("allow", "deny"):
                shape_ok = shape_ok and bool(payload.get("payee_id")) and bool(payload.get("caller_kid"))
        signer = receipt_by_kid.get(header.get("kid") or "") if fix4 else None
        try:
            (signer["pub"] if signer else witness_pub).verify(sig, signing_input)
            sig_ok = True
        except InvalidSignature:
            sig_ok = False
        if not sig_ok:
            findings.add("ERR_NOTEBOOK_CHAIN_BROKEN", f"{rel}: bad receipt signature" if fix4 else f"{rel}: bad witness signature")
        if not shape_ok:
            findings.add("ERR_NOTEBOOK_CHAIN_BROKEN", f"{rel}: header or payload shape invalid")
            continue
        if kind == "heartbeat" and payload.get("crossings_in_hour") != 0:
            findings.add("ERR_NOTEBOOK_CHAIN_BROKEN", f"{rel}: heartbeat crossings_in_hour must be 0")
        if kind in ("allow", "deny"):
            try:
                _unified_replay(payload, version if fix4 else None, mandate, rel, findings)
            except EvidenceError as exc:
                findings.add(exc.code, exc.detail)
        if fix4:
            _check_key_use(
                rel=rel, signer_kid=header.get("kid"), by_kid=receipt_by_kid,
                iat=payload.get("iat"), anchor_epoch=anchor_by_hour.get(payload.get("hour_utc") or ""),
                disputes=disputes, findings=findings,
                anchor_state=anchor_states.get(payload.get("hour_utc") or ""))
        iat = payload.get("iat")
        if not isinstance(iat, int) or isinstance(iat, bool) or not (frm <= iat <= until):
            findings.add("ERR_MANDATE_EXPIRED", f"{rel}: iat outside CFO window")
        tenants.add(payload["tenant_sha256"])
        seq = payload["seq"]
        if seq in by_seq:
            findings.add("ERR_NOTEBOOK_SEQ_GAP", f"{rel}: duplicate seq {seq}")
            continue
        by_seq[seq] = payload
        digest_by_seq[seq] = _jws_digest(text)
    if len(tenants) > 1:
        findings.add("ERR_NOTEBOOK_TENANT_MIXED", f"notebook tenants: {sorted(tenants)}")
    _nb_check_seq_chain(by_seq, digest_by_seq, findings)
    if fix4:
        prev_mseq: int | None = None
        for seq in sorted(by_seq):
            mseq = by_seq[seq].get("mandate_seq")
            if not isinstance(mseq, int) or isinstance(mseq, bool):
                continue
            if prev_mseq is not None and mseq < prev_mseq:
                findings.add("ERR_MANDATE_ROLLBACK", f"seq {seq}: mandate_seq {mseq} < prior {prev_mseq}")
            prev_mseq = mseq if prev_mseq is None else max(prev_mseq, mseq)
    summary["entry_count"] = len(by_seq)
    summary["tenant_sha256"] = sorted(tenants)[0] if len(tenants) == 1 else None
    summary.update(_nb_check_stubs(
        stubs_raw, by_seq, digest_by_seq, tenants, frm, until, witness_pub, witness_kid, findings,
        fix4=fix4, receipt_by_kid=receipt_by_kid, anchor_by_hour=anchor_by_hour,
        anchor_states=anchor_states,
        disputes=disputes, mandate_anchor_epochs=mandate_anchor_epochs))
    if fix4:
        summary["disputes"] = disputes
    if key_history_summary is not None:
        key_history_summary["disputes"] = disputes
    return summary

def _nb_check_seq_chain(by_seq, digest_by_seq, findings) -> None:
    seqs = sorted(by_seq)
    if seqs != list(range(1, len(seqs) + 1)):
        findings.add("ERR_NOTEBOOK_SEQ_GAP", f"seq must be 1..N contiguous, got {seqs}")
    for seq in seqs:
        expected = ZERO64 if seq == 1 else digest_by_seq.get(seq - 1, "")
        if by_seq[seq].get("prev_entry_sha256") != expected:
            findings.add("ERR_NOTEBOOK_CHAIN_BROKEN", f"seq {seq}: prev_entry_sha256 mismatch")

def _nb_check_stub_fix4(s: dict[str, Any], in_hour: list[dict[str, Any]], by_seq: dict[int, dict[str, Any]],
                        *, receipt_by_kid: dict[str, dict[str, Any]], anchor_by_hour: dict[str, int | None],
                        anchor_states: dict[str, str], disputes: list[dict[str, Any]] | None,
                        mandate_anchor_epochs: dict[int, int | None] | None,
                        findings: Find) -> None:
    """Fix #4 per-stub tail: key-use timing, mandate_seq final-entry check,
    out-of-band mandate censorship. Extracted to keep _nb_check_stubs flat."""
    p = s["payload"]
    _check_key_use(
        rel=s["path"], signer_kid=p.get("active_receipt_kid"), by_kid=receipt_by_kid or {},
        iat=p.get("iat"), anchor_epoch=(anchor_by_hour or {}).get(p["hour_utc"]),
        disputes=disputes if disputes is not None else [], findings=findings,
        anchor_state=(anchor_states or {}).get(p["hour_utc"]))
    if in_hour:
        final_seq = max(q.get("seq") for q in in_hour)
        final_payload = by_seq.get(final_seq) or {}
        if p.get("mandate_seq") != final_payload.get("mandate_seq"):
            findings.add("ERR_MANDATE_ROLLBACK", f"{s['path']}: stub mandate_seq {p.get('mandate_seq')} != final entry of hour mandate_seq {final_payload.get('mandate_seq')}")
    anchor_epoch = (anchor_by_hour or {}).get(p["hour_utc"])
    if anchor_epoch is None or not mandate_anchor_epochs:
        return
    for mseq, t_anchor in sorted(mandate_anchor_epochs.items()):
        if t_anchor is not None and anchor_epoch > t_anchor and p.get("mandate_seq") is not None and p["mandate_seq"] < mseq:
            findings.add("ERR_MANDATE_REVOCATION_IGNORED", f"{s['path']}: anchored after mandate_{mseq:04d} anchor but mandate_seq {p.get('mandate_seq')} < {mseq}")


def _nb_check_stubs(
    stubs_raw, by_seq, digest_by_seq, tenants, frm, until, witness_pub, witness_kid, findings,
    *, fix4: bool = False, receipt_by_kid: dict[str, dict[str, Any]] | None = None,
    anchor_by_hour: dict[str, int | None] | None = None, disputes: list[dict[str, Any]] | None = None,
    mandate_anchor_epochs: dict[int, int | None] | None = None,
    anchor_states: dict[str, str] | None = None,
) -> dict[str, Any]:
    stubs: list[dict[str, Any]] = []
    stub_tenants: set[str] = set()
    for ent in sorted(stubs_raw, key=lambda e: e["path"]):
        rel = ent["path"]
        text = ent["data"].decode("ascii", "replace").strip()
        try:
            header, payload, signing_input, sig = load_jws(text)
        except EvidenceError as exc:
            findings.add("ERR_STUB_CHAIN_BROKEN", f"{rel}: {exc.detail}")
            continue
        receipt_by_kid = receipt_by_kid or {}
        signer = receipt_by_kid.get(header.get("kid") or "") if fix4 else None
        shape_ok = (
            header.get("alg") == "EdDSA" and header.get("typ") == STUB_TYP
            and (header.get("kid") in receipt_by_kid if fix4 else header.get("kid") == witness_kid)
            and len(sig) == 64
            and set(payload) == (STUB_PAYLOAD_KEYS | STUB_FIX4_KEYS if fix4 else STUB_PAYLOAD_KEYS)
            and payload.get("v") == V
            and isinstance(payload.get("hour_utc"), str) and bool(HOUR_RE.match(payload.get("hour_utc") or ""))
            and isinstance(payload.get("last_seq"), int) and not isinstance(payload.get("last_seq"), bool)
            and isinstance(payload.get("last_entry_sha256"), str)
            and isinstance(payload.get("prev_stub_sha256"), str)
            and isinstance(payload.get("entries_in_hour"), int) and not isinstance(payload.get("entries_in_hour"), bool)
            and isinstance(payload.get("crossings_in_hour"), int) and not isinstance(payload.get("crossings_in_hour"), bool)
        )
        if fix4:
            shape_ok = shape_ok and isinstance(payload.get("mandate_seq"), int) \
                and not isinstance(payload.get("mandate_seq"), bool) \
                and payload.get("active_receipt_kid") == header.get("kid") \
                and signer is not None and payload.get("next_kid_sha256") == signer.get("next_kid_sha256")
            if not shape_ok or payload.get("active_receipt_kid") != header.get("kid") \
                    or (signer is not None and payload.get("next_kid_sha256") != signer.get("next_kid_sha256")):
                findings.add("ERR_UNROOTED_KEY_ROTATION", f"{rel}: active_receipt_kid/next_kid_sha256 mismatch vs receipt history")
        try:
            (signer["pub"] if signer else witness_pub).verify(sig, signing_input)
            sig_ok = True
        except InvalidSignature:
            sig_ok = False
        if not sig_ok:
            findings.add("ERR_STUB_CHAIN_BROKEN", f"{rel}: bad receipt signature" if fix4 else f"{rel}: bad witness signature")
        if not shape_ok:
            findings.add("ERR_STUB_CHAIN_BROKEN", f"{rel}: header or payload shape invalid")
            continue
        stub_tenants.add(str(payload.get("tenant_sha256")))
        if rel != f"stubs/{payload['hour_utc']}.jws":
            findings.add("ERR_STUB_CHAIN_BROKEN", f"{rel}: filename must be stubs/<hour_utc>.jws")
        iat = payload.get("iat")
        if not isinstance(iat, int) or isinstance(iat, bool) or not (frm <= iat <= until):
            findings.add("ERR_MANDATE_EXPIRED", f"{rel}: iat outside CFO window")
        stubs.append({"path": rel, "payload": payload, "digest": _jws_digest(text)})
    if len(stub_tenants) > 1:
        findings.add("ERR_NOTEBOOK_TENANT_MIXED", f"stub tenants: {sorted(stub_tenants)}")
    if tenants and stub_tenants and tenants != stub_tenants:
        findings.add("ERR_NOTEBOOK_TENANT_MIXED", "stub tenant != notebook tenant")
    stubs.sort(key=lambda s: s["payload"]["hour_utc"])
    hours = [s["payload"]["hour_utc"] for s in stubs]
    epochs: list[int] = []
    for s in stubs:
        try:
            epochs.append(_hour_epoch(s["payload"]["hour_utc"], s["path"]))
        except EvidenceError as exc:
            findings.add("ERR_STUB_CHAIN_BROKEN", exc.detail)
    if epochs and epochs != list(range(epochs[0], epochs[0] + 3600 * len(epochs), 3600)):
        findings.add("ERR_STUB_CHAIN_BROKEN", f"stub hours must be contiguous, got {hours}")
    prev_digest = ZERO64
    for s in stubs:
        if s["payload"].get("prev_stub_sha256") != prev_digest:
            findings.add("ERR_STUB_CHAIN_BROKEN", f"{s['path']}: prev_stub_sha256 mismatch")
        prev_digest = s["digest"]
    for s in stubs:
        p = s["payload"]
        last = p["last_seq"]
        if last not in digest_by_seq:
            findings.add("ERR_TWO_NOTEBOOKS_DETECTED", f"{s['path']}: last_seq {last} absent")
        elif digest_by_seq[last] != p["last_entry_sha256"]:
            findings.add("ERR_TWO_NOTEBOOKS_DETECTED", f"{s['path']}: last_entry_sha256 mismatch at seq {last}")
        in_hour = [q for q in by_seq.values() if q["hour_utc"] == p["hour_utc"]]
        crossings = sum(1 for q in in_hour if q["entry_kind"] in ("allow", "deny"))
        if p["entries_in_hour"] != len(in_hour) or p["crossings_in_hour"] != crossings:
            # Cross-check only: stubs may be intact while the notebook is not.
            findings.add("ERR_STUB_NOTEBOOK_MISMATCH", f"{s['path']}: hour counts != notebook slice")
        if crossings == 0 and not any(q["entry_kind"] == "heartbeat" for q in in_hour):
            findings.add("ERR_QUIET_HOUR_UNWITNESSED", f"{p['hour_utc']}: no crossing and no heartbeat")
        if fix4:
            _nb_check_stub_fix4(
                s, in_hour, by_seq, receipt_by_kid=receipt_by_kid or {},
                anchor_by_hour=anchor_by_hour or {}, anchor_states=anchor_states or {},
                disputes=disputes, mandate_anchor_epochs=mandate_anchor_epochs,
                findings=findings)
    if stubs and by_seq and max(by_seq) < max(s["payload"]["last_seq"] for s in stubs):
        findings.add("ERR_NOTEBOOK_TRUNCATED", "notebook max seq < stub max last_seq")
    return {"stub_count": len(stubs), "stub_hours": hours}

# === Section 7: Stage 3 orchestrator and CLI =================================
#
# The orchestrator is split into small helpers (defined in earlier sections
# where they belong) so this top-level flow reads top-to-bottom with early
# returns only -- max indent depth <= 4.


def _one_artifact(by_kind: dict[str, list[dict[str, Any]]], kind: str) -> dict[str, Any]:
    lst = by_kind.get(kind) or []
    require(len(lst) == 1, f"expected exactly one {kind} artifact, found {len(lst)}")
    return lst[0]


def _load_attest_key(by_kind: dict[str, list[dict[str, Any]]]) -> tuple[dict[str, bytes], bytes | None]:
    """(attest_pubkeys by kid, attest_raw) from keys/attest_pubkey.jwk."""
    if not by_kind.get("attest_pubkey"):
        return {}, None
    doc, _pub, raw = _load_single_jwk(
        _one_artifact(by_kind, "attest_pubkey")["data"], "keys/attest_pubkey.jwk", "payment_caller")
    return {doc["kid"]: raw}, raw


def _verify_fix4_policy(by_kind: dict[str, list[dict[str, Any]]], entries: list[dict[str, Any]],
                        *, custody: dict[str, Any], keys: dict[str, Ed25519PublicKey],
                        mandate_pub: Ed25519PublicKey, cfo_kid: str, cfo_raw: bytes,
                        witness_raw: bytes, caller_raws: dict[str, bytes],
                        external_stubs_dir: Path | None, external_mandates_dir: Path | None,
                        policy_cfo_kid: str | None, policy_receipt_kid: str | None,
                        anchor_ctx: _AnchorCtx, findings: Find,
                        ) -> tuple[dict[str, Any], dict[str, dict[str, Any]], dict[int, dict[str, Any]],
                                   dict[int, int | None], dict[str, int | None], dict[str, str], list[str]]:
    """Fix #4 layer: mandate versions, key history, policy pins, external
    anchor cross-checks. Returns (key_history, receipt_by_kid, versions,
    mandate_anchor_epochs, ext_stub_anchors, ext_stub_states, warnings)."""
    versions = _verify_mandate_versions(
        by_kind, legacy_custody=custody, mandate_pub=mandate_pub,
        mandate_doc_kid=cfo_kid, fix4=True, findings=findings)
    key_history, receipt_by_kid = _load_receipt_key_history(
        by_kind, cfo_raw=cfo_raw, witness_raw=witness_raw,
        caller_raws=caller_raws, findings=findings)
    _policy_receipt_check(key_history, policy_receipt_kid, findings)
    pack_by_rel = {e["path"]: e["data"] for e in entries}
    mandate_epochs, _mandate_states = _check_external_mandates(
        external_mandates_dir, mandate_versions=versions,
        mandate_pub=mandate_pub, mandate_doc_kid=cfo_kid,
        pack_by_rel=pack_by_rel, findings=findings, ctx=anchor_ctx)
    pack_stubs = {e["path"][len("stubs/"):-len(".jws")]: e["data"]
                  for e in by_kind.get("hourly_stub") or []}
    ext_anchors, ext_states = _check_external_stubs(
        Path("."), external_stubs_dir, pack_stubs, findings, anchor_ctx)
    warnings: list[str] = []
    if external_stubs_dir is None:
        warnings.append(f"no --external-stubs-dir supplied; check stub anchors for receipt kids {sorted(receipt_by_kid)} and CFO kid {custody['mandate_kid']}")
    if external_mandates_dir is None and (policy_cfo_kid is None or policy_receipt_kid is None or external_stubs_dir is None):
        warnings.append(f"no --external-mandates-dir supplied; check mandate anchors for CFO kid {custody['mandate_kid']} and receipt kids {sorted(receipt_by_kid)}")
    if policy_cfo_kid is None or policy_receipt_kid is None:
        warnings.append(f"policy pins omitted (--policy-cfo-kid/--policy-receipt-kid); check CFO kid {custody['mandate_kid']} and receipt kids {sorted(receipt_by_kid)} against expected thumbprints")
    return key_history, receipt_by_kid, versions, mandate_epochs, ext_anchors, ext_states, warnings
def _make_anchor_ctx(root: Path, external_stubs_dir: Path | None,
                     external_mandates_dir: Path | None, *, allow_fixture_anchors: bool,
                     allow_synthetic_pow: bool, bitcoin_headers_path: Path | None,
                     findings: Find) -> _AnchorCtx:
    return _AnchorCtx(
        allow_fixture_anchors=allow_fixture_anchors,
        allow_synthetic_pow=allow_synthetic_pow,
        headers=_load_bitcoin_headers(root, [external_stubs_dir, external_mandates_dir],
                                      bitcoin_headers_path, findings))


def _stage3_doc(entries: list[dict[str, Any]], *, fix4: bool, custody: dict[str, Any] | None,
                notebook: dict[str, Any], key_history: dict[str, Any], warnings: list[str],
                anchor_ctx: _AnchorCtx, findings: Find) -> dict[str, Any]:
    """Assemble the output document; Fix #5 honesty markers always emitted."""
    facts = _stage2_empty_facts()
    facts["notebook_entry_count"] = notebook.get("entry_count", 0)
    facts["stub_count"] = notebook.get("stub_count", 0)
    doc = _base_doc("stage3_notebook_stubs", facts, NOT_ESTABLISHED_STAGE3)
    doc["mandate_custody"] = custody
    doc["notebook"] = notebook
    if not fix4:
        for _k in ("key_history", "external_anchor_warnings", "honesty_statement"):
            doc.pop(_k, None)
        doc["artifacts"] = [
            {"path": e["path"], "kind": e["kind"], "sha256": sha256_hex(e["data"])} for e in entries
        ]
        return doc
    doc["key_history"] = key_history
    doc["external_anchor_warnings"] = warnings
    doc["honesty_statement"] = HONESTY_STATEMENT_FIX4
    doc["ots_anchors"] = anchor_ctx.details
    if anchor_ctx.fixture_used:
        findings.add("WARN_FIXTURE_ANCHOR_MODE",
                     "synthetic .anchor.json fixture(s) trusted under --allow-fixture-anchors; "
                     "this run is NOT a live Bitcoin-verified anchor check")
    if anchor_ctx.pow_synthetic_used:
        findings.add("WARN_SYNTHETIC_POW_MODE",
                     "one or more block headers passed with --allow-synthetic-pow (PoW waived); "
                     "headers are local synthetic test headers")
    doc["anchors"]["fixture_anchor_mode"] = anchor_ctx.fixture_used
    doc["anchors"]["synthetic_pow_mode"] = anchor_ctx.pow_synthetic_used
    doc["artifacts"] = [
        {"path": e["path"], "kind": e["kind"], "sha256": sha256_hex(e["data"])} for e in entries
    ]
    return doc
def _verify_stage3_body(
    root: Path, findings: Find,
    *, policy_cfo_kid: str | None = None, policy_receipt_kid: str | None = None,
    external_stubs_dir: Path | None = None, external_mandates_dir: Path | None = None,
    anchor_ctx: _AnchorCtx | None = None,
    allow_fixture_anchors: bool = False,
    allow_synthetic_pow: bool = False,
    bitcoin_headers_path: Path | None = None,
) -> dict[str, Any]:
    """Top-level Stage 3 flow. Early returns only; helpers do the nesting."""
    if anchor_ctx is None:
        anchor_ctx = _make_anchor_ctx(
        root, external_stubs_dir, external_mandates_dir,
        allow_fixture_anchors=allow_fixture_anchors,
        allow_synthetic_pow=allow_synthetic_pow,
        bitcoin_headers_path=bitcoin_headers_path, findings=findings)
    entries = _load_manifest(root, findings)
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for e in entries:
        by_kind.setdefault(e["kind"], []).append(e)
    mandate = parse_json(_one_artifact(by_kind, "mandate")["data"], "mandate.json")
    mandate_digest = sha256_hex(canonical_compact(mandate))
    keys = _keys_from_jwks(parse_json(_one_artifact(by_kind, "jwks")["data"], "jwks.json"))
    fix4 = bool(by_kind.get("receipt_key_history"))
    attest_pubkeys, attest_raw = _load_attest_key(by_kind)
    caller_raws = _fix4_caller_raws(by_kind, attest_pubkeys) if fix4 else dict(attest_pubkeys)
    custody = _verify_mandate_custody(
        by_kind, mandate=mandate, mandate_digest=mandate_digest,
        attest_pubkeys=attest_pubkeys, jwks_keys=keys, findings=findings,
        fix4=fix4, policy_cfo_kid=policy_cfo_kid)
    notebook: dict[str, Any] = {"entry_count": 0, "stub_count": 0}
    key_history: dict[str, Any] = {"tenant_sha256": None, "keys": [], "disputes": [], "status": "invalid"}
    if custody is None:
        return _stage3_doc(
        entries, fix4=fix4, custody=None, notebook=notebook,
        key_history=key_history, warnings=[], anchor_ctx=anchor_ctx,
        findings=findings)
    witness_pub = keys.get(custody["witness_kid"])
    if witness_pub is None:
        findings.add("ERR_NOTEBOOK_CHAIN_BROKEN", "witness key absent from jwks.json")
        return _stage3_doc(
        entries, fix4=fix4, custody=custody, notebook=notebook,
        key_history=key_history, warnings=[], anchor_ctx=anchor_ctx,
        findings=findings)
    if attest_raw is not None and witness_pub.public_bytes_raw() == attest_raw:
        findings.add("ERR_SHARED_CUSTODY_KEY", "witness key equals payment-caller attest key")
    _wd, _wp, witness_raw = _load_single_jwk(_one_artifact(by_kind, "witness_pubkey")["data"], "keys/witness_pubkey.jwk", WITNESS_ROLE)
    _md, mandate_pub, cfo_raw = _load_single_jwk(_one_artifact(by_kind, "mandate_pubkey")["data"], "keys/insured_mandate_pubkey.jwk", MANDATE_ROLE)
    receipt_by_kid: dict[str, dict[str, Any]] = {}
    mandate_versions: dict[int, dict[str, Any]] = {}
    mandate_epochs: dict[int, int | None] = {}
    ext_anchors: dict[str, int | None] = {}
    ext_states: dict[str, str] = {}
    warnings: list[str] = []
    if fix4:
        (key_history, receipt_by_kid, mandate_versions, mandate_epochs,
         ext_anchors, ext_states, warnings) = _verify_fix4_policy(
            by_kind, entries, custody=custody, keys=keys, mandate_pub=mandate_pub,
            cfo_kid=_md["kid"], cfo_raw=cfo_raw, witness_raw=witness_raw,
            caller_raws=caller_raws, external_stubs_dir=external_stubs_dir,
            external_mandates_dir=external_mandates_dir,
            policy_cfo_kid=policy_cfo_kid, policy_receipt_kid=policy_receipt_kid,
            anchor_ctx=anchor_ctx, findings=findings)
    notebook = _verify_notebook_stubs(
        by_kind, custody=custody, mandate_digest=mandate_digest, mandate=mandate,
        witness_pub=witness_pub, witness_kid=custody["witness_kid"], findings=findings,
        fix4=fix4, mandate_versions=mandate_versions, receipt_by_kid=receipt_by_kid,
        key_history_summary=key_history, mandate_anchor_epochs=mandate_epochs,
        anchor_ctx=anchor_ctx, external_stub_anchors=ext_anchors,
        external_stub_states=ext_states)
    if fix4:
        key_history["status"] = "invalid" if findings.items else ("disputed" if key_history.get("disputes") else "clean")
    return _stage3_doc(
    entries, fix4=fix4, custody=custody, notebook=notebook,
    key_history=key_history, warnings=warnings,
    anchor_ctx=anchor_ctx, findings=findings)


def _stage3_failure(findings: Find, anchor_state: str, fix4: bool = False) -> dict[str, Any]:
    doc = _base_doc("stage3_notebook_stubs", _stage2_empty_facts(), NOT_ESTABLISHED_STAGE3)
    doc["mandate_custody"] = None
    doc["notebook"] = {"entry_count": 0, "stub_count": 0}
    if not fix4:
        for _k in ("key_history", "external_anchor_warnings", "honesty_statement"):
            doc.pop(_k, None)
    doc["anchors"]["anchor_state"] = anchor_state
    return _merge_mechanical(doc, findings)


def verify_stage3(
    root: Path,
    *, policy_cfo_kid: str | None = None, policy_receipt_kid: str | None = None,
    external_stubs_dir: Path | None = None, external_mandates_dir: Path | None = None,
    anchor_ctx: _AnchorCtx | None = None,
    allow_fixture_anchors: bool = False,
    allow_synthetic_pow: bool = False,
    bitcoin_headers_path: Path | None = None,
) -> dict[str, Any]:
    findings = Find()
    try:
        doc = _verify_stage3_body(
            root, findings, policy_cfo_kid=policy_cfo_kid, policy_receipt_kid=policy_receipt_kid,
            external_stubs_dir=external_stubs_dir, external_mandates_dir=external_mandates_dir,
            anchor_ctx=anchor_ctx, allow_fixture_anchors=allow_fixture_anchors,
            allow_synthetic_pow=allow_synthetic_pow,
            bitcoin_headers_path=bitcoin_headers_path)
    except EvidenceError as exc:
        findings.add(exc.code, exc.detail)
        return _stage3_failure(findings, "not_evaluated")
    except Exception as exc:  # noqa: BLE001 - a verifier error is reported, never swallowed
        findings.add("VERIFIER_ERROR", f"{type(exc).__name__}: {exc}")
        return _stage3_failure(findings, "not_evaluated")
    return _merge_mechanical(doc, findings)


def verify_pack(
    root: Path,
    *,
    policy_cfo_kid: str | None = None,
    policy_receipt_kid: str | None = None,
    external_stubs_dir: Path | None = None,
    external_mandates_dir: Path | None = None,
    allow_fixture_anchors: bool = False,
    allow_synthetic_pow: bool = False,
    bitcoin_headers_path: Path | None = None,
) -> dict[str, Any]:
    """Stage 3 dispatch (single-purpose): notebook/stubs packs only."""
    root = Path(root).resolve()
    try:
        return verify_stage3(
            root, policy_cfo_kid=policy_cfo_kid, policy_receipt_kid=policy_receipt_kid,
            external_stubs_dir=external_stubs_dir, external_mandates_dir=external_mandates_dir,
            allow_fixture_anchors=allow_fixture_anchors,
            allow_synthetic_pow=allow_synthetic_pow,
            bitcoin_headers_path=bitcoin_headers_path)
    except Exception as exc:  # noqa: BLE001 - the verifier always emits one document
        findings = Find()
        findings.add("VERIFIER_ERROR", f"{type(exc).__name__}: {exc}")
        doc = _base_doc("unknown", _stage2_empty_facts(), NOT_ESTABLISHED_STAGE3)
        doc["anchors"]["anchor_state"] = "not_evaluated"
        return _merge_mechanical(doc, findings)
def render_text(doc: dict[str, Any]) -> str:
    facts = doc.get("facts") or {}
    lines = [
        f"pack_kind: {doc.get('pack_kind')}",
        f"mechanical_integrity: {doc['mechanical_integrity']}",
        f"exit_code: {facts.get('exit_code')}",
    ]
    for f in doc.get("mechanical_findings") or []:
        lines.append(f"finding {f['code']}: {f['detail']}")
    nb = doc.get("notebook") or {}
    lines.append(f"notebook entries: {nb.get('entry_count', 0)}; stubs: {nb.get('stub_count', 0)}")
    kh = doc.get("key_history") or {}
    if kh:
        lines.append(f"key_history status: {kh.get('status')}")
        for d in kh.get("disputes") or []:
            lines.append(f"dispute {d.get('code')}: {d.get('path')} kid={d.get('kid')}")
    for w in doc.get("external_anchor_warnings") or []:
        lines.append(f"warning: {w}")
    for a in doc.get("ots_anchors") or []:
        lines.append(f"ots anchor {a.get('subject')}: {a.get('state')}")
    anchors = doc.get("anchors") or {}
    for key in sorted(anchors):
        lines.append(f"anchor.{key}: {anchors[key]}")
    lines.append(f"RESULT: mechanical_integrity={doc['mechanical_integrity']} "
                 f"exit_code={facts.get('exit_code')}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline verifier for a Metrecept Stage 3 evidence pack")
    parser.add_argument("pack_dir", nargs="?", default=str(Path(__file__).resolve().parent))
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--report-out", default="")
    parser.add_argument("--policy-cfo-kid", default=None)
    parser.add_argument("--policy-receipt-kid", default=None)
    parser.add_argument("--external-stubs-dir", default=None)
    parser.add_argument("--external-mandates-dir", default=None)
    parser.add_argument("--allow-fixture-anchors", action="store_true", default=False,
                        help="trust synthetic .anchor.json timestamps (offline unit tests only); "
                             "emits WARN_FIXTURE_ANCHOR_MODE")
    parser.add_argument("--allow-synthetic-pow", action="store_true", default=False,
                        help="waive block-header PoW target check (local synthetic test headers only)")
    parser.add_argument("--bitcoin-headers", default=None,
                        help="JSON file mapping str(height) -> 80-byte block header hex")
    args = parser.parse_args(argv)
    doc = verify_pack(
        Path(args.pack_dir),
        policy_cfo_kid=args.policy_cfo_kid,
        policy_receipt_kid=args.policy_receipt_kid,
        external_stubs_dir=Path(args.external_stubs_dir) if args.external_stubs_dir else None,
        external_mandates_dir=Path(args.external_mandates_dir) if args.external_mandates_dir else None,
        allow_fixture_anchors=args.allow_fixture_anchors,
        allow_synthetic_pow=args.allow_synthetic_pow,
        bitcoin_headers_path=Path(args.bitcoin_headers) if args.bitcoin_headers else None,
    )
    if args.report_out:
        out = Path(args.report_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.format == "json":
        sys.stdout.write(json.dumps(doc, sort_keys=True) + "\n")
    else:
        sys.stdout.write(render_text(doc) + "\n")
    return int(doc["facts"].get("exit_code", 1))


if __name__ == "__main__":
    sys.exit(main())
