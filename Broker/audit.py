"""Tamper-evident audit log (JSON Lines) and its command line.

Scheme: every record carries `seq`, `prev_hash`, `hash` = SHA-256(canonical record without hash/mac) and
`mac` = HMAC-SHA256(key, hash). A signed head file `<log>.head` anchors the newest record outside the log.

Resists  : modification, deletion, insertion, reordering (hash chain + seq), recomputing hashes by hand
           without the key (HMAC), truncation of the tail when the head file travels with the log.
Does not : an attacker who holds the key AND rewrites the log and head; a wholesale replacement of log and head
           by an older, internally consistent pair. Mitigation: set MYBROKER_AUDIT_KEY from a secret store
           and copy `<log>.head` to a write-once location.

    python -m mybroker.audit verify audit.jsonl      exit 0 intact, 1 tampered, 2 cannot verify
    python -m mybroker.audit show   audit.jsonl      human-readable view
    python -m mybroker.audit export audit.jsonl      ECS-style NDJSON for a SIEM
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64
INTEGRITY_FIELDS = ("hash", "mac")


def canonical(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k not in INTEGRITY_FIELDS}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def _hash(record: dict) -> str:
    return hashlib.sha256(canonical(record)).hexdigest()


def _mac(key: bytes, text: str) -> str:
    return hmac.new(key, text.encode(), hashlib.sha256).hexdigest()


def find_key(log: Path, key_file: str | None = None) -> bytes | None:
    env = os.environ.get("MYBROKER_AUDIT_KEY")
    if env:
        return env.encode()
    for candidate in (key_file, os.environ.get("MYBROKER_AUDIT_KEY_FILE"), str(log) + ".key"):
        if candidate and Path(candidate).is_file():
            return Path(candidate).read_text().strip().encode()
    return None


class AuditLog:
    """Single-writer, append-only. Safe to call from several threads."""

    def __init__(self, path: str | os.PathLike, fsync: bool = True):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.head_path = Path(str(self.path) + ".head")
        self.key_path = Path(str(self.path) + ".key")
        self.fsync = fsync
        self._lock = threading.Lock()
        self.key = self._load_or_create_key()
        self._seq, self._prev = self._recover()

    def _load_or_create_key(self) -> bytes:
        env = os.environ.get("MYBROKER_AUDIT_KEY")
        if env:
            return env.encode()
        if self.key_path.is_file():
            return self.key_path.read_text().strip().encode()
        key = secrets.token_hex(32)
        self.key_path.write_text(key)
        try:
            os.chmod(self.key_path, 0o600)
        except OSError:
            pass
        return key.encode()

    def _recover(self) -> tuple[int, str]:
        """Continue the chain of an existing log after a restart."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, GENESIS
        last = None
        with self.path.open("rb") as f:
            for line in f:
                if line.strip():
                    last = line
        try:
            rec = json.loads(last)
            return int(rec["seq"]) + 1, str(rec["hash"])
        except (ValueError, KeyError, TypeError):
            return 0, GENESIS

    def append(self, fields: dict) -> dict:
        with self._lock:
            rec = {"seq": self._seq, "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds")}
            rec.update(fields)
            rec["seq"] = self._seq
            rec["prev_hash"] = self._prev
            rec["hash"] = _hash(rec)
            rec["mac"] = _mac(self.key, rec["hash"])
            line = json.dumps(rec, sort_keys=True, ensure_ascii=False, default=str) + "\n"
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
                if self.fsync:
                    os.fsync(f.fileno())
            head = {"seq": rec["seq"], "hash": rec["hash"], "mac": _mac(self.key, f"HEAD|{rec['seq']}|{rec['hash']}")}
            tmp = self.head_path.with_suffix(".head.tmp")
            tmp.write_text(json.dumps(head))
            os.replace(tmp, self.head_path)
            self._seq += 1
            self._prev = rec["hash"]
            return rec


# ---- verification ------------------------------------------------------------------------------------------------
def verify(log: Path, key: bytes | None, require_mac: bool = False) -> tuple[bool, str]:
    """Return (ok, message). The message names the first bad record and what is wrong with it."""
    if not log.is_file():
        return False, f"{log}: no such file"
    prev, last = GENESIS, None
    with log.open(encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                return False, f"line {lineno}: not valid JSON (record damaged)"
            if not isinstance(rec, dict) or "seq" not in rec or "hash" not in rec:
                return False, f"line {lineno}: missing seq/hash"
            expected = 0 if last is None else last["seq"] + 1
            if rec["seq"] != expected:
                kind = "records deleted or reordered" if rec["seq"] > expected else "record inserted, duplicated or reordered"
                return False, f"line {lineno} (seq {rec['seq']}): expected seq {expected}: {kind}"
            if rec.get("prev_hash") != prev:
                return False, f"line {lineno} (seq {rec['seq']}): prev_hash does not match the previous record: chain broken"
            if _hash(rec) != rec["hash"]:
                return False, f"line {lineno} (seq {rec['seq']}): content does not match its hash: record modified"
            if key is not None:
                if not hmac.compare_digest(_mac(key, rec["hash"]), str(rec.get("mac", ""))):
                    return False, f"line {lineno} (seq {rec['seq']}): MAC invalid: record forged or rehashed without the key"
            elif require_mac:
                return False, "cannot check MACs: no key found (set MYBROKER_AUDIT_KEY or --key-file)"
            prev, last = rec["hash"], rec
    if last is None:
        return False, "log is empty"
    head_path = Path(str(log) + ".head")
    if head_path.is_file():
        try:
            head = json.loads(head_path.read_text())
        except ValueError:
            return False, "head file is damaged"
        if key is not None and not hmac.compare_digest(_mac(key, f"HEAD|{head['seq']}|{head['hash']}"), str(head.get("mac", ""))):
            return False, "head file signature invalid"
        if head["seq"] != last["seq"] or head["hash"] != last["hash"]:
            if head["seq"] > last["seq"]:
                return False, f"log ends at seq {last['seq']} but the signed head says seq {head['seq']}: tail truncated"
            return False, f"head (seq {head['seq']}) does not match the last record (seq {last['seq']})"
    note = "" if key is not None else " (MAC not checked: no key available)"
    anchored = " head anchored" if head_path.is_file() else " no head file"
    return True, f"OK: {last['seq'] + 1} records, chain intact,{anchored}{note}"


# ---- SIEM export and human view ----------------------------------------------------------------------------------
_OUTCOME = {"ALLOW": "success", "MONITOR": "success", "STEP_UP": "unknown", "BLOCK": "failure"}


def to_ecs(rec: dict) -> dict:
    return {
        "@timestamp": rec.get("ts"),
        "event": {
            "kind": "event", "category": ["intrusion_detection"], "type": ["denied" if rec.get("decision") == "BLOCK" else "allowed"],
            "action": rec.get("tool"), "outcome": _OUTCOME.get(rec.get("decision"), "unknown"),
            "reason": rec.get("reason"), "risk_score": rec.get("risk_score"), "sequence": rec.get("seq"),
        },
        "user": {"name": rec.get("agent")},
        "labels": {"run_id": rec.get("run_id"), "decision": rec.get("decision"), "classification": rec.get("classification")},
        "rule": {"id": rec.get("policy_ids")},
        "threat": {"indicator": {"description": rec.get("signals")}},
        "sentinel": rec,
    }


def _records(log: Path):
    with log.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="mybroker-audit", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="exit 0 if intact, 1 if tampered, 2 if it cannot be checked")
    v.add_argument("log")
    v.add_argument("--key-file")
    v.add_argument("--require-mac", action="store_true", help="fail when no key is available")
    s = sub.add_parser("show", help="human-readable view")
    s.add_argument("log")
    s.add_argument("--only", choices=["ALLOW", "MONITOR", "STEP_UP", "BLOCK"])
    e = sub.add_parser("export", help="ECS-style NDJSON (or a JSON array with --array)")
    e.add_argument("log")
    e.add_argument("--array", action="store_true")
    args = ap.parse_args(argv)
    log = Path(args.log)
    if args.cmd == "verify":
        try:
            ok, msg = verify(log, find_key(log, args.key_file), args.require_mac)
        except Exception as exc:  # noqa: BLE001
            print(f"cannot verify: {exc!r}", file=sys.stderr)
            return 2
        print(msg if ok else f"TAMPERED: {msg}")
        return 0 if ok else 1
    if args.cmd == "show":
        for r in _records(log):
            if args.only and r.get("decision") != args.only:
                continue
            print(f"#{r['seq']:<5} {r.get('ts','')[:23]}  {r.get('decision','?'):<8} {r.get('agent','?'):<9} {r.get('tool','?'):<22} {r.get('reason','')}")
        return 0
    docs = [to_ecs(r) for r in _records(log)]
    print(json.dumps(docs, indent=1) if args.array else "\n".join(json.dumps(d) for d in docs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
