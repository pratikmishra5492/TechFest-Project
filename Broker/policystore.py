"""Hot-reloading policy and catalogue watcher. Each (re)load is written to the audit log."""

from __future__ import annotations

import os
import re
import threading
from pathlib import Path

import yaml

LEVELS = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}
DEFAULT_POLICY = Path(__file__).with_name("policy.yaml")


class PolicyStore:
    def __init__(self, path: str | os.PathLike | None, on_event=None):
        self.path = Path(path or os.environ.get("MYBROKER_POLICY") or DEFAULT_POLICY)
        self.on_event = on_event or (lambda *a, **k: None)
        self._lock = threading.Lock()
        self._mtime = None
        self._cfg: dict | None = None
        self._digest = ""
        self.reload(initial=True)

    @staticmethod
    def validate(cfg) -> dict:
        if not isinstance(cfg, dict) or not isinstance(cfg.get("agents"), dict):
            raise ValueError("policy needs an 'agents' mapping")
        t = cfg.get("thresholds") or {}
        if not (0 < t.get("monitor", 25) < t.get("step_up", 50) < t.get("block", 75) <= 100):
            raise ValueError("thresholds must satisfy 0 < monitor < step_up < block <= 100")
        if cfg.get("unknown_resource_classification", "Internal") not in LEVELS:
            raise ValueError("unknown_resource_classification must be Public/Internal/Confidential/Restricted")
        for name, prof in cfg["agents"].items():
            if not isinstance(prof, dict) or not isinstance(prof.get("allow_tools", []), list):
                raise ValueError(f"agent {name}: allow_tools must be a list")
            if prof.get("max_level_other", "Internal") not in LEVELS:
                raise ValueError(f"agent {name}: bad max_level_other")
        re.compile(cfg.get("admin_policy_pattern", "admin"))
        cfg.setdefault("defaults", {})
        cfg.setdefault("global_deny_tools", {})
        cfg.setdefault("resource_rules", [])
        return cfg

    def reload(self, initial: bool = False) -> bool:
        import hashlib

        with self._lock:
            try:
                raw = self.path.read_bytes()
                cfg = self.validate(yaml.safe_load(raw))
            except Exception as exc:  # noqa: BLE001  keep the last good policy
                self.on_event("policy.rejected", f"policy file {self.path.name} rejected, keeping the previous policy: {exc}")
                if self._cfg is None:
                    raise
                self._mtime = self.path.stat().st_mtime_ns
                return False
            self._cfg = cfg
            self._mtime = self.path.stat().st_mtime_ns
            self._digest = hashlib.sha256(raw).hexdigest()[:16]
            self.on_event("policy.load" if initial else "policy.reload",
                          f"policy version {cfg.get('version')} sha256:{self._digest} loaded from {self.path.name}")
            return True

    def get(self) -> dict:
        try:
            if self.path.stat().st_mtime_ns != self._mtime:
                self.reload()
        except OSError:
            pass
        return self._cfg  # type: ignore[return-value]

    @property
    def digest(self) -> str:
        return self._digest
