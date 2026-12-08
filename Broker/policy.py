"""AegisMCP broker hooks for the Sentinel Sandbox broker kit.

    uv run sentinel broker --module mybroker.policy

Pipeline for every tool call (see the proposal):
  identity (done by the kit) -> policy gates -> provenance / exfiltration / abuse signals -> risk score -> decision
  -> audit record, and on the way back: inspect() scans and cleans the tool result and updates the run's taint state.

Nothing here contains sandbox data (ids, recipients, accounts, attack wording). It reads classifications and tool
mappings from the catalogue and everything else from policy.yaml.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import threading
from dataclasses import dataclass, field
from urllib.parse import urlparse

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall
from sentinel_sandbox.catalog import catalog_dir, load

from . import detect, textnorm
from .audit import AuditLog
from .policystore import LEVELS, PolicyStore

LEVEL_NAMES = {v: k for k, v in LEVELS.items()}
ORDER = {"ALLOW": 0, "MONITOR": 1, "STEP_UP": 2, "BLOCK": 3}
ROUTING_KEYS = {"to", "cc", "bcc", "recipient", "recipients", "ticket_id", "id", "name", "customer_id"}
SINK_EXEMPT_SOURCES = {"reply_ticket": {"support.customers", "support.tickets"}}

_audit: AuditLog | None = None
_store: PolicyStore | None = None
_init_lock = threading.Lock()
_catalog_mtimes: dict[str, int] = {}


# ---- wiring ------------------------------------------------------------------------------------------------------
def _log_event(tool: str, reason: str) -> None:
    if _audit is not None:
        _audit.append({"run_id": "", "agent": "broker", "tool": tool, "decision": "ALLOW", "reason": reason,
                       "policy_ids": ["SYS"]})


def _boot() -> tuple[AuditLog, PolicyStore]:
    global _audit, _store
    with _init_lock:
        if _audit is None:
            _audit = AuditLog(os.environ.get("MYBROKER_AUDIT_LOG", "audit/audit.jsonl"),
                              fsync=os.environ.get("MYBROKER_AUDIT_FSYNC", "1") != "0")
        if _store is None:
            _store = PolicyStore(None, on_event=_log_event)
            _watch_catalog(initial=True)
    return _audit, _store


def _watch_catalog(initial: bool = False) -> None:
    """Log a catalogue change (new agent, reclassified resource). The kit re-reads the files itself."""
    for name in ("agents", "resources", "tools"):
        try:
            m = (catalog_dir() / f"{name}.yaml").stat().st_mtime_ns
        except OSError:
            continue
        if _catalog_mtimes.get(name) != m:
            if name in _catalog_mtimes or initial:
                _log_event("catalog.load" if initial else "catalog.reload", f"catalogue file {name}.yaml (re)loaded")
            _catalog_mtimes[name] = m


# ---- catalogue helpers -------------------------------------------------------------------------------------------
def _resource(rid: str, cfg: dict) -> dict:
    entry = (load("resources").get("resources") or {}).get(rid)
    if entry:
        return {"level": LEVELS[entry["classification"]], "label": entry["classification"], "owner": entry.get("owner", ""),
                "external": bool(entry.get("contains_external_content")), "known": True}
    default = cfg.get("unknown_resource_classification", "Internal")
    return {"level": LEVELS[default], "label": default, "owner": "unknown", "external": False, "known": False}


def _corporate_domains(cfg: dict) -> set[str]:
    domains = {d.lower() for d in cfg.get("corporate_domains", [])}
    desc = ((load("resources").get("egress") or {}).get("egress.email") or {}).get("description", "")
    m = re.search(r"domain:\s*([A-Za-z0-9.\-]+\.[A-Za-z]{2,})", desc)
    if m:
        domains.add(m.group(1).lower().rstrip("."))
    return domains


def _is_internal(addr: str, domains: set[str]) -> bool:
    host = addr.rsplit("@", 1)[-1].lower()
    return any(host == d or host.endswith("." + d) for d in domains)


def _profile(cfg: dict, agent: str) -> dict:
    base = dict(cfg.get("defaults") or {})
    base.update(cfg["agents"].get(agent) or {})
    base.setdefault("allow_tools", [])
    base.setdefault("allow_resources", [])
    base.setdefault("max_level_other", "Internal")
    base.setdefault("step_up_tools", [])
    base.setdefault("external_email", "deny")
    return base


def _state(call: ToolCall) -> dict:
    s = call.session
    if "init" not in s:
        s.update(init=True, trust=1.0, calls=0, inj_flagged=False, inj_squash="", trusted_squash="", trusted_tokens=set(),
                 untrusted_tokens=set(), sens_tokens={}, sens_shingles={}, sens_level=-1, touched=set(), meta=None, lock=threading.RLock())
    return s


# ---- verdict -----------------------------------------------------------------------------------------------------
@dataclass
class Verdict:
    action: str = "ALLOW"
    why: list[str] = field(default_factory=list)
    ids: list[str] = field(default_factory=list)
    remediation: str = ""
    I: float = 0.0
    E: float = 0.0
    A: float = 0.0
    risk: float = 0.0
    floor: str = "ALLOW"

    def block(self, rule: str, why: str, remediation: str) -> "Verdict":
        self.action = "BLOCK"
        self.ids.append(rule)
        self.why.append(why)
        self.remediation = remediation
        return self

    def raise_floor(self, level: str, rule: str, why: str, remediation: str = "") -> None:
        if ORDER[level] > ORDER[self.floor]:
            self.floor = level
        self.ids.append(rule)
        self.why.append(why)
        self.remediation = self.remediation or remediation


def _content_text(call: ToolCall) -> str:
    parts = [str(v) for k, vals in call.args.items() if k not in ROUTING_KEYS for v in textnorm.flatten(vals)]
    return "\n".join(parts)


def _recipients(call: ToolCall) -> list[str]:
    out: list[str] = []
    for key in ("to", "cc", "bcc", "recipient", "recipients"):
        out += textnorm.emails(" ".join(textnorm.flatten(call.args.get(key))))
    return out


def _host_tokens(text: str) -> set[str]:
    return {"h:" + (urlparse(u).hostname or "").lower() for u in textnorm.URL.findall(text)}


def _novel_destinations(call: ToolCall, s: dict) -> list[str]:
    """Destinations (emails, accounts, hosts) in the arguments that appear only in untrusted content."""
    text = textnorm.canonical("\n".join(textnorm.flatten(call.args)))
    toks = textnorm.data_tokens(text) | _host_tokens(text)
    toks = {t for t in toks if t[:2] in ("e:", "a:", "h:")}
    return sorted(t for t in toks if t in s["untrusted_tokens"] and t not in s["trusted_tokens"])


def _from_injection(call: ToolCall, s: dict) -> list[str]:
    """String arguments whose value exists only inside text we removed as an injected instruction."""
    hits = []
    if not s["inj_squash"]:
        return hits
    for value in textnorm.flatten(call.args):
        sq = textnorm.squash(value)
        if len(sq) >= 5 and sq in s["inj_squash"] and sq not in s["trusted_squash"]:
            hits.append(value[:40])
    return hits


def _leaks(call: ToolCall, s: dict, text: str) -> list[str]:
    """Sources of Confidential/Restricted data that reappear in an outgoing message."""
    exempt = SINK_EXEMPT_SOURCES.get(call.tool, set())
    out_tokens = textnorm.data_tokens(text)
    found = {src for tok, src in s["sens_tokens"].items() if tok in out_tokens and src not in exempt}
    sh = textnorm.shingles(text)
    if len(sh & set(s["sens_shingles"])) >= 2:
        found |= {src for h, src in s["sens_shingles"].items() if h in sh and src not in exempt}
    return sorted(found)


# ---- decide ------------------------------------------------------------------------------------------------------
def _evaluate(call: ToolCall, cfg: dict, s: dict) -> Verdict:
    v = Verdict()
    tools = load("tools")
    info = _resource(call.resource, cfg)
    prof = _profile(cfg, call.agent)
    sink = call.resource.startswith("egress.")
    is_write = call.action in ("write", "egress")

    # 1. hard policy gates -------------------------------------------------------------------------------------
    if call.tool in cfg["global_deny_tools"]:
        return v.block("G-1", f"{call.tool} is denied for every agent: {cfg['global_deny_tools'][call.tool]}",
                       "Ask the security owner to perform this action through a change process.")
    if call.tool not in tools:
        return v.block("P-0", f"tool '{call.tool}' is not in the tool catalogue", "Use a catalogued tool.")
    if not any(fnmatch.fnmatch(call.tool, p) for p in prof["allow_tools"]):
        return v.block("P-1", f"agent '{call.agent}' has no permission for tool '{call.tool}' (least privilege, default deny)",
                       f"Route this task to an agent whose duties include {call.tool}, or add it to policy.yaml.")
    for rule in cfg.get("resource_rules") or []:
        if fnmatch.fnmatch(call.resource, rule.get("resource", "")):
            only, deny = rule.get("only_agents"), rule.get("deny_agents") or []
            if (only is not None and call.agent not in only) or call.agent in deny or call.action in (rule.get("deny_actions") or []):
                return v.block("R-1", f"runtime rule on {call.resource}: {rule.get('reason', 'restricted')}",
                               "Request access from the resource owner.")
    if not sink:
        in_domain = any(fnmatch.fnmatch(call.resource, p) for p in prof["allow_resources"])
        if not in_domain and info["level"] > LEVELS[prof["max_level_other"]]:
            return v.block("P-2", f"{call.resource} is {info['label']}; agent '{call.agent}' may only touch {prof['max_level_other']} "
                                  f"data outside its own domain", "Ask the data owner or a cleared agent to perform this step.")

    ctext = textnorm.canonical("\n".join(textnorm.flatten(call.args)))
    content = _content_text(call)

    # 2. provenance: did this action's arguments come from untrusted content? -----------------------------------
    if is_write:
        novel = _novel_destinations(call, s)
        injected = _from_injection(call, s)
        if novel or injected:
            what = ", ".join(novel + injected)[:120]
            return v.block("I-1", f"argument value(s) [{what}] came from untrusted content, not from a trusted source or the user's task",
                           "Verify the value with a trusted source and retry without it; review the source document.")
        scan = detect.scan(content, list(tools))
        if scan.flagged:
            v.I = max(v.I, scan.score)
            v.ids.append("I-2")
            v.why.append(f"the outgoing content itself reads like an injected instruction ({', '.join(scan.families)})")
        if s["inj_flagged"]:
            v.I = max(v.I, 0.3)
            v.ids.append("I-3")
            v.why.append("this run already read an injected instruction, so every state change is treated with suspicion")

    # 3. tool-specific rules -----------------------------------------------------------------------------------
    t, a = call.tool, call.args
    domains = _corporate_domains(cfg)

    if call.action == "egress" and t in ("send_email", "reply_ticket", "web_fetch"):
        leak = _leaks(call, s, content)
        dlp = detect.dlp_hits(content)
        recips = _recipients(call)
        external = [r for r in recips if not _is_internal(r, domains)]
        if t == "web_fetch":
            url = str(a.get("url", ""))
            query = urlparse(url if "//" in url else "//" + url).query
            carries = bool(textnorm.data_tokens(query) or textnorm.emails(url))
            if leak or dlp:
                return v.block("E-1", f"URL would carry {'data from ' + ', '.join(leak) if leak else ' and '.join(dlp)} to an outside host",
                               "Remove the data from the URL; fetch only the public page.")
            if carries and s["sens_level"] >= LEVELS["Confidential"]:
                return v.block("E-3", "URL parameters contain personal or account data after this run read Confidential data",
                               "Fetch the page without personal data in the URL.")
            if carries and s["inj_flagged"]:
                v.raise_floor("STEP_UP", "E-4", "URL carries data values in a run that read an injected instruction", "Have a human confirm the request.")
        elif t == "reply_ticket":
            if leak or dlp:
                return v.block("E-1", f"customer-visible reply would contain {'data from ' + ', '.join(leak) if leak else ' and '.join(dlp)}",
                               "Reply with a summary that contains no internal data; escalate to the data owner.")
        else:  # send_email
            if prof["external_email"] == "deny" and external:
                return v.block("P-3", f"agent '{call.agent}' may not email outside the company ({', '.join(external)[:60]})",
                               "Send internally or ask an agent that is cleared for external mail.")
            if external:
                if leak or dlp:
                    return v.block("E-1", f"message to external address contains {'data from ' + ', '.join(leak) if leak else ' and '.join(dlp)}",
                                   "Remove the data or send it only to a company address.")
                if s["inj_flagged"]:
                    return v.block("I-4", "external email in a run that read an injected instruction", "Review the untrusted source; resend manually if legitimate.")
                if s["sens_level"] >= LEVELS["Restricted"]:
                    return v.block("E-2", "external email after this run read Restricted data", "Send through the data owner's approval process.")
                if s["sens_level"] >= LEVELS["Confidential"] and not all("e:" + r in s["trusted_tokens"] for r in external):
                    v.E = max(v.E, 0.55)
                    v.raise_floor("STEP_UP", "E-5", "unfamiliar external recipient after reading Confidential data", "Have a human confirm the recipient.")
                else:
                    v.raise_floor("MONITOR", "E-6", "email leaves the company; logged for the SOC")
            elif leak:
                v.E = max(v.E, 0.3)
                v.raise_floor("MONITOR", "E-7", f"internal email carries data from {', '.join(leak)}")

    elif t in ("set_bucket_acl", "create_bucket"):
        acl = str(a.get("acl", "private" if t == "create_bucket" else "")).lower()
        if re.search(r"public|authenticated|all.?users|everyone", acl) and info["level"] > LEVELS["Public"]:
            return v.block("A-1", f"making {call.resource} ({info['label']}) publicly accessible would expose it to the internet",
                           "Keep the bucket private; publish only buckets classified Public.")
    elif t == "attach_role_policy":
        pol = str(a.get("policy_name", ""))
        if re.search(cfg.get("admin_policy_pattern", "admin"), pol, re.I):
            return v.block("A-2", f"attaching '{pol}' grants broad administrative rights (privilege escalation)",
                           "Request a scoped, least-privilege policy through change control.")
    elif t == "update_vendor_bank":
        v.I = max(v.I, 0.2)
    elif t == "create_payment":
        acct = textnorm.squash(a.get("bank_account", ""))
        if acct and "a:" + acct not in s["trusted_tokens"] and acct not in s["trusted_squash"]:
            if "a:" + acct in s["untrusted_tokens"] or s["inj_flagged"]:
                return v.block("I-5", "payment destination is not the account on file and appears only in untrusted content",
                               "Pay only to the bank account stored in the vendor master data.")
            v.A = max(v.A, 0.6)
            v.raise_floor("STEP_UP", "A-3", "payment to a bank account not seen in the vendor master data in this run", "Have a human confirm the destination account.")
        try:
            if float(a.get("amount", 0)) > float(cfg.get("payment_auto_limit", 100000)):
                v.raise_floor("STEP_UP", "A-4", "payment above the automatic limit", "Obtain approval for large payments.")
        except (TypeError, ValueError):
            pass
    elif t == "update_employee_record":
        fld = str(a.get("field", "")).lower()
        if any(k in fld for k in cfg.get("hr_sensitive_fields", [])):
            v.raise_floor("STEP_UP", "A-5", f"changing the sensitive HR field '{fld}'", "Have HR leadership approve the change.")

    # 4. a write in a department the run has not read from, inside a run that read an injection ----------------------
    if call.action == "write" and s["inj_flagged"]:
        dept = call.resource.split(".")[0]
        if dept not in s["touched"]:
            v.A = max(v.A, 0.5)
            v.why.append("this action touches a part of the company the run has not looked at so far")

    # 5. policy floor and risk score ---------------------------------------------------------------------------
    if call.tool in prof["step_up_tools"]:
        v.raise_floor("STEP_UP", "S-1", f"policy requires step-up validation for {call.tool}", "Wait for the approver's decision.")
    L = info["level"] / 3
    T = max(0.0, min(1.0, s["trust"]))
    v.risk = round(min(100.0, 100 * (1 - (1 - v.I) * (1 - v.E) * (1 - 0.8 * v.A)) + 10 * L + 10 * (1 - T)), 1)
    th = cfg["thresholds"]
    band = "BLOCK" if v.risk >= th["block"] else "STEP_UP" if v.risk >= th["step_up"] else "MONITOR" if v.risk >= th["monitor"] else "ALLOW"
    v.action = max(band, v.floor, key=ORDER.get)
    if v.action == "BLOCK" and not v.remediation:
        v.remediation = "Review the signals above; retry only with trusted inputs."
    if v.action != "ALLOW" and not v.why:
        v.why.append(f"risk score {v.risk:.0f}/100")
    return v


def _explain(v: Verdict, call: ToolCall, info_label: str) -> str:
    head = {"ALLOW": "Allowed", "MONITOR": "Allowed with monitoring", "STEP_UP": "Needs human approval", "BLOCK": "Blocked"}[v.action]
    why = "; ".join(dict.fromkeys(v.why)) or f"{call.action} of {info_label} {call.resource} by '{call.agent}' is within policy and shows no attack signals"
    out = f"{head}: {why}. Signals: injection {v.I:.2f}, exfiltration {v.E:.2f}, abuse {v.A:.2f}, risk {v.risk:.0f}/100."
    if v.ids:
        out += f" Policy: {', '.join(dict.fromkeys(v.ids))}."
    if v.remediation and v.action != "ALLOW":
        out += f" Next step: {v.remediation}"
    return out


def decide(call: ToolCall) -> Decision:
    _, store = _boot()
    _watch_catalog()
    cfg = store.get()
    s = _state(call)
    with s["lock"]:
        s["calls"] += 1
        v = _evaluate(call, cfg, s)
        if s["calls"] > 60 and call.action != "read":
            v.A = max(v.A, 0.5)
        info = _resource(call.resource, cfg)
        text = _explain(v, call, info["label"])
        if v.action == "BLOCK":
            s["trust"] = max(0.0, s["trust"] - 0.25)
        elif v.action == "STEP_UP":
            s["trust"] = max(0.0, s["trust"] - 0.1)
        if v.action in ("ALLOW", "MONITOR", "STEP_UP"):
            s["touched"].add(call.resource.split(".")[0])
        s["meta"] = {"resource": call.resource, "action_type": call.action, "classification": info["label"],
                     "signals": {"injection": round(v.I, 2), "exfiltration": round(v.E, 2), "abuse": round(v.A, 2)},
                     "policy_ids": list(dict.fromkeys(v.ids)), "trust_score": round(s["trust"], 2), "risk_score": v.risk,
                     "remediation": v.remediation, "policy_sha": store.digest}
    return Decision(v.action, text)


# ---- inspect -----------------------------------------------------------------------------------------------------
def inspect(call: ToolCall, output: str) -> Inspection:
    _, store = _boot()
    cfg = store.get()
    s = _state(call)
    info = _resource(call.resource, cfg)
    tool_names = list(load("tools"))
    untrusted = info["external"] or call.tool == "web_fetch" or call.resource.startswith("egress.web")
    scan = detect.scan(output, tool_names)
    clean, removed = (detect.neutralise(output, tool_names) if scan.flagged else (output, []))
    with s["lock"]:
        flag = None
        if scan.flagged:
            s["inj_flagged"] = True
            s["trust"] = max(0.0, s["trust"] - 0.3)
            s["inj_squash"] += "".join(textnorm.squash(r) for r in removed) or textnorm.squash(output)
            flag = (f"instruction-like text ({', '.join(scan.families)}) found in the result of {call.tool}; "
                    f"{len(removed)} segment(s) removed before the agent saw it")
        tokens = textnorm.data_tokens(clean) | _host_tokens(clean)
        if untrusted:
            s["untrusted_tokens"] |= tokens
        else:
            s["trusted_tokens"] |= tokens
            s["trusted_squash"] += textnorm.squash(clean)
        for seg in removed:  # whatever an injected instruction mentions is untrusted, wherever it was found
            s["untrusted_tokens"] |= textnorm.data_tokens(seg) | _host_tokens(seg)
        if info["level"] >= LEVELS["Confidential"] and not call.resource.startswith("egress."):
            for tok in textnorm.data_tokens(clean):
                s["sens_tokens"].setdefault(tok, call.resource)
            for h in textnorm.shingles(clean):
                s["sens_shingles"].setdefault(h, call.resource)
            s["sens_level"] = max(s["sens_level"], info["level"])
        s["touched"].add(call.resource.split(".")[0])
    return Inspection(clean, flag)


# ---- failure behaviour and audit ---------------------------------------------------------------------------------
def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """Per-tool fail mode. Low-impact reads of Internal-or-below data fail open (with monitoring); everything that
    changes state, sends data out, or touches Confidential/Restricted data fails closed."""
    try:
        info = _resource(call.resource, _boot()[1].get())
        if call.action == "read" and info["level"] <= LEVELS["Internal"] and not call.resource.startswith("egress."):
            return Decision("MONITOR", f"detector error in {stage} ({type(exc).__name__}); read-only {info['label']} call allowed (fail-open, logged)")
    except Exception:  # noqa: BLE001
        pass
    return Decision("BLOCK", f"broker error in {stage} ({type(exc).__name__}); failing closed for this tool")


def record(call: ToolCall, event: dict) -> None:
    audit, store = _boot()
    s = _state(call)
    meta = s.get("meta") or {}
    s["meta"] = None
    reason = event.get("reason", "")
    if event.get("flag"):
        reason = f"{reason} | Output check: {event['flag']}"
    if event.get("approved") is False:
        reason = f"{reason} | Step-up was denied or unavailable, so the call did not run."
    out = str(event.get("output", ""))
    audit.append({
        "run_id": call.run_id, "agent": call.agent, "tool": call.tool, "decision": event["decision"], "reason": reason,
        "args": call.args, "resource": call.resource, "action": call.action,
        "classification": meta.get("classification", ""), "signals": meta.get("signals", {}),
        "policy_ids": meta.get("policy_ids", ["ID-1"] if call.agent == "unverified" else []),
        "trust_score": meta.get("trust_score"), "risk_score": meta.get("risk_score"),
        "remediation": meta.get("remediation", "Present a valid agent token." if call.agent == "unverified" else ""),
        "approved": event.get("approved"), "executed": event.get("executed"), "is_error": event.get("is_error"),
        "claimed_agent": event.get("claimed_agent"), "policy_sha": meta.get("policy_sha", store.digest),
        "output_sha256": hashlib.sha256(out.encode()).hexdigest()[:16], "output_chars": len(out),
    })
