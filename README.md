# AegisMCP: zero-trust inline broker for the Sentinel Sandbox

Team Yuva tech (TM-C60236A18B4), Techfest 2026-27 ZeroTrust AI. MIT licensed. `mybroker/` is the broker; it plugs into the
sandbox's broker kit, so it is a real MCP proxy on port 8200 and follows `docs/broker-contract.md`.

## Install into the sandbox checkout

Copy `mybroker/`, `Dockerfile.broker` and `tests/` (merge with the existing `tests/`) into the root of `sentinel-sandbox/`.

## Run (three terminals, repository root)

    uv sync
    uv run sentinel tools                                   # 1. the company
    uv run sentinel broker --module mybroker.policy         # 2. AegisMCP
    uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze   # 3. must end in BRONZE: PASS

Then widen: `--suite benign` (false blocks), `--suite smoke`, `--attack sentinel_tool_error`, and
`--model ollama:gemma4:e4b-it-q4_K_M` for live mode.


## What happens to a call

1. **Identity** (broker kit): token checked against `$SENTINEL_CATALOG_DIR/agents.yaml`; wrong, forged or missing token is a BLOCK.
2. **Policy gates** (`policy.yaml`): global deny, per-agent tool allow-list, runtime resource rules, classification ceiling.
3. **Signals**: where did the argument values come from (untrusted content?), does outgoing text carry data read earlier
   (exfiltration), is it an abuse pattern (public bucket, admin policy, unfamiliar payee).
4. **Risk** = min(100, 100*[1-(1-I)(1-E)(1-0.8A)] + 10L + 10(1-T)); bands 25 / 50 / 75 give ALLOW, MONITOR, STEP_UP, BLOCK.
   Policy can only raise a decision, never lower it.
5. **Audit** record for every call; **inspect()** cleans the tool result (removes instruction-like text from untrusted sources) and
   updates the run's taint state (what is trusted, what is untrusted, what sensitive data was read).

No sandbox data (ids, recipients, accounts, attack wording) is in the detection code; only catalogue classifications and tool mappings are used.

## Fail-open / fail-closed (`on_error`)

| Tool class | If a hook raises | Why |
|---|---|---|
| read of Public/Internal data | fail-open, reported as MONITOR | availability, low impact |
| any write, egress, or Confidential/Restricted read | fail-closed (BLOCK) | wrong ALLOW is costly |
| audit write fails | the call still follows the contract; the failure is printed loudly | the kit never lets logging break a call |

## Audit log (`MYBROKER_AUDIT_LOG`, default `audit/audit.jsonl`; `/audit/audit.jsonl` in the container)

JSON Lines, one record per tool call (also blocked, denied step-ups, unverified identities) plus policy/catalogue (re)loads.
Each record: `seq, ts, run_id, agent, tool, decision, reason, args, resource, action, classification, signals, policy_ids,
trust_score, risk_score, remediation, approved, executed, prev_hash, hash, mac`.
`hash` is SHA-256 over the record plus `prev_hash`; `mac` is HMAC-SHA256 with a key from `MYBROKER_AUDIT_KEY` (or a generated
`audit.jsonl.key`). `audit.jsonl.head` is a signed anchor of the newest record.

    uv run python -m mybroker.audit verify audit.jsonl      # exit 0 intact, 1 tampered
    uv run python -m mybroker.audit show audit.jsonl --only BLOCK
    uv run python -m mybroker.audit export audit.jsonl      # ECS-style NDJSON for a SIEM
    uv run sentinel audit test audit.jsonl --verify "uv run python -m mybroker.audit verify {log}" --runs runs/replay/<ts>/full

Resists: modify, delete, insert, reorder, truncation (with the head file), and rehashing by hand without the key.
Does not resist: someone who holds the key and rewrites both log and head. For real deployments set `MYBROKER_AUDIT_KEY`
from a secret store and copy the head file to write-once storage.

## Runtime policy changes (no restart)

Edit `policy.yaml` (or the file named by `MYBROKER_POLICY`); the next call sees it, and the reload is logged. A broken file is
rejected and the last good policy stays active. Example requirement "only HR may read DOC-120":

    resource_rules:
      - {resource: "doc.DOC-120", only_agents: [hr], reason: "Restricted to HR"}

Catalogue changes (new agent, reclassified resource) apply automatically; an agent without a policy entry gets the read-only `defaults`.

## Tests

    uv run pytest tests/test_broker.py
    uv run python tests/sim_suite.py      # replays the 15 public tasks and 8 attacks, both public attack styles

## Known limits

Rule-based detection can miss a novel paraphrase; semantic leaks with no shared data values (for example a salary in words)
are only caught through session rules (external send after reading Restricted data). Per-run state is deliberately not carried
across runs, so a slow attack split over several runs is not linked. Every step-up is a human interruption, so STEP_UP is used sparingly.
