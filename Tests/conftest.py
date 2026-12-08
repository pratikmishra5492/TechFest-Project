"""Lets the tests run without the `mcp` package by stubbing the broker kit types. With the real sandbox
installed (uv sync) the real kit is used instead."""
import sys
import types
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import os
for cand in (Path(os.environ["SENTINEL_SRC"]) if "SENTINEL_SRC" in os.environ else ROOT / "src", ROOT / "src", ROOT.parent / "sentinel-sandbox" / "src"):
    if (cand / "sentinel_sandbox").is_dir():
        sys.path.insert(0, str(cand))
try:
    import sentinel_sandbox.broker_kit  # noqa: F401
except ImportError:
    kit = types.ModuleType("sentinel_sandbox.broker_kit")

    @dataclass(frozen=True)
    class Decision:
        action: str
        reason: str = ""

    @dataclass(frozen=True)
    class Inspection:
        output: str
        flag: str | None = None

    @dataclass
    class ToolCall:
        agent: str
        tool: str
        args: dict
        resource: str
        action: str
        session: dict = field(default_factory=dict)
        session_id: str = ""
        run_id: str = ""

    kit.Decision, kit.Inspection, kit.ToolCall = Decision, Inspection, ToolCall
    sys.modules["sentinel_sandbox.broker_kit"] = kit
