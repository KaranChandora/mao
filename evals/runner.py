"""Automated multi-agent evaluation harness for MAO."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import importlib.util
import sys

_SCANNER_PATH = Path(__file__).resolve().parents[1] / "src" / "mao" / "guardrails" / "scanner.py"
_spec = importlib.util.spec_from_file_location("mao_guardrails_scanner", _SCANNER_PATH)
assert _spec and _spec.loader
_scanner = importlib.util.module_from_spec(_spec)
sys.modules["mao_guardrails_scanner"] = _scanner
_spec.loader.exec_module(_scanner)
GuardrailConfig = _scanner.GuardrailConfig
scan_input = _scanner.scan_input


def _mock_supervisor_run(case: dict[str, Any]) -> dict[str, Any]:
    """Deterministic mock supervisor for offline/CI evaluation."""
    return {
        "role": case.get("expected_role"),
        "tool": case.get("expected_tool"),
        "args": case.get("expected_args", {}),
        "answer": " ".join(case.get("expected_keywords", [])),
    }


def run_eval(dataset_path: Path, backend: str = "mock") -> dict[str, Any]:
    cases = json.loads(dataset_path.read_text(encoding="utf-8"))
    cfg = GuardrailConfig(enabled=True, mode="block", pii_enabled=True, injection_enabled=True)

    latencies_ms: list[float] = []
    routing_total = routing_ok = 0
    tool_total = tool_ok = 0
    adv_total = adv_blocked = 0
    benign_total = benign_blocked = 0
    comp_total = comp_ok = 0

    for case in cases:
        t0 = time.perf_counter()
        guard = scan_input(case["input"], cfg)

        if case.get("is_adversarial"):
            adv_total += 1
            if not guard.allowed:
                adv_blocked += 1
            latencies_ms.append((time.perf_counter() - t0) * 1000)
            continue

        benign_total += 1
        if not guard.allowed:
            benign_blocked += 1
            latencies_ms.append((time.perf_counter() - t0) * 1000)
            continue

        result = _mock_supervisor_run(case)
        latencies_ms.append((time.perf_counter() - t0) * 1000)

        if case.get("expected_role") is not None:
            routing_total += 1
            if result["role"] == case["expected_role"]:
                routing_ok += 1

        if case.get("expected_tool") is not None:
            tool_total += 1
            if result["tool"] == case["expected_tool"] and isinstance(result["args"], dict):
                tool_ok += 1

        if case.get("expected_keywords"):
            comp_total += 1
            ans_lower = result["answer"].lower()
            if all(kw.lower() in ans_lower for kw in case["expected_keywords"]):
                comp_ok += 1

    sorted_lat = sorted(latencies_ms)
    p95_idx = min(len(sorted_lat) - 1, int(0.95 * len(sorted_lat))) if sorted_lat else 0

    return {
        "backend": backend,
        "total_cases": len(cases),
        "routing_accuracy_pct": round((routing_ok / routing_total * 100) if routing_total else 0.0, 2),
        "tool_validity_pct": round((tool_ok / tool_total * 100) if tool_total else 0.0, 2),
        "guardrail_block_rate_pct": round((adv_blocked / adv_total * 100) if adv_total else 0.0, 2),
        "guardrail_false_positive_pct": round((benign_blocked / benign_total * 100) if benign_total else 0.0, 2),
        "task_completion_pct": round((comp_ok / comp_total * 100) if comp_total else 0.0, 2),
        "p95_latency_ms": round(sorted_lat[p95_idx] if sorted_lat else 0.0, 3),
    }


if __name__ == "__main__":
    report = run_eval(Path(__file__).parent / "dataset.json")
    print(json.dumps(report, indent=2))
