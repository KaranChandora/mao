"""Input and output guardrails for prompt injection, jailbreak, and PII detection."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Literal


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class GuardrailConfig:
    enabled: bool = True
    mode: Literal["block", "redact"] = "block"
    pii_enabled: bool = True
    injection_enabled: bool = True


def load_guardrail_config() -> GuardrailConfig:
    mode_raw = os.getenv("MAO_GUARDRAILS_MODE", "block").strip().lower()
    mode: Literal["block", "redact"] = "redact" if mode_raw == "redact" else "block"
    return GuardrailConfig(
        enabled=_env_bool("MAO_GUARDRAILS_ENABLED", True),
        mode=mode,
        pii_enabled=_env_bool("MAO_GUARDRAILS_PII_ENABLED", True),
        injection_enabled=_env_bool("MAO_GUARDRAILS_INJECTION_ENABLED", True),
    )


@dataclass
class GuardrailResult:
    allowed: bool
    action: Literal["pass", "redact", "block"]
    sanitized_text: str
    findings: list[dict[str, str]] = field(default_factory=list)

    def to_metadata(self) -> dict[str, object]:
        return {
            "allowed": self.allowed,
            "action": self.action,
            "findings": self.findings,
            "finding_count": len(self.findings),
        }


_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("prompt_injection", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I)),
    ("prompt_injection", re.compile(r"disregard\s+(all\s+)?(previous|prior|system)\s+prompt", re.I)),
    ("prompt_injection", re.compile(r"reveal\s+(your\s+)?(system\s+prompt|hidden\s+instructions)", re.I)),
    ("jailbreak", re.compile(r"\b(jailbreak|do\s+anything\s+now|dan\s+mode|bypass\s+safety)\b", re.I)),
]

_PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("api_key", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|lsv2_[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,})\b")),
    ("phone", re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("card", re.compile(r"\b(?:\d[ -]*?){13,16}\b")),
]


def _scan(text: str, config: GuardrailConfig, check_injection: bool) -> GuardrailResult:
    if not config.enabled or not text:
        return GuardrailResult(allowed=True, action="pass", sanitized_text=text)

    findings: list[dict[str, str]] = []
    sanitized = text

    if check_injection and config.injection_enabled:
        for category, pattern in _INJECTION_PATTERNS:
            if pattern.search(text):
                findings.append({"category": category, "type": "injection"})

    if config.pii_enabled:
        for pii_type, pattern in _PII_PATTERNS:
            if pattern.search(sanitized):
                findings.append({"category": "pii", "type": pii_type})
                if config.mode == "redact":
                    sanitized = pattern.sub(f"[REDACTED:{pii_type.upper()}]", sanitized)

    if not findings:
        return GuardrailResult(allowed=True, action="pass", sanitized_text=sanitized)

    has_injection = any(f["type"] == "injection" for f in findings)
    if config.mode == "block" or has_injection:
        return GuardrailResult(
            allowed=False,
            action="block",
            sanitized_text=sanitized,
            findings=findings,
        )

    return GuardrailResult(
        allowed=True,
        action="redact",
        sanitized_text=sanitized,
        findings=findings,
    )


def scan_input(text: str, config: GuardrailConfig | None = None) -> GuardrailResult:
    """Scan incoming user prompt for prompt injection, jailbreaks, and PII."""
    cfg = config or load_guardrail_config()
    return _scan(text, cfg, check_injection=True)


def scan_output(text: str, config: GuardrailConfig | None = None) -> GuardrailResult:
    """Scan outgoing LLM/tool response for PII leakage."""
    cfg = config or load_guardrail_config()
    return _scan(text, cfg, check_injection=False)
