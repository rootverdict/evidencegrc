"""Gemini AI Defensibility & Analysis Client for EvidenceGRC."""
import json
import os
import urllib.request
import urllib.error
from typing import Dict, Any, Optional

DEFAULT_MODEL = "gemini-3.5-flash"
FALLBACK_MODELS = [
    "gemini-3-flash-preview",
    "gemini-flash-latest",
    "gemini-3.8-flash",
    "gemini-2.5-pro",
]


class GeminiGRCClient:
    """Zero-external-dependency Gemini API client for evidence reasoning."""

    def __init__(self, api_key: Optional[str] = None, model: str = DEFAULT_MODEL):
        self.api_key = api_key or os.environ.get("GEMINI_API_KEY")
        if not self.api_key:
            raise ValueError("GEMINI_API_KEY environment variable is not set.")
        self.model = model

    def _call_api(self, prompt: str, system_instruction: Optional[str] = None) -> str:
        models_to_try = [self.model] + [m for m in FALLBACK_MODELS if m != self.model]
        last_error = None

        for m in models_to_try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{m}:generateContent?key={self.api_key}"
            payload: Dict[str, Any] = {
                "contents": [
                    {
                        "parts": [{"text": prompt}]
                    }
                ],
                "generationConfig": {
                    "temperature": 0.2,
                    "topP": 0.9,
                    "maxOutputTokens": 2048,
                }
            }
            if system_instruction:
                payload["systemInstruction"] = {
                    "parts": [{"text": system_instruction}]
                }

            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST"
            )

            try:
                with urllib.request.urlopen(req, timeout=25) as response:
                    res_json = json.loads(response.read().decode("utf-8"))
                    candidates = res_json.get("candidates", [])
                    if candidates and "content" in candidates[0]:
                        parts = candidates[0]["content"].get("parts", [])
                        if parts:
                            return parts[0].get("text", "").strip()
            except urllib.error.HTTPError as e:
                last_error = e
                # If 503 or 404, fall back to next model
                continue
            except Exception as e:
                last_error = e
                continue

        raise RuntimeError(f"Gemini API request failed across all candidate models: {last_error}")

    def generate_auditor_memo(self, compliance_report: Dict[str, Any]) -> str:
        """Synthesizes formal auditor attestation memo from verified report."""
        system_instruction = (
            "You are a Senior Principal Compliance Auditor and GRC Security Architect. "
            "Your task is to write a rigorous, formal SOC 2 Type II and ISO 27001 auditor attestation memo. "
            "You MUST cite exact artifact IDs, SHA256 hashes, and empirical test metrics provided in the context. "
            "Do NOT hallucinate or assume facts not present in the evidence. "
            "Maintain professional, formal, defensible regulatory tone."
        )
        prompt = (
            f"Please synthesize an official Auditor Compliance Defense Dossier based on this verified GRC state:\n\n"
            f"{json.dumps(compliance_report, indent=2)}\n\n"
            f"Include:\n"
            f"1. Executive Summary & Audit Opinion\n"
            f"2. Scope & Verified Technical Evidence (include SHA-256 citations)\n"
            f"3. Evaluation of Controls (SOC 2 CC7.1/CC7.2, ISO 27001 A.8.16, NIST CSF)\n"
            f"4. Findings, Compensating Controls & Risk Acceptance\n"
            f"5. Auditor Sign-Off Recommendation"
        )
        return self._call_api(prompt, system_instruction)

    def diagnose_detection_bypass(self, bypass_case: Dict[str, Any], rule_logic: str) -> str:
        """Diagnoses why DetFuzz found a VALID_BYPASS and suggests rule hardening."""
        system_instruction = (
            "You are a Lead Detection Engineer and Adversary Emulation Expert. "
            "Analyze the provided DetFuzz bypass case and rule definition. "
            "Diagnose the exact syntax, semantic, or telemetry gap that allowed the mutation to evade detection "
            "while achieving execution. Provide a concrete, hardened Sigma / Regex detection rule fix."
        )
        prompt = (
            f"Active Detection Rule:\n```\n{rule_logic}\n```\n\n"
            f"DetFuzz Bypass Finding:\n{json.dumps(bypass_case, indent=2)}\n\n"
            f"Provide:\n"
            f"1. Technical Root Cause Analysis (why the regex/telemetry parser failed)\n"
            f"2. Adversary Obfuscation Technique (MITRE ATT&CK reference)\n"
            f"3. Proposed Hardened Detection Rule (Sigma / Regex snippet)\n"
            f"4. Recommended Regression Test for DetFuzz"
        )
        return self._call_api(prompt, system_instruction)

    def justify_telemetry_tradeoff(self, tradeoff_data: Dict[str, Any], excluded_source: str) -> str:
        """Drafts risk committee exception memo for telemetry cost tradeoffs."""
        system_instruction = (
            "You are a Chief Information Security Officer (CISO) and Governance Risk Lead. "
            "Analyze the SignalBudget Pareto tradeoff and draft a formal Risk Acceptance & Compensating Control Memo "
            "for dropping or retaining a specific security log source due to SIEM ingestion costs."
        )
        prompt = (
            f"SignalBudget Pareto Tradeoff Context:\n{json.dumps(tradeoff_data, indent=2)}\n\n"
            f"Subject Log Source: {excluded_source}\n\n"
            f"Produce:\n"
            f"1. Financial vs. Risk Tradeoff Analysis\n"
            f"2. Investigation Capability & Detection Impact\n"
            f"3. Compensating Controls (how the gap is addressed without the log source)\n"
            f"4. Board-Level Risk Acceptance Sign-off Statement"
        )
        return self._call_api(prompt, system_instruction)
