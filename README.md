# EvidenceGRC

**Deterministic, Evidence-Backed Security Governance (GRC) & AI Defensibility Engine**

EvidenceGRC bridges the gap between technical detection engineering, security telemetry economics, and regulatory compliance frameworks (**SOC 2 Type II**, **ISO 27001:2022**, and **NIST CSF 2.0**).

Instead of subjective questionnaires, manual spreadsheets, or screenshot-based compliance checks, EvidenceGRC evaluates continuous compliance using:
1. **Empirical Detection Testing Evidence** from [DetFuzz](https://github.com/rootverdict/detfuzz) (Sysmon process telemetry & mutation resilience).
2. **Cost-Aware Telemetry Contracts** from [SignalBudget](https://github.com/rootverdict/signalbudget) (Pareto-optimal SIEM log retention & pricing freshness).
3. **Gemini AI Defensibility Layer** (Google Gemini 3.5 / 3.x Flash) for automated auditor memo synthesis, bypass root-cause diagnosis, and board-level risk acceptance memos.

---

## Architecture Overview

```text
 ┌──────────────────────────────┐        ┌──────────────────────────────┐
 │           DetFuzz            │        │         SignalBudget         │
 │   (Detection Resilience)     │        │    (Telemetry Economics)     │
 └──────────────┬───────────────┘        └──────────────┬───────────────┘
                │ SHA-256 Verified                      │ Contract Enforced
                │ Suite Reports                         │ Pareto Frontiers
                ▼                                       ▼
 ┌──────────────────────────────────────────────────────────────────────┐
 │                          EvidenceGRC Core                            │
 │  - Cryptographic Manifest Verifier (per-file SHA256, schema-strict)  │
 │  - Continuous Control Mapping Engine (SOC 2, ISO 27001, NIST CSF)    │
 │  - Dynamic Control State Machine (COMPLIANT, AT_RISK, INSUFFICIENT)  │
 └──────────────────────────────────┬───────────────────────────────────┘
                                    │
                                    ▼
 ┌──────────────────────────────────────────────────────────────────────┐
 │                     Gemini AI Intelligence Layer                     │
 │  - Auditor Defense Dossier Synthesis (Zero-hallucination citations)  │
 │  - Detection Bypass Root-Cause Diagnosis & Sigma Rule Hardening      │
 │  - Board-Level Risk Acceptance & Compensating Control Memos          │
 └──────────────────────────────────────────────────────────────────────┘
```

---

## Key Features

* **Zero-Hallucination Regulatory Defensibility:** AI memos explicitly cite cryptographic artifact hashes (`SHA256`), empirical detection results, and exact telemetry parameters.
* **Continuous Control Health States:**
  - `COMPLIANT`: Telemetry active, pricing fresh, 100% test cases detected.
  - `AT_RISK`: Empirical mutations exposed a `VALID_BYPASS` in active detection rules (e.g. PowerShell obfuscation evasion).
  - `INSUFFICIENT_TELEMETRY`: Cost tradeoffs resulted in dropped log sources without mitigating controls.
* **Pluggable & Zero-Dependency CLI:** Standard library Python + Gemini REST interface. No external package bloat.

---

## Quickstart

### 1. Verification of Raw Cryptographic Evidence
```bash
python -m evidencegrc.cli verify \
  --detfuzz-suite sample_evidence/4ddc2989-4c84-49fe-801e-996c67a5702f/reports/suite-report.json \
  --signalbudget-artifact sample_evidence/pareto-analysis.json
```

The `verify` and `assess` commands also re-verify the DetFuzz `evidence-manifest.json`
(found next to the suite report, or passed with `--manifest`): the manifest must match the
copy embedded in the suite report, and with `--evidence-root <dir>` every listed evidence file
is re-hashed (SHA-256 + size). Any mismatch fails the run, and `assess` refuses to evaluate
tampered evidence. Without the raw evidence directory the manifest is reported as
`UNVERIFIED` rather than silently passed.

### 2. Multi-Framework Compliance Assessment
```bash
python -m evidencegrc.cli assess \
  --detfuzz-suite sample_evidence/4ddc2989-4c84-49fe-801e-996c67a5702f/reports/suite-report.json \
  --signalbudget-artifact sample_evidence/pareto-analysis.json \
  --output sample_evidence/compliance-assessment.json
```

### 3. Gemini AI: Detection Bypass Diagnosis & Rule Hardening
```bash
python -m evidencegrc.cli ai-diagnose-bypass \
  --detfuzz-suite sample_evidence/4ddc2989-4c84-49fe-801e-996c67a5702f/reports/suite-report.json \
  --case-id M1
```

### 4. Gemini AI: Generate Formal Auditor Attestation Dossier
```bash
python -m evidencegrc.cli ai-audit-pack \
  --detfuzz-suite sample_evidence/4ddc2989-4c84-49fe-801e-996c67a5702f/reports/suite-report.json \
  --signalbudget-artifact sample_evidence/pareto-analysis.json \
  --output artifacts/auditor-defense-dossier.md
```

### 5. Gemini AI: Telemetry Tradeoff Risk Acceptance Memo
```bash
python -m evidencegrc.cli ai-justify-budget \
  --tradeoff-file sample_evidence/tradeoff-explanations.json \
  --source "Windows Security logon events"
```

---

## Running Tests
```bash
python -c "
import sys, unittest
sys.path.insert(0, 'src')
sys.path.insert(0, 'tests')
suite = unittest.defaultTestLoader.discover('tests')
unittest.TextTestRunner(verbosity=2).run(suite)
"
```
