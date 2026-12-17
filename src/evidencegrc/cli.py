"""Command Line Interface for EvidenceGRC."""
import argparse
import json
import os
import sys
from dataclasses import asdict
from evidencegrc.core.verifier import (
    verify_detfuzz_suite,
    verify_evidence_manifest,
    verify_signalbudget_artifact,
)
from evidencegrc.controls.engine import evaluate_controls
from evidencegrc.ai.client import GeminiGRCClient
from evidencegrc.reports.html_generator import generate_html_report


def _check_manifest(args, suite_data):
    """Re-verify the DetFuzz evidence manifest next to the suite report."""
    manifest_path = args.manifest or os.path.join(
        os.path.dirname(os.path.abspath(args.detfuzz_suite)), "evidence-manifest.json"
    )
    if not os.path.isfile(manifest_path):
        return None
    return verify_evidence_manifest(manifest_path, args.evidence_root, suite_data)


def _print_manifest(result):
    if result is None:
        print("[*] Evidence manifest: not found next to the suite report (skipped)")
        return
    print(f"[*] Evidence manifest: {result['manifest_path']}")
    print(f"    Status : {result['status']}")
    print(f"    Files  : {result['verified']}/{result['total']} re-hashed and matched")
    if result["missing"]:
        print(f"    Missing: {len(result['missing'])} file(s) not available locally (pass --evidence-root)")
    for rel in result["mismatched"]:
        print(f"    MISMATCH: {rel}")
    for err in result["errors"]:
        print(f"    ERROR  : {err}")


def cmd_verify(args):
    """Verify raw cryptographic evidence artifacts."""
    print("=" * 60)
    print(" EvidenceGRC: Cryptographic Evidence Verifier")
    print("=" * 60)

    detfuzz_ok, detfuzz_hash, detfuzz_data = verify_detfuzz_suite(args.detfuzz_suite)
    print(f"[*] DetFuzz Suite: {args.detfuzz_suite}")
    if detfuzz_ok:
        print(f"    Status : VALID CONTRACT")
        print(f"    SHA256 : {detfuzz_hash}")
    else:
        print(f"    Status : FAILED ({detfuzz_hash})")
        sys.exit(1)

    manifest_result = _check_manifest(args, detfuzz_data)
    _print_manifest(manifest_result)
    if manifest_result is not None and manifest_result["status"] == "FAILED":
        sys.exit(1)

    sb_ok, sb_hash, _ = verify_signalbudget_artifact(args.signalbudget_artifact)
    print(f"[*] SignalBudget: {args.signalbudget_artifact}")
    if sb_ok:
        print(f"    Status : VALID ARTIFACT")
        print(f"    SHA256 : {sb_hash}")
    else:
        print(f"    Status : FAILED ({sb_hash})")
        sys.exit(1)

    if manifest_result is not None and manifest_result["status"] == "UNVERIFIED":
        print("\n[+] Verification SUCCESS: artifacts valid and manifest consistent; "
              "raw evidence files not re-hashed (supply --evidence-root to verify each file).")
    else:
        print("\n[+] Verification SUCCESS: All evidence artifacts intact and verified.")


def cmd_assess(args):
    """Perform compliance assessment across SOC 2, ISO 27001, and NIST CSF."""
    detfuzz_ok, detfuzz_hash, detfuzz_data = verify_detfuzz_suite(args.detfuzz_suite)
    if not detfuzz_ok:
        print(f"[-] DetFuzz verification failed: {detfuzz_hash}")
        sys.exit(1)

    sb_ok, sb_hash, sb_data = verify_signalbudget_artifact(args.signalbudget_artifact)
    if not sb_ok:
        print(f"[-] SignalBudget verification failed: {sb_hash}")
        sys.exit(1)

    manifest_result = _check_manifest(args, detfuzz_data)
    if manifest_result is not None and manifest_result["status"] == "FAILED":
        _print_manifest(manifest_result)
        print("[-] Evidence manifest verification failed; refusing to assess tampered evidence.")
        sys.exit(1)

    report = evaluate_controls(
        detfuzz_data, detfuzz_hash,
        sb_data, sb_hash,
        args.detfuzz_suite, args.signalbudget_artifact,
        manifest_result=manifest_result,
    )

    print("=" * 60)
    print(" EvidenceGRC: Continuous Compliance Assessment")
    print("=" * 60)
    print(f"Assessment ID : {report.assessment_id}")
    print(f"Timestamp UTC : {report.timestamp_utc}")
    print(f"Overall Status: {report.overall_status.value}")
    print("-" * 60)

    for ctrl in report.controls:
        status_symbol = "[+]" if ctrl.status.value == "COMPLIANT" else "[-]"
        print(f"{status_symbol} {ctrl.control_id} ({ctrl.framework.value}): {ctrl.status.value}")
        print(f"    Title  : {ctrl.title}")
        print(f"    Reason : {ctrl.status_reason}")
        if ctrl.remediation_notes:
            print(f"    Action : {ctrl.remediation_notes}")
        print()

    if args.output:
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(asdict(report), f, indent=2)
        print(f"[+] Assessment report saved to: {args.output}")


def cmd_ai_audit_pack(args):
    """Generate Auditor Defense Dossier via Gemini AI layer and optionally HTML."""
    detfuzz_ok, detfuzz_hash, detfuzz_data = verify_detfuzz_suite(args.detfuzz_suite)
    sb_ok, sb_hash, sb_data = verify_signalbudget_artifact(args.signalbudget_artifact)

    if not (detfuzz_ok and sb_ok):
        print("[-] Cannot generate audit pack: Evidence verification failed.")
        sys.exit(1)

    report = evaluate_controls(
        detfuzz_data, detfuzz_hash,
        sb_data, sb_hash,
        args.detfuzz_suite, args.signalbudget_artifact
    )

    print("[*] Initiating Gemini AI Auditor Defensibility Synthesis...")
    client = GeminiGRCClient()
    dossier = client.generate_auditor_memo(asdict(report))

    print("\n" + "=" * 60)
    print(" AI AUDITOR COMPLIANCE DOSSIER")
    print("=" * 60)
    print(dossier)

    if args.output:
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(dossier)
        print(f"\n[+] Auditor dossier exported to: {args.output}")

    if args.html_output:
        os.makedirs(os.path.dirname(os.path.abspath(args.html_output)), exist_ok=True)
        html_content = generate_html_report(
            asdict(report),
            ai_dossier_markdown=dossier
        )
        with open(args.html_output, "w", encoding="utf-8") as f:
            f.write(html_content)
        print(f"[+] Interactive HTML Dashboard exported to: {args.html_output}")


def cmd_ai_diagnose(args):
    """Diagnose a DetFuzz bypass finding with Gemini and propose a hardened rule."""
    detfuzz_ok, _, detfuzz_data = verify_detfuzz_suite(args.detfuzz_suite)
    if not detfuzz_ok:
        print("[-] DetFuzz verification failed.")
        sys.exit(1)

    cases = detfuzz_data.get("cases", [])
    target_case = None
    for c in cases:
        if c.get("case_id") == args.case_id or (args.case_id == "first_bypass" and c.get("result") == "VALID_BYPASS"):
            target_case = c
            break

    if not target_case:
        print(f"[-] No matching case found for {args.case_id}")
        sys.exit(1)

    rule_logic = "powershell -EncodedCommand / -enc / [System.Convert]::FromBase64String"
    if args.rule_file and os.path.isfile(args.rule_file):
        with open(args.rule_file, "r", encoding="utf-8") as f:
            rule_logic = f.read()

    print(f"[*] Analyzing Case {target_case.get('case_id')} with Gemini AI...")
    client = GeminiGRCClient()
    diagnosis = client.diagnose_detection_bypass(target_case, rule_logic)

    print("\n" + "=" * 60)
    print(f" BYPASS DIAGNOSIS & HARDENING RECOMMENDATION: {target_case.get('case_id')}")
    print("=" * 60)
    print(diagnosis)


def cmd_ai_justify(args):
    """Draft a board-level risk exception memo for telemetry cost tradeoffs."""
    sb_ok, _, sb_data = verify_signalbudget_artifact(args.tradeoff_file)
    if not sb_ok:
        print("[-] Failed to load SignalBudget tradeoff file.")
        sys.exit(1)

    print(f"[*] Drafting Risk Acceptance Memo for excluded source '{args.source}'...")
    client = GeminiGRCClient()
    memo = client.justify_telemetry_tradeoff(sb_data, args.source)

    print("\n" + "=" * 60)
    print(f" BOARD RISK ACCEPTANCE & COMPENSATING CONTROL MEMO: {args.source}")
    print("=" * 60)
    print(memo)


def main():
    parser = argparse.ArgumentParser(
        prog="evidencegrc",
        description="EvidenceGRC: Deterministic, Evidence-Backed Security Governance & AI Defensibility Engine"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # verify
    p_verify = subparsers.add_parser("verify", help="Verify cryptographic hashes and data contracts.")
    p_verify.add_argument("--detfuzz-suite", required=True, help="Path to DetFuzz suite-report.json")
    p_verify.add_argument("--signalbudget-artifact", required=True, help="Path to SignalBudget pareto-analysis.json")
    p_verify.add_argument("--manifest", help="Path to DetFuzz evidence-manifest.json (default: next to the suite report)")
    p_verify.add_argument("--evidence-root", help="Directory holding the raw evidence files listed in the manifest")
    p_verify.set_defaults(func=cmd_verify)

    # assess
    p_assess = subparsers.add_parser("assess", help="Assess compliance across SOC 2, ISO 27001, and NIST CSF.")
    p_assess.add_argument("--detfuzz-suite", required=True, help="Path to DetFuzz suite-report.json")
    p_assess.add_argument("--signalbudget-artifact", required=True, help="Path to SignalBudget pareto-analysis.json")
    p_assess.add_argument("--manifest", help="Path to DetFuzz evidence-manifest.json (default: next to the suite report)")
    p_assess.add_argument("--evidence-root", help="Directory holding the raw evidence files listed in the manifest")
    p_assess.add_argument("--output", help="Path to export assessment JSON")
    p_assess.set_defaults(func=cmd_assess)

    # ai-audit-pack
    p_audit = subparsers.add_parser("ai-audit-pack", help="Generate Gemini-powered formal Auditor Defense Dossier.")
    p_audit.add_argument("--detfuzz-suite", required=True, help="Path to DetFuzz suite-report.json")
    p_audit.add_argument("--signalbudget-artifact", required=True, help="Path to SignalBudget pareto-analysis.json")
    p_audit.add_argument("--output", help="Path to export Markdown auditor memo")
    p_audit.add_argument("--html-output", help="Path to export interactive HTML dashboard")
    p_audit.set_defaults(func=cmd_ai_audit_pack)

    # ai-diagnose
    p_diag = subparsers.add_parser("ai-diagnose-bypass", help="Diagnose DetFuzz bypasses and recommend rule hardening.")
    p_diag.add_argument("--detfuzz-suite", required=True, help="Path to DetFuzz suite-report.json")
    p_diag.add_argument("--case-id", default="first_bypass", help="Case ID to diagnose (or 'first_bypass')")
    p_diag.add_argument("--rule-file", help="Path to Sigma/YAML detection rule file")
    p_diag.set_defaults(func=cmd_ai_diagnose)

    # ai-justify
    p_just = subparsers.add_parser("ai-justify-budget", help="Draft compensating control & risk exception memo.")
    p_just.add_argument("--tradeoff-file", required=True, help="Path to SignalBudget tradeoff-explanations.json")
    p_just.add_argument("--source", default="Windows Security logon events", help="Name of log source excluded")
    p_just.set_defaults(func=cmd_ai_justify)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
