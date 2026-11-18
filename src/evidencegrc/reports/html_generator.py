"""HTML Auditor & Executive Report Generator for EvidenceGRC."""
from typing import Dict, Any, List
import html


def generate_html_report(
    assessment_data: Dict[str, Any],
    ai_dossier_markdown: str = "",
    ai_diagnosis_markdown: str = ""
) -> str:
    """Generates a self-contained, interactive executive & auditor HTML report."""
    assessment_id = html.escape(assessment_data.get("assessment_id", "N/A"))
    timestamp = html.escape(assessment_data.get("timestamp_utc", "N/A"))
    overall_status = html.escape(assessment_data.get("overall_status", "UNKNOWN"))

    status_badge_class = {
        "COMPLIANT": "badge-compliant",
        "AT_RISK": "badge-risk",
        "INSUFFICIENT_TELEMETRY": "badge-warning",
    }.get(overall_status, "badge-warning")

    controls: List[Dict[str, Any]] = assessment_data.get("controls", [])
    artifacts: List[Dict[str, Any]] = assessment_data.get("verified_artifacts", [])

    controls_html = ""
    for c in controls:
        c_status = c.get("status", "UNVERIFIED")
        c_badge = {
            "COMPLIANT": "badge-compliant",
            "AT_RISK": "badge-risk",
            "INSUFFICIENT_TELEMETRY": "badge-warning",
        }.get(c_status, "badge-secondary")

        citations = "".join(f"<li><code>{html.escape(cite)}</code></li>" for cite in c.get("evidence_citations", []))
        remediation = f"<div class='remediation'><strong>Action Required:</strong> {html.escape(c.get('remediation_notes') or '')}</div>" if c.get("remediation_notes") else ""

        controls_html += f"""
        <div class="card control-card">
            <div class="control-header">
                <div>
                    <span class="control-id">{html.escape(c.get('control_id', ''))}</span>
                    <span class="framework-tag">{html.escape(c.get('framework', ''))}</span>
                    <h3 class="control-title">{html.escape(c.get('title', ''))}</h3>
                </div>
                <span class="badge {c_badge}">{html.escape(c_status)}</span>
            </div>
            <p class="control-desc">{html.escape(c.get('description', ''))}</p>
            <div class="status-reason">
                <strong>Status Reason:</strong> {html.escape(c.get('status_reason', ''))}
            </div>
            {remediation}
            <div class="evidence-box">
                <strong>Evidence Citations:</strong>
                <ul>{citations}</ul>
            </div>
        </div>
        """

    artifacts_html = ""
    for a in artifacts:
        artifacts_html += f"""
        <tr>
            <td><code>{html.escape(a.get('artifact_id', ''))}</code></td>
            <td><strong>{html.escape(a.get('source_project', ''))}</strong></td>
            <td>{html.escape(a.get('artifact_type', ''))}</td>
            <td><code title="{html.escape(a.get('sha256', ''))}">{html.escape(a.get('sha256', '')[:16])}...</code></td>
            <td><span class="badge badge-compliant">VERIFIED</span></td>
        </tr>
        """

    # Escape raw markdown for clean pre rendering
    dossier_escaped = html.escape(ai_dossier_markdown)
    diagnosis_escaped = html.escape(ai_diagnosis_markdown)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>EvidenceGRC Compliance & Audit Dashboard</title>
    <style>
        :root {{
            --bg: #0f172a;
            --surface: #1e293b;
            --surface-border: #334155;
            --text-primary: #f8fafc;
            --text-secondary: #94a3b8;
            --accent: #38bdf8;
            --success: #22c55e;
            --danger: #ef4444;
            --warning: #f59e0b;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }}
        body {{ background: var(--bg); color: var(--text-primary); padding: 32px 24px; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        
        .header {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 1px solid var(--surface-border); padding-bottom: 24px; margin-bottom: 32px; }}
        .header h1 {{ font-size: 28px; font-weight: 700; color: #fff; letter-spacing: -0.5px; }}
        .header .subtitle {{ color: var(--text-secondary); margin-top: 6px; font-size: 14px; }}
        .header-meta {{ text-align: right; font-size: 13px; color: var(--text-secondary); }}
        
        .badge {{ display: inline-block; padding: 4px 12px; border-radius: 9999px; font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px; }}
        .badge-compliant {{ background: rgba(34, 197, 94, 0.15); color: #4ade80; border: 1px solid #22c55e; }}
        .badge-risk {{ background: rgba(239, 68, 68, 0.15); color: #f87171; border: 1px solid #ef4444; }}
        .badge-warning {{ background: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid #f59e0b; }}
        .badge-secondary {{ background: var(--surface-border); color: var(--text-secondary); }}
        
        .status-hero {{ background: var(--surface); border: 1px solid var(--surface-border); border-radius: 12px; padding: 24px; margin-bottom: 32px; display: flex; align-items: center; justify-content: space-between; }}
        .status-hero-left h2 {{ font-size: 16px; text-transform: uppercase; color: var(--text-secondary); letter-spacing: 1px; }}
        .status-hero-left .status-val {{ font-size: 26px; font-weight: 800; margin-top: 6px; }}

        .card {{ background: var(--surface); border: 1px solid var(--surface-border); border-radius: 10px; padding: 20px; margin-bottom: 20px; }}
        .section-title {{ font-size: 20px; font-weight: 700; margin-bottom: 18px; color: #fff; display: flex; align-items: center; gap: 8px; }}

        table {{ width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 14px; }}
        th, td {{ padding: 12px 14px; text-align: left; border-bottom: 1px solid var(--surface-border); }}
        th {{ background: #131d2e; color: var(--text-secondary); font-size: 12px; text-transform: uppercase; }}
        code {{ background: #0b1120; padding: 3px 6px; border-radius: 4px; font-family: monospace; font-size: 12px; color: #38bdf8; }}

        .control-card {{ border-left: 4px solid #3b82f6; }}
        .control-header {{ display: flex; justify-content: space-between; align-items: flex-start; }}
        .control-id {{ font-weight: 800; color: #38bdf8; font-size: 15px; margin-right: 8px; }}
        .framework-tag {{ background: #334155; font-size: 11px; padding: 2px 8px; border-radius: 4px; color: #cbd5e1; }}
        .control-title {{ font-size: 17px; margin-top: 6px; font-weight: 600; color: #fff; }}
        .control-desc {{ margin-top: 8px; font-size: 14px; color: var(--text-secondary); }}
        .status-reason {{ background: rgba(0,0,0,0.25); border-radius: 6px; padding: 10px 14px; margin-top: 12px; font-size: 13px; }}
        .remediation {{ background: rgba(239, 68, 68, 0.1); border-left: 3px solid var(--danger); padding: 8px 12px; margin-top: 10px; font-size: 13px; color: #fca5a5; }}
        .evidence-box {{ margin-top: 12px; font-size: 13px; color: var(--text-secondary); }}
        .evidence-box ul {{ list-style-type: none; margin-top: 6px; }}
        .evidence-box li {{ margin-bottom: 4px; }}

        .ai-dossier-box {{ background: #090e17; border: 1px solid #1e293b; border-radius: 8px; padding: 20px; font-family: monospace; font-size: 13px; line-height: 1.6; white-space: pre-wrap; color: #e2e8f0; overflow-x: auto; max-height: 600px; }}
        .footer {{ text-align: center; margin-top: 48px; font-size: 13px; color: var(--text-secondary); border-top: 1px solid var(--surface-border); padding-top: 24px; }}
    </style>
</head>
<body>
    <div class="container">
        <header class="header">
            <div>
                <h1>EvidenceGRC Compliance Assessment</h1>
                <div class="subtitle">Deterministic Cryptographic Governance, Risk &amp; Continuous Control Verification</div>
            </div>
            <div class="header-meta">
                <div>Assessment ID: <code>{assessment_id}</code></div>
                <div>Generated: <code>{timestamp}</code></div>
            </div>
        </header>

        <div class="status-hero">
            <div class="status-hero-left">
                <h2>Continuous Compliance Posture</h2>
                <div class="status-val">{overall_status}</div>
            </div>
            <div>
                <span class="badge {status_badge_class}" style="font-size: 14px; padding: 8px 18px;">
                    {overall_status}
                </span>
            </div>
        </div>

        <section style="margin-bottom: 36px;">
            <h2 class="section-title">Cryptographic Evidence Artifacts</h2>
            <div class="card" style="padding: 0; overflow: hidden;">
                <table>
                    <thead>
                        <tr>
                            <th>Artifact ID</th>
                            <th>Source Engine</th>
                            <th>Contract Type</th>
                            <th>SHA256 Hash</th>
                            <th>Verification Status</th>
                        </tr>
                    </thead>
                    <tbody>
                        {artifacts_html}
                    </tbody>
                </table>
            </div>
        </section>

        <section style="margin-bottom: 36px;">
            <h2 class="section-title">Framework Control Health (SOC 2, ISO 27001, NIST CSF)</h2>
            {controls_html}
        </section>

        {"<section style='margin-bottom: 36px;'><h2 class='section-title'>Gemini AI Auditor Attestation Memo</h2><div class='ai-dossier-box'>" + dossier_escaped + "</div></section>" if ai_dossier_markdown else ""}

        {"<section style='margin-bottom: 36px;'><h2 class='section-title'>Gemini AI Detection Bypass Root Cause &amp; Hardening</h2><div class='ai-dossier-box'>" + diagnosis_escaped + "</div></section>" if ai_diagnosis_markdown else ""}

        <footer class="footer">
            Powered by <strong>EvidenceGRC</strong> &bull; Bridging DetFuzz &amp; SignalBudget via Google Gemini 3.5 AI Engine
        </footer>
    </div>
</body>
</html>
"""
