from typing import Optional
from app.config import settings


FALLBACK_FIXES = {
    "sql injection": (
        "Use parameterized queries or prepared statements. Never concatenate user input into SQL strings. "
        "Use an ORM (SQLAlchemy, Django ORM). Apply input validation and WAF rules."
    ),
    "xss": (
        "Encode all user-supplied output using HTML entity encoding. "
        "Implement Content Security Policy (CSP) headers. Sanitize input with a library like DOMPurify."
    ),
    "ssl": (
        "Renew the SSL/TLS certificate immediately. Configure auto-renewal with Let's Encrypt or your CA. "
        "Update cron job for certificate monitoring."
    ),
    "tls": (
        "Disable TLS 1.0 and TLS 1.1 in your web server config. "
        "For Nginx: ssl_protocols TLSv1.2 TLSv1.3; "
        "For Apache: SSLProtocol all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1"
    ),
    "rdp": (
        "Disable RDP (port 3389) if not needed. If needed, restrict access to specific IPs via firewall. "
        "Enable Network Level Authentication (NLA). Use a VPN gateway instead of exposing RDP directly."
    ),
    "smb": (
        "Disable SMBv1 immediately. Block port 445 at the perimeter firewall. "
        "Apply Windows security patches (MS17-010 for EternalBlue). Enable SMB signing."
    ),
    "default": (
        "Apply the vendor-supplied security patch for this CVE. "
        "Update the affected software to the latest version. "
        "Implement network segmentation to limit exposure. "
        "Monitor for exploitation attempts using your SIEM/IDS."
    ),
}


class AIService:
    def __init__(self):
        self.client = None
        if settings.gemini_api_key:
            try:
                import google.generativeai as genai
                genai.configure(api_key=settings.gemini_api_key)
                self.client = genai.GenerativeModel("gemini-1.5-flash")
            except Exception:
                pass

    def get_fix_recommendation(self, title: str, description: str, severity: str,
                                 cve_id: Optional[str] = None) -> str:
        if self.client:
            try:
                return self._ask_gemini(title, description, severity, cve_id)
            except Exception:
                pass
        return self._fallback_fix(title, description)

    def _ask_gemini(self, title: str, description: str, severity: str,
                    cve_id: Optional[str]) -> str:
        cve_context = f"CVE: {cve_id}. " if cve_id else ""
        prompt = f"""You are a senior cybersecurity engineer advising an Indian enterprise.

Vulnerability: {title}
Severity: {severity.upper()}
{cve_context}Description: {description[:500]}

Provide a concise, actionable fix in 3-5 bullet points using plain English.
Include the exact configuration change or command where applicable.
Mention relevant Indian compliance implications (RBI/SEBI/DPDP) if applicable.
Keep it under 200 words."""

        response = self.client.generate_content(prompt)
        return response.text.strip()

    def _fallback_fix(self, title: str, description: str) -> str:
        combined = (title + " " + description).lower()
        for keyword, fix in FALLBACK_FIXES.items():
            if keyword in combined:
                return fix
        return FALLBACK_FIXES["default"]

    def generate_executive_summary(self, scan_data: dict) -> str:
        total_vulns = scan_data.get("total_vulnerabilities", 0)
        critical = scan_data.get("critical", 0)
        high = scan_data.get("high", 0)
        risk_score = scan_data.get("risk_score", 0)
        target = scan_data.get("target", "your infrastructure")

        if self.client:
            try:
                prompt = f"""Write a 3-paragraph executive summary for a CISO report about a security scan.

Target: {target}
Risk Score: {risk_score}/100
Total Vulnerabilities: {total_vulns}
Critical: {critical}, High: {high}
Engines Used: Nmap, OpenVAS, OWASP ZAP, SSLyze, Wazuh

Paragraph 1: Overall security posture (1-2 sentences).
Paragraph 2: Top 3 most critical issues found.
Paragraph 3: Recommended immediate actions.

Tone: Professional, concise, non-technical enough for a board meeting. Under 200 words."""
                response = self.client.generate_content(prompt)
                return response.text.strip()
            except Exception:
                pass

        # Fallback summary
        severity = "CRITICAL" if critical > 0 else "HIGH" if high > 0 else "MODERATE"
        return (
            f"Security assessment of {target} reveals a {severity} risk posture "
            f"with a risk score of {risk_score}/100. "
            f"A total of {total_vulns} vulnerabilities were identified, "
            f"including {critical} critical and {high} high severity issues.\n\n"
            f"Immediate remediation is required for all critical and high severity findings. "
            f"Critical vulnerabilities pose an immediate risk of data breach or system compromise "
            f"and may expose the organization to penalties under DPDP Act and regulatory frameworks.\n\n"
            f"Recommended actions: (1) Patch all critical CVEs within 24 hours. "
            f"(2) Disable dangerous open ports. "
            f"(3) Renew expiring SSL certificates. "
            f"(4) Schedule a full re-scan after remediation."
        )


ai_service = AIService()
