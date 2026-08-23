"""
Plain-English Threat Assessment Engine for shadow-intel.
Translates raw CTI extraction results into human-readable risk assessments,
actionable victim checklists, and pre-filled cybercrime complaint drafts.

Fully deterministic — no LLM API keys required.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from src.schemas import PlainEnglishAssessment, ThreatIntelReport


# ---------------------------------------------------------------------------
# Risk-Signal Weights (tuned for realistic threat severity calibration)
# ---------------------------------------------------------------------------
_SIGNAL_WEIGHTS: dict[str, float] = {
    "threat_actor":    18.0,
    "malware":         15.0,
    "cve":             14.0,
    "crypto_wallet":   12.0,
    "upi_id":          10.0,
    "ip_address":       8.0,
    "hash":             5.0,
    "target_org":       6.0,
}

# ---------------------------------------------------------------------------
# Keyword-based Threat Scenario Classification
# ---------------------------------------------------------------------------
_SCENARIO_PATTERNS: list[tuple[str, list[str]]] = [
    (
        "Ransomware & Extortion",
        [
            "ransom", "lockbit", "ransomware", "encrypt", "decrypt",
            "pay.*btc", "pay.*bitcoin", "double extort", "leak.*data",
            "deadline", "timer", "countdown", "tor.*onion",
        ],
    ),
    (
        "Credential Stealer & Banking Fraud",
        [
            "stealer", "infostealer", "keylog", "credential", "banking",
            "password", "cookie", "session.*hijack", "phish", "agent.*tesla",
            "formbook", "redline", "raccoon", "vidar",
        ],
    ),
    (
        "Zero-Day Exploit Auction",
        [
            "zero.?day", "0.?day", "exploit.*auction", "rce", "remote.*code",
            "pre.?auth", "unauthenticated", "proof.?of.?concept", "poc",
            "vuln.*sale", "private.*exploit", "fortinet", "ssl.?vpn",
        ],
    ),
    (
        "Payment & UPI Scam",
        [
            "upi", "gpay", "phonepe", "paytm", "@ok", "@ybl", "@axl",
            "send.*money", "transfer.*amount", "refund.*scam",
        ],
    ),
    (
        "Data Breach & Leak",
        [
            "breach", "leak", "dump", "database.*sale", "records.*exposed",
            "pii", "ssn", "aadhar", "passport", "credit.*card",
        ],
    ),
]


class PlainEnglishExplainer:
    """
    Transforms a structured ThreatIntelReport into a plain-language
    consumer-friendly assessment with risk scores, action steps,
    and cybercrime complaint drafts.
    """

    def assess(self, report: ThreatIntelReport) -> PlainEnglishAssessment:
        """Run all assessment modules and return a unified PlainEnglishAssessment."""
        risk_score = self._compute_risk_score(report)
        threat_level = self._classify_threat_level(risk_score)
        scenario = self._classify_scenario(report)
        summary = self._generate_summary(report, scenario, threat_level)
        demands = self._identify_demands(report)
        actions = self._generate_action_checklist(report, scenario, threat_level)
        it_questions = self._generate_it_questions(report, scenario)
        complaint = self._generate_complaint_draft(report, scenario)

        return PlainEnglishAssessment(
            risk_score=risk_score,
            threat_level=threat_level,
            threat_scenario=scenario,
            plain_summary=summary,
            attacker_demands=demands,
            action_checklist=actions,
            it_questions=it_questions,
            complaint_draft=complaint,
        )

    # ------------------------------------------------------------------
    # Risk Score (0–100)
    # ------------------------------------------------------------------

    def _compute_risk_score(self, report: ThreatIntelReport) -> int:
        """
        Compute a weighted risk score (0–100) based on the quantity and
        type of extracted indicators.
        """
        raw = 0.0
        raw += len(report.threat_actors) * _SIGNAL_WEIGHTS["threat_actor"]
        raw += len(report.malware_families) * _SIGNAL_WEIGHTS["malware"]
        raw += len(report.cves) * _SIGNAL_WEIGHTS["cve"]
        raw += len(report.crypto_wallets) * _SIGNAL_WEIGHTS["crypto_wallet"]
        raw += len(report.upi_ids) * _SIGNAL_WEIGHTS["upi_id"]
        raw += len(report.ip_addresses) * _SIGNAL_WEIGHTS["ip_address"]
        raw += len(report.targeted_organizations) * _SIGNAL_WEIGHTS["target_org"]

        hash_count = sum(len(v) for v in report.hashes.values())
        raw += hash_count * _SIGNAL_WEIGHTS["hash"]

        # Sigmoid-style compression to 0-100 with tuned midpoint
        score = int(min(100, max(0, (raw / (raw + 30)) * 100)))
        return score

    # ------------------------------------------------------------------
    # Threat Level Classification
    # ------------------------------------------------------------------

    @staticmethod
    def _classify_threat_level(risk_score: int) -> str:
        if risk_score >= 75:
            return "CRITICAL"
        elif risk_score >= 50:
            return "HIGH"
        elif risk_score >= 25:
            return "MEDIUM"
        else:
            return "LOW"

    # ------------------------------------------------------------------
    # Scenario Classification
    # ------------------------------------------------------------------

    def _classify_scenario(self, report: ThreatIntelReport) -> str:
        """
        Match the raw text against keyword patterns to determine the
        most likely threat scenario.
        """
        text_lower = report.raw_text.lower()
        best_scenario = "General Cyber Threat"
        best_hits = 0

        for scenario_name, keywords in _SCENARIO_PATTERNS:
            hits = sum(1 for kw in keywords if re.search(kw, text_lower))
            if hits > best_hits:
                best_hits = hits
                best_scenario = scenario_name

        return best_scenario

    # ------------------------------------------------------------------
    # Plain-English Summary
    # ------------------------------------------------------------------

    def _generate_summary(
        self,
        report: ThreatIntelReport,
        scenario: str,
        threat_level: str,
    ) -> str:
        parts: list[str] = []

        # Opening verdict
        level_desc = {
            "CRITICAL": "This message contains extremely dangerous content that poses an immediate threat.",
            "HIGH": "This message contains highly suspicious content that is likely malicious.",
            "MEDIUM": "This message contains several suspicious indicators that may be harmful.",
            "LOW": "This message appears relatively low-risk, but caution is still advised.",
        }
        parts.append(f"⚠️ Verdict: {level_desc.get(threat_level, level_desc['MEDIUM'])}")

        # Scenario
        scenario_desc = {
            "Ransomware & Extortion": "This appears to be a ransomware extortion demand. The attacker is threatening to encrypt or leak your data unless a payment is made.",
            "Credential Stealer & Banking Fraud": "This involves password-stealing malware designed to harvest your banking credentials, saved passwords, and browser session cookies.",
            "Zero-Day Exploit Auction": "This is an underground auction for a previously unknown software vulnerability. It could be used to break into systems without any user interaction.",
            "Payment & UPI Scam": "This is a payment scam using Indian UPI handles. The sender is attempting to trick you into transferring money.",
            "Data Breach & Leak": "This involves a data breach where personal or organizational records have been exposed or are being sold.",
            "General Cyber Threat": "This contains cyber threat indicators but doesn't match a specific known attack pattern.",
        }
        parts.append(scenario_desc.get(scenario, scenario_desc["General Cyber Threat"]))

        # Who is behind it
        if report.threat_actors:
            actors = ", ".join(report.threat_actors[:3])
            parts.append(f"🔍 The threat actor(s) identified: {actors}.")

        # What malware
        if report.malware_families:
            malware = ", ".join(report.malware_families[:3])
            parts.append(f"🦠 Malware involved: {malware}.")

        # Who is targeted
        if report.targeted_organizations:
            targets = ", ".join(report.targeted_organizations[:3])
            parts.append(f"🏢 Targeted organization(s): {targets}.")

        return " ".join(parts)

    # ------------------------------------------------------------------
    # Attacker Demands
    # ------------------------------------------------------------------

    def _identify_demands(self, report: ThreatIntelReport) -> list[str]:
        demands: list[str] = []

        if report.crypto_wallets:
            for w in report.crypto_wallets[:3]:
                demands.append(
                    f"💰 Cryptocurrency payment demanded: {w.currency} to address {w.address[:16]}..."
                )

        if report.upi_ids:
            for upi in report.upi_ids[:3]:
                demands.append(f"💸 UPI money transfer requested to: {upi}")

        text_lower = report.raw_text.lower()
        if any(kw in text_lower for kw in ["decrypt", "leak", "publish", "expose"]):
            demands.append("🔒 Threat to encrypt, leak, or publish stolen data if payment is not made.")

        if any(kw in text_lower for kw in ["deadline", "timer", "hours", "days"]):
            demands.append("⏰ Time-limited threat: the attacker has set a deadline for payment.")

        if not demands:
            demands.append("No specific monetary demands were identified in this message.")

        return demands

    # ------------------------------------------------------------------
    # Action Checklist
    # ------------------------------------------------------------------

    def _generate_action_checklist(
        self,
        report: ThreatIntelReport,
        scenario: str,
        threat_level: str,
    ) -> list[str]:
        actions: list[str] = []

        # Universal critical actions
        actions.append("🚫 DO NOT pay any ransom, transfer money, or click any links in the message.")
        actions.append("📸 Take a screenshot of the original message for evidence before deleting it.")

        if scenario == "Ransomware & Extortion":
            actions.append("🔌 Disconnect the affected computer from the internet and your company network immediately.")
            actions.append("🗂️ Check if you have recent offline backups of your important files.")
            actions.append("🦠 Run a full antivirus scan using Windows Defender, Malwarebytes, or your organization's security tool.")
            actions.append("👮 Report to your national cybercrime portal (India: cybercrime.gov.in | US: ic3.gov | UK: actionfraud.police.uk).")

        elif scenario == "Credential Stealer & Banking Fraud":
            actions.append("🔑 Immediately change passwords for your email, banking, and social media accounts.")
            actions.append("🔐 Enable Two-Factor Authentication (2FA) on all important accounts.")
            actions.append("🏦 Contact your bank to freeze or monitor your accounts for unauthorized transactions.")
            actions.append("🍪 Clear your browser cookies and saved passwords.")
            actions.append("🦠 Run a full antivirus scan on all devices you use for banking.")

        elif scenario == "Zero-Day Exploit Auction":
            actions.append("🔄 Update all software, firewalls, and VPN appliances to the latest versions immediately.")
            actions.append("📞 Contact your IT team or managed security provider and share the CVE identifiers found.")
            actions.append("🛡️ Enable Web Application Firewall (WAF) rules and intrusion detection systems.")

        elif scenario == "Payment & UPI Scam":
            actions.append("🚫 DO NOT send money via UPI, GPay, PhonePe, or any other payment app.")
            actions.append("📞 If you already sent money, contact your bank immediately to attempt a reversal.")
            actions.append("📋 Report the UPI ID to the National Payments Corporation of India (NPCI) and your UPI app.")
            actions.append("👮 File a complaint at cybercrime.gov.in with the fraudulent UPI ID.")

        elif scenario == "Data Breach & Leak":
            actions.append("🔑 Change passwords for any accounts associated with the breached organization.")
            actions.append("📊 Monitor your bank statements and credit reports for unusual activity.")
            actions.append("🔐 Enable Two-Factor Authentication on all important accounts.")
            actions.append("🚨 If government IDs were exposed, contact the relevant authority to flag potential identity theft.")

        else:
            actions.append("🔑 Change passwords for your important accounts as a precaution.")
            actions.append("🦠 Run a full antivirus scan on your devices.")
            actions.append("👮 Report to your local cybercrime authority if you believe you are targeted.")

        # Always close with documentation
        actions.append("📝 Save all evidence (screenshots, emails, wallet addresses) for potential legal proceedings.")

        return actions

    # ------------------------------------------------------------------
    # IT Questions Generator
    # ------------------------------------------------------------------

    def _generate_it_questions(
        self,
        report: ThreatIntelReport,
        scenario: str,
    ) -> list[str]:
        questions: list[str] = []

        if report.cves:
            cve_list = ", ".join(report.cves[:5])
            questions.append(
                f"Have we patched the following vulnerabilities on our systems: {cve_list}?"
            )

        if report.ip_addresses:
            ip_list = ", ".join(report.ip_addresses[:5])
            questions.append(
                f"Can you check our firewall logs for any connections to these IP addresses: {ip_list}?"
            )

        if report.malware_families:
            malware_list = ", ".join(report.malware_families[:3])
            questions.append(
                f"Are our endpoint detection tools configured to detect {malware_list}?"
            )

        if report.crypto_wallets or report.upi_ids:
            questions.append(
                "Has any employee or system made any payment or transaction to the addresses listed in this threat?"
            )

        if scenario == "Ransomware & Extortion":
            questions.append("Are our critical data backups isolated from the main network and up to date?")
            questions.append("Do we have an incident response plan for ransomware attacks?")

        elif scenario == "Credential Stealer & Banking Fraud":
            questions.append("Do all employee accounts have mandatory Two-Factor Authentication enabled?")
            questions.append("Are our email filters configured to block known phishing domains?")

        elif scenario == "Zero-Day Exploit Auction":
            questions.append("Is our VPN/firewall firmware on the latest vendor-recommended version?")
            questions.append("Can we enable emergency virtual patching through our WAF?")

        if not questions:
            questions.append("Can you perform a general security health check on our network and endpoints?")

        return questions

    # ------------------------------------------------------------------
    # Cybercrime Complaint Draft
    # ------------------------------------------------------------------

    def _generate_complaint_draft(
        self,
        report: ThreatIntelReport,
        scenario: str,
    ) -> str:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        lines: list[str] = [
            "=" * 60,
            "CYBERCRIME COMPLAINT — DRAFT",
            "=" * 60,
            "",
            f"Date of Report: {now}",
            f"Threat Category: {scenario}",
            "",
            "--- INCIDENT DESCRIPTION ---",
            "",
            "I received / discovered the following suspicious communication",
            "containing indicators of a cyber attack or online fraud.",
            "The details extracted by automated analysis are listed below.",
            "",
        ]

        # Threat actors
        if report.threat_actors:
            lines.append("--- IDENTIFIED THREAT ACTORS ---")
            for actor in report.threat_actors:
                lines.append(f"  • {actor}")
            lines.append("")

        # Malware
        if report.malware_families:
            lines.append("--- MALWARE / TOOLS INVOLVED ---")
            for m in report.malware_families:
                lines.append(f"  • {m}")
            lines.append("")

        # Targeted orgs
        if report.targeted_organizations:
            lines.append("--- TARGETED ORGANIZATIONS ---")
            for org in report.targeted_organizations:
                lines.append(f"  • {org}")
            lines.append("")

        # CVEs
        if report.cves:
            lines.append("--- EXPLOITED VULNERABILITIES ---")
            for cve in report.cves:
                lines.append(f"  • {cve} (Reference: https://nvd.nist.gov/vuln/detail/{cve})")
            lines.append("")

        # IPs
        if report.ip_addresses:
            lines.append("--- SUSPICIOUS IP ADDRESSES (C2/Infrastructure) ---")
            for ip in report.ip_addresses:
                lines.append(f"  • {ip}")
            lines.append("")

        # Crypto wallets
        if report.crypto_wallets:
            lines.append("--- CRYPTOCURRENCY PAYMENT ADDRESSES ---")
            for w in report.crypto_wallets:
                lines.append(f"  • {w.currency}: {w.address}")
            lines.append("")

        # UPI IDs
        if report.upi_ids:
            lines.append("--- FRAUDULENT UPI PAYMENT IDs ---")
            for upi in report.upi_ids:
                lines.append(f"  • {upi}")
            lines.append("")

        # Hashes
        hash_count = sum(len(v) for v in report.hashes.values())
        if hash_count > 0:
            lines.append("--- MALICIOUS FILE HASHES ---")
            for algo, hash_list in report.hashes.items():
                for h in hash_list:
                    lines.append(f"  • {algo.upper()}: {h}")
            lines.append("")

        lines.extend([
            "--- RAW EVIDENCE ---",
            "",
            report.raw_text[:2000],
            "",
            "--- REPORTING PORTALS ---",
            "",
            "  India:  https://cybercrime.gov.in",
            "  USA:    https://www.ic3.gov",
            "  UK:     https://www.actionfraud.police.uk",
            "  EU:     https://www.europol.europa.eu/report-a-crime",
            "",
            "=" * 60,
            "This complaint draft was auto-generated by shadow-intel CTI Engine.",
            "Please review and edit before submitting to your local authority.",
            "=" * 60,
        ])

        return "\n".join(lines)
