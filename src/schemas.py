"""
Pydantic v2 data models and contracts for the shadow-intel CTI engine.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field


class ExtractedEntity(BaseModel):
    """Represents an atomic entity extracted via deterministic regex or GLiNER NER."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    value: str = Field(..., description="Extracted textual entity value")
    entity_type: str = Field(..., description="Standardized entity classification label")
    confidence: float = Field(
        ..., ge=0.0, le=1.0, description="Confidence score between 0.0 and 1.0"
    )
    source: Literal["regex", "gliner"] = Field(
        ..., description="Origin extraction subsystem ('regex' or 'gliner')"
    )


class CryptoWallet(BaseModel):
    """Cryptocurrency wallet address with identified coin/currency type."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    currency: str = Field(..., description="Cryptocurrency symbol or name (e.g., BTC, XMR)")
    address: str = Field(..., description="Cryptocurrency public destination address")


class PlainEnglishAssessment(BaseModel):
    """Consumer-facing plain-English threat assessment with risk score and actionable guidance."""

    model_config = ConfigDict(extra="forbid")

    risk_score: int = Field(
        ..., ge=0, le=100, description="Composite threat risk score (0 = safe, 100 = critical)"
    )
    threat_level: str = Field(
        ..., description="Human-readable threat level: LOW, MEDIUM, HIGH, or CRITICAL"
    )
    threat_scenario: str = Field(
        ..., description="Classified attack scenario (e.g., Ransomware & Extortion)"
    )
    plain_summary: str = Field(
        ..., description="Plain-English explanation of the threat for non-technical users"
    )
    attacker_demands: list[str] = Field(
        default_factory=list, description="What the attacker is trying to obtain (money, data, etc.)"
    )
    action_checklist: list[str] = Field(
        default_factory=list, description="Step-by-step safety actions for victims"
    )
    it_questions: list[str] = Field(
        default_factory=list, description="Pre-written questions to send to IT support"
    )
    complaint_draft: str = Field(
        default="", description="Pre-filled cybercrime complaint text for law enforcement"
    )


class ThreatIntelReport(BaseModel):
    """Structured Cyber Threat Intelligence (CTI) report synthesized from raw dark web intelligence."""

    model_config = ConfigDict(extra="ignore")

    raw_text: str = Field(..., description="Original raw unstructured leak or breach text")
    threat_actors: list[str] = Field(
        default_factory=list, description="Identified threat actor or ransomware group names"
    )
    malware_families: list[str] = Field(
        default_factory=list, description="Identified malware strains, tools, or families"
    )
    targeted_organizations: list[str] = Field(
        default_factory=list, description="Targeted companies, institutions, or victims"
    )
    cves: list[str] = Field(
        default_factory=list, description="Common Vulnerabilities and Exposures identifiers"
    )
    ip_addresses: list[str] = Field(
        default_factory=list, description="Valid IPv4 Command and Control (C2) or host addresses"
    )
    crypto_wallets: list[CryptoWallet] = Field(
        default_factory=list, description="Identified cryptocurrency ransom/payment addresses"
    )
    upi_ids: list[str] = Field(
        default_factory=list, description="Indian Unified Payments Interface (UPI) virtual payment addresses"
    )
    hashes: dict[str, list[str]] = Field(
        default_factory=lambda: {"md5": [], "sha1": [], "sha256": []},
        description="Cryptographic file hashes categorized by algorithm",
    )
    all_entities: list[ExtractedEntity] = Field(
        default_factory=list, description="Comprehensive flat list of all parsed entities"
    )
    processing_time_ms: float = Field(
        default=0.0, description="Total pipeline latency in milliseconds"
    )
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO 8601 UTC timestamp of report generation",
    )
    plain_assessment: PlainEnglishAssessment | None = Field(
        default=None, description="Consumer-facing plain-English threat assessment"
    )
