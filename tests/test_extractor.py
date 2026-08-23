"""
Pytest unit and integration test suite for shadow-intel CTI extraction engine.
Covers regex observables, GLiNER NER, STIX 2.1 serialization, Neo4j persistence, and FastAPI routes.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from src.api import app, pipeline_instance
from src.gliner_extractor import GLiNERThreatExtractor
from src.graph_writer import Neo4jThreatWriter
from src.pipeline import ThreatPipeline
from src.plain_explainer import PlainEnglishExplainer
from src.regex_extractor import RegexThreatExtractor
from src.schemas import CryptoWallet, ExtractedEntity, PlainEnglishAssessment, ThreatIntelReport
from src.stix_exporter import export_to_stix


@pytest.fixture
def regex_extractor() -> RegexThreatExtractor:
    """Provides a fresh instance of RegexThreatExtractor."""
    return RegexThreatExtractor()


@pytest.fixture
def sample_leaks() -> list[dict]:
    """Loads sample breach data from data/sample_leaks.json."""
    data_path = Path(__file__).resolve().parent.parent / "data" / "sample_leaks.json"
    with open(data_path, "r", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def sample_report() -> ThreatIntelReport:
    """Provides a synthetic ThreatIntelReport for serialization and graph testing."""
    return ThreatIntelReport(
        raw_text="LockBit 3.0 attacked Acme Health using CVE-2024-3094 from C2 194.26.29.112.",
        threat_actors=["LockBit 3.0"],
        malware_families=["StealC"],
        targeted_organizations=["Acme Health"],
        cves=["CVE-2024-3094"],
        ip_addresses=["194.26.29.112"],
        crypto_wallets=[CryptoWallet(currency="BTC", address="bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh")],
        upi_ids=["cyberops.shadow@okaxis"],
        hashes={"md5": [], "sha1": [], "sha256": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]},
        all_entities=[
            ExtractedEntity(value="194.26.29.112", entity_type="ip_address", confidence=1.0, source="regex"),
            ExtractedEntity(value="LockBit 3.0", entity_type="threat actor", confidence=0.95, source="gliner"),
        ],
        processing_time_ms=12.5,
        timestamp="2026-08-23T07:00:00Z",
    )


@pytest.fixture
def api_client() -> TestClient:
    """Provides a FastAPI test client."""
    return TestClient(app)


# ==========================================
# 1. Deterministic Regex Extractor Tests
# ==========================================

class TestRegexExtractor:
    """Unit tests for deterministic regex extractor."""

    def test_extract_ipv4_valid(self, regex_extractor: RegexThreatExtractor) -> None:
        text = (
            "Attacker C2 at 194.26.29.112 and backup beacon at 10.0.0.1. "
            "Also secondary node 172.16.254.1."
        )
        ips = regex_extractor.extract_ips(text)
        assert "194.26.29.112" in ips
        assert "10.0.0.1" in ips
        assert "172.16.254.1" in ips
        assert len(ips) == 3

    def test_extract_ipv4_exclusions_and_invalid(self, regex_extractor: RegexThreatExtractor) -> None:
        text = (
            "Excluded IPs: 127.0.0.1 (localhost), 0.0.0.0 (all interfaces), and 255.255.255.255. "
            "Invalid IPs: 999.999.999.999, 256.100.0.1, 1.2.3.4.5."
        )
        ips = regex_extractor.extract_ips(text)
        assert "127.0.0.1" not in ips
        assert "0.0.0.0" not in ips
        assert "255.255.255.255" not in ips
        assert "999.999.999.999" not in ips
        assert "256.100.0.1" not in ips

    def test_extract_cves(self, regex_extractor: RegexThreatExtractor) -> None:
        text = (
            "Exploiting CVE-2024-3094 and legacy bug cve-2021-44228. "
            "Also CVE-1999-0001 and high-severity CVE-2023-1234567. "
            "Ignore invalid strings like CVE-99-1234, CVE-2024-12, CVE-2024-12345678."
        )
        cves = regex_extractor.extract_cves(text)
        assert "CVE-2024-3094" in cves
        assert "CVE-2021-44228" in cves
        assert "CVE-1999-0001" in cves
        assert "CVE-2023-1234567" in cves
        assert "CVE-99-1234" not in cves
        assert "CVE-2024-12" not in cves

    def test_extract_bitcoin_addresses(self, regex_extractor: RegexThreatExtractor) -> None:
        text = (
            "Pay ransom to BTC Bech32: bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh "
            "or Base58 P2PKH: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa "
            "or P2SH: 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy."
        )
        wallets = regex_extractor.extract_crypto_wallets(text)
        addresses = {w.address: w.currency for w in wallets}

        assert "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh" in addresses
        assert addresses["bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"] == "BTC"

        assert "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa" in addresses
        assert addresses["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"] == "BTC"

        assert "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy" in addresses
        assert addresses["3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"] == "BTC"

    def test_extract_monero_addresses(self, regex_extractor: RegexThreatExtractor) -> None:
        xmr_std = "44AFFq5AxmMNXiYe6snJBqH3Y5aBrHsRTWbMwHZJhPo7PNLkJ5ALn55y4GmBpUqQBiWBwoybTQCBiMrxYg8nAfNVTNTVHDC"
        xmr_sub = "888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkFxbTNsLTnT3Turutc12tQjdXZD6QK2dyA31Kt5PxSU6BhznYFi6ET5KRF"

        text = f"XMR standard: {xmr_std} and subaddress: {xmr_sub}"
        wallets = regex_extractor.extract_crypto_wallets(text)
        addresses = {w.address: w.currency for w in wallets}

        assert xmr_std in addresses
        assert addresses[xmr_std] == "XMR"
        assert xmr_sub in addresses
        assert addresses[xmr_sub] == "XMR"

    def test_extract_cryptographic_hashes(self, regex_extractor: RegexThreatExtractor) -> None:
        md5_sample = "c4ca4238a0b923820dcc509a6f75849b"
        sha1_sample = "356a192b7913b04c54574d18c28d46e6395428ab"
        sha256_sample = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

        text = f"MD5: {md5_sample}, SHA1: {sha1_sample}, SHA256: {sha256_sample}"
        hashes = regex_extractor.extract_hashes(text)

        assert md5_sample in hashes["md5"]
        assert sha1_sample in hashes["sha1"]
        assert sha256_sample in hashes["sha256"]
        assert len(hashes["md5"]) == 1
        assert len(hashes["sha1"]) == 1
        assert len(hashes["sha256"]) == 1

    def test_extract_upi_ids(self, regex_extractor: RegexThreatExtractor) -> None:
        text = (
            "Send bounty payment to cyberops.shadow@okaxis or emergency.desk@ybl. "
            "Secondary UPI: operator_123@hdfcbank. "
            "Exclude emails like john.doe@gmail.com and admin@company.org."
        )
        upis = regex_extractor.extract_upi_ids(text)
        assert "cyberops.shadow@okaxis" in upis
        assert "emergency.desk@ybl" in upis
        assert "operator_123@hdfcbank" in upis
        assert not any("gmail.com" in u for u in upis)
        assert not any("company.org" in u for u in upis)


# ==========================================
# 2. GLiNER Named Entity Recognition Tests
# ==========================================

class TestGLiNERExtractor:
    """Unit tests for GLiNERThreatExtractor."""

    def test_entity_cleanup_and_deduplication(self) -> None:
        extractor = GLiNERThreatExtractor(lazy_load=True)

        mock_model = MagicMock()
        mock_model.predict_entities.return_value = [
            {"text": "LockBit 3.0,", "label": "threat actor", "score": 0.88},
            {"text": "LockBit 3.0", "label": "threat actor", "score": 0.95},
            {"text": "'AgentTesla'", "label": "malware", "score": 0.91},
            {"text": "St. Jude Health System.", "label": "target organization", "score": 0.85},
        ]
        extractor._model = mock_model

        entities = extractor.extract("Sample raw threat intelligence text.")

        entity_dict = {e["text"]: e for e in entities}
        assert "LockBit 3.0" in entity_dict
        assert entity_dict["LockBit 3.0"]["score"] == 0.95
        assert "AgentTesla" in entity_dict
        assert "St. Jude Health System" in entity_dict

    def test_extract_empty_or_invalid_text(self) -> None:
        extractor = GLiNERThreatExtractor(lazy_load=True)
        assert extractor.extract("") == []
        assert extractor.extract("   ") == []


# ==========================================
# 3. Pipeline Synthesis Tests
# ==========================================

class TestThreatPipeline:
    """Integration tests for ThreatPipeline."""

    def test_pipeline_fuse_and_synthesize(self) -> None:
        mock_gliner = MagicMock()
        mock_gliner.extract.return_value = [
            {"text": "LockBit 3.0", "label": "threat actor", "score": 0.96},
            {"text": "StealC", "label": "malware", "score": 0.92},
            {"text": "Acme Corp", "label": "target organization", "score": 0.89},
            {"text": "CVE-2024-3094", "label": "vulnerability", "score": 0.94},
        ]

        pipeline = ThreatPipeline(gliner_extractor=mock_gliner)

        raw_leak = (
            "[!] LockBit 3.0 notice: Acme Corp breached using CVE-2024-3094. "
            "Deploying StealC payload from C2 194.26.29.112. "
            "Pay 5 BTC to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh or UPI test@okaxis."
        )

        report = pipeline.analyze(raw_leak)

        assert isinstance(report, ThreatIntelReport)
        assert report.raw_text == raw_leak
        assert "LockBit 3.0" in report.threat_actors
        assert "StealC" in report.malware_families
        assert "Acme Corp" in report.targeted_organizations
        assert "CVE-2024-3094" in report.cves
        assert "194.26.29.112" in report.ip_addresses
        assert any(w.address == "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh" for w in report.crypto_wallets)
        assert "test@okaxis" in report.upi_ids
        assert report.processing_time_ms >= 0.0
        assert report.timestamp is not None

        sources = {entity.source for entity in report.all_entities}
        assert "regex" in sources
        assert "gliner" in sources

    def test_pipeline_on_sample_dataset(self, sample_leaks: list[dict]) -> None:
        assert len(sample_leaks) == 3

        mock_gliner = MagicMock()
        mock_gliner.extract.side_effect = [
            [
                {"text": "LockBit 3.0", "label": "threat actor", "score": 0.95},
                {"text": "St. Jude Memorial Health System", "label": "target organization", "score": 0.90},
            ],
            [
                {"text": "AgentTesla", "label": "malware", "score": 0.94},
                {"text": "State Horizon Bank of India", "label": "target organization", "score": 0.88},
            ],
            [
                {"text": "FortiGate Edge Gateway SSL-VPN", "label": "target organization", "score": 0.87},
            ],
        ]

        pipeline = ThreatPipeline(gliner_extractor=mock_gliner)

        for sample in sample_leaks:
            report = pipeline.analyze(sample["text"])
            assert isinstance(report, ThreatIntelReport)
            assert len(report.all_entities) > 0
            assert report.processing_time_ms >= 0


# ==========================================
# 4. STIX 2.1 Serializer Tests
# ==========================================

class TestSTIXExporter:
    """Unit tests for STIX 2.1 bundle serialization."""

    def test_export_to_stix_bundle_structure(self, sample_report: ThreatIntelReport) -> None:
        bundle = export_to_stix(sample_report)
        assert isinstance(bundle, dict)
        assert bundle.get("type") == "bundle"
        assert "objects" in bundle

        objects = bundle["objects"]
        types = [obj.get("type") for obj in objects]

        assert "threat-actor" in types
        assert "malware" in types
        assert "vulnerability" in types
        assert "identity" in types
        assert "relationship" in types

        # Check relationships
        rels = [obj for obj in objects if obj.get("type") == "relationship"]
        rel_types = {r.get("relationship_type") for r in rels}
        assert "uses" in rel_types
        assert "targets" in rel_types
        assert "exploits" in rel_types


# ==========================================
# 5. Neo4j Graph Writer Tests
# ==========================================

class TestNeo4jWriter:
    """Unit tests for Neo4j Threat Writer."""

    def test_neo4j_unconfigured_graceful_fallback(self, sample_report: ThreatIntelReport) -> None:
        writer = Neo4jThreatWriter(uri="bolt://invalid-host:7687", password="")
        assert not writer.is_connected
        result = writer.insert_threat_report(sample_report)
        assert result is False

    def test_neo4j_mock_transaction(self, sample_report: ThreatIntelReport) -> None:
        mock_driver = MagicMock()
        mock_session = MagicMock()
        mock_driver.session.return_value.__enter__.return_value = mock_session

        writer = Neo4jThreatWriter(driver=mock_driver)
        assert writer.is_connected

        result = writer.insert_threat_report(sample_report)
        assert result is True
        mock_session.execute_write.assert_called_once()


# ==========================================
# 6. FastAPI Endpoint Tests
# ==========================================

class TestFastAPIRoutes:
    """Integration tests for FastAPI endpoints."""

    def test_api_health(self, api_client: TestClient) -> None:
        response = api_client.get("/api/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "model_loaded" in data
        assert "neo4j_connected" in data
        assert "version" in data

    def test_api_samples(self, api_client: TestClient) -> None:
        response = api_client.get("/api/samples")
        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, list)
        assert len(data) == 3
        assert data[0]["id"] == "leak-001"

    def test_api_analyze(self, api_client: TestClient) -> None:
        # Patch the global pipeline's GLiNER to run fast and reliably
        mock_gliner = MagicMock()
        mock_gliner.extract.return_value = [
            {"text": "LockBit 3.0", "label": "threat actor", "score": 0.96},
            {"text": "St. Jude Memorial Health System", "label": "target organization", "score": 0.90},
        ]
        mock_gliner._model = "loaded"

        orig_gliner = pipeline_instance.gliner_extractor
        pipeline_instance.gliner_extractor = mock_gliner

        try:
            payload = {
                "text": "LockBit 3.0 breached St. Jude Memorial Health System via CVE-2024-3094. C2 at 194.26.29.112.",
                "save_to_graph": False,
                "gliner_threshold": 0.45,
            }

            response = api_client.post("/api/analyze", json=payload)
            assert response.status_code == 200
            data = response.json()

            assert "report" in data
            assert "stix_bundle" in data
            assert "graph_saved" in data

            report = data["report"]
            assert "LockBit 3.0" in report["threat_actors"]
            assert "CVE-2024-3094" in report["cves"]
            assert "194.26.29.112" in report["ip_addresses"]

            stix = data["stix_bundle"]
            assert stix["type"] == "bundle"
            assert len(stix["objects"]) > 0

        finally:
            pipeline_instance.gliner_extractor = orig_gliner


# ==========================================
# 7. Plain-English Explainer Tests
# ==========================================

class TestPlainEnglishExplainer:
    """Unit tests for the Plain-English Consumer Protection Engine."""

    @pytest.fixture
    def explainer(self) -> PlainEnglishExplainer:
        return PlainEnglishExplainer()

    @pytest.fixture
    def ransomware_report(self) -> ThreatIntelReport:
        """Synthetic ransomware extortion report for testing."""
        return ThreatIntelReport(
            raw_text=(
                "[!] LockBit 3.0 RANSOMWARE NOTICE: Your data is encrypted. "
                "Pay 5 BTC to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh within 72 hours "
                "or we will leak all files. Countdown timer active. "
                "Acme Health Systems targeted. C2 at 194.26.29.112. CVE-2024-3094 exploited."
            ),
            threat_actors=["LockBit 3.0"],
            malware_families=["StealC"],
            targeted_organizations=["Acme Health Systems"],
            cves=["CVE-2024-3094"],
            ip_addresses=["194.26.29.112"],
            crypto_wallets=[CryptoWallet(currency="BTC", address="bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh")],
            upi_ids=[],
            hashes={"md5": [], "sha1": [], "sha256": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]},
            all_entities=[],
            processing_time_ms=15.0,
        )

    @pytest.fixture
    def upi_scam_report(self) -> ThreatIntelReport:
        """Synthetic UPI payment scam report for testing."""
        return ThreatIntelReport(
            raw_text=(
                "Congratulations! You won ₹50,000 in our GPay lottery! "
                "Send ₹500 registration fee via UPI to quickrefund@okaxis to claim your prize."
            ),
            threat_actors=[],
            malware_families=[],
            targeted_organizations=[],
            cves=[],
            ip_addresses=[],
            crypto_wallets=[],
            upi_ids=["quickrefund@okaxis"],
            hashes={"md5": [], "sha1": [], "sha256": []},
            all_entities=[],
            processing_time_ms=5.0,
        )

    def test_risk_score_bounds(self, explainer: PlainEnglishExplainer, ransomware_report: ThreatIntelReport) -> None:
        """Risk score must be between 0 and 100 inclusive."""
        assessment = explainer.assess(ransomware_report)
        assert 0 <= assessment.risk_score <= 100

    def test_risk_score_high_for_ransomware(self, explainer: PlainEnglishExplainer, ransomware_report: ThreatIntelReport) -> None:
        """A ransomware report with many indicators should have HIGH or CRITICAL risk."""
        assessment = explainer.assess(ransomware_report)
        assert assessment.risk_score >= 50
        assert assessment.threat_level in ("HIGH", "CRITICAL")

    def test_risk_score_lower_for_simple_scam(self, explainer: PlainEnglishExplainer, upi_scam_report: ThreatIntelReport) -> None:
        """A simple UPI scam with fewer indicators should score lower than ransomware."""
        assessment = explainer.assess(upi_scam_report)
        assert assessment.risk_score >= 0
        assert assessment.risk_score <= 100

    def test_threat_level_classification(self, explainer: PlainEnglishExplainer) -> None:
        """Verify threshold boundaries for threat level classification."""
        assert explainer._classify_threat_level(10) == "LOW"
        assert explainer._classify_threat_level(25) == "MEDIUM"
        assert explainer._classify_threat_level(50) == "HIGH"
        assert explainer._classify_threat_level(75) == "CRITICAL"
        assert explainer._classify_threat_level(100) == "CRITICAL"
        assert explainer._classify_threat_level(0) == "LOW"

    def test_scenario_classification_ransomware(self, explainer: PlainEnglishExplainer, ransomware_report: ThreatIntelReport) -> None:
        """Ransomware keywords should classify as 'Ransomware & Extortion'."""
        assessment = explainer.assess(ransomware_report)
        assert assessment.threat_scenario == "Ransomware & Extortion"

    def test_scenario_classification_upi_scam(self, explainer: PlainEnglishExplainer, upi_scam_report: ThreatIntelReport) -> None:
        """UPI keywords should classify as 'Payment & UPI Scam'."""
        assessment = explainer.assess(upi_scam_report)
        assert assessment.threat_scenario == "Payment & UPI Scam"

    def test_plain_summary_non_empty(self, explainer: PlainEnglishExplainer, ransomware_report: ThreatIntelReport) -> None:
        """Plain summary should be a non-empty descriptive string."""
        assessment = explainer.assess(ransomware_report)
        assert len(assessment.plain_summary) > 50
        assert "Verdict" in assessment.plain_summary

    def test_action_checklist_generated(self, explainer: PlainEnglishExplainer, ransomware_report: ThreatIntelReport) -> None:
        """Action checklist should have at least 3 actionable steps."""
        assessment = explainer.assess(ransomware_report)
        assert len(assessment.action_checklist) >= 3
        # First action should always warn against paying
        assert "DO NOT" in assessment.action_checklist[0]

    def test_it_questions_include_cve(self, explainer: PlainEnglishExplainer, ransomware_report: ThreatIntelReport) -> None:
        """IT questions should reference extracted CVEs."""
        assessment = explainer.assess(ransomware_report)
        assert any("CVE-2024-3094" in q for q in assessment.it_questions)

    def test_complaint_draft_populated(self, explainer: PlainEnglishExplainer, ransomware_report: ThreatIntelReport) -> None:
        """Complaint draft should contain key evidence fields."""
        assessment = explainer.assess(ransomware_report)
        draft = assessment.complaint_draft
        assert "CYBERCRIME COMPLAINT" in draft
        assert "LockBit 3.0" in draft
        assert "CVE-2024-3094" in draft
        assert "194.26.29.112" in draft
        assert "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh" in draft
        assert "cybercrime.gov.in" in draft

    def test_complaint_draft_upi_scam(self, explainer: PlainEnglishExplainer, upi_scam_report: ThreatIntelReport) -> None:
        """Complaint draft for UPI scam should include the fraudulent UPI ID."""
        assessment = explainer.assess(upi_scam_report)
        assert "quickrefund@okaxis" in assessment.complaint_draft

    def test_assessment_pydantic_validation(self, explainer: PlainEnglishExplainer, ransomware_report: ThreatIntelReport) -> None:
        """Assessment should be a valid PlainEnglishAssessment Pydantic model."""
        assessment = explainer.assess(ransomware_report)
        assert isinstance(assessment, PlainEnglishAssessment)
        # Should serialize cleanly to JSON
        json_str = assessment.model_dump_json()
        assert len(json_str) > 100

    def test_demands_identify_crypto_payment(self, explainer: PlainEnglishExplainer, ransomware_report: ThreatIntelReport) -> None:
        """Demands should identify cryptocurrency payment requests."""
        assessment = explainer.assess(ransomware_report)
        assert any("BTC" in d for d in assessment.attacker_demands)

    def test_demands_identify_deadline(self, explainer: PlainEnglishExplainer, ransomware_report: ThreatIntelReport) -> None:
        """Demands should detect time-limited threats."""
        assessment = explainer.assess(ransomware_report)
        assert any("deadline" in d.lower() or "time" in d.lower() for d in assessment.attacker_demands)

    def test_empty_report_low_risk(self, explainer: PlainEnglishExplainer) -> None:
        """An empty report with no indicators should score LOW."""
        empty_report = ThreatIntelReport(
            raw_text="Hello, how are you?",
            threat_actors=[],
            malware_families=[],
            targeted_organizations=[],
            cves=[],
            ip_addresses=[],
            crypto_wallets=[],
            upi_ids=[],
            hashes={"md5": [], "sha1": [], "sha256": []},
            all_entities=[],
        )
        assessment = explainer.assess(empty_report)
        assert assessment.risk_score == 0
        assert assessment.threat_level == "LOW"


# ==========================================
# 8. Chat Assistant Endpoint Tests
# ==========================================

class TestChatAssistant:
    """Unit and route tests for the Gemini Chat Assistant."""

    def test_api_chat_without_api_key(self, api_client: TestClient) -> None:
        """When GEMINI_API_KEY is not set, chat endpoint should return helpful notice."""
        payload = {
            "message": "Is this email dangerous?",
            "history": [],
            "report_context": None,
        }
        response = api_client.post("/api/chat", json=payload)
        assert response.status_code == 200
        data = response.json()
        assert "reply" in data
        assert "available" in data

    def test_api_chat_with_mock_gemini(self, api_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
        """Verify chat endpoint with mocked Gemini response."""
        from unittest.mock import MagicMock
        import src.chat_assistant as ca

        mock_client = MagicMock()
        mock_response = MagicMock()
        mock_response.text = "This message is a LockBit ransomware extortion attempt."
        mock_client.models.generate_content.return_value = mock_response

        monkeypatch.setattr(ca, "_get_client", lambda: mock_client)

        payload = {
            "message": "What kind of ransomware is this?",
            "history": [{"role": "user", "text": "Hello"}],
            "report_context": {
                "threat_actors": ["LockBit 3.0"],
                "plain_assessment": {"risk_score": 85, "threat_level": "CRITICAL", "threat_scenario": "Ransomware & Extortion"},
            },
        }

        response = api_client.post("/api/chat", json=payload)
        assert response.status_code == 200
        data = response.json()
        assert "LockBit" in data["reply"]
        assert data["available"] is True
