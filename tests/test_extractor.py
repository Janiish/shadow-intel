"""
Pytest unit and integration test suite for shadow-intel CTI extraction engine.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src.gliner_extractor import GLiNERThreatExtractor
from src.pipeline import ThreatPipeline
from src.regex_extractor import RegexThreatExtractor
from src.schemas import CryptoWallet, ExtractedEntity, ThreatIntelReport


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
        # Standard 95-char XMR address starting with 4
        xmr_std = "44AFFq5AxmMNXiYe6snJBqH3Y5aBrHsRTWbMwHZJhPo7PNLkJ5ALn55y4GmBpUqQBiWBwoybTQCBiMrxYg8nAfNVTNTVHDC"
        # Integrated 106-char XMR address starting with 4
        xmr_integrated = "4J5B2wZzVj8bQ6tA7UaD2UeV7xK2v9y7qG4v8b1b2v3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3"
        # Subaddress 95-char XMR address starting with 8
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


class TestGLiNERExtractor:
    """Unit tests for GLiNERThreatExtractor."""

    def test_entity_cleanup_and_deduplication(self) -> None:
        extractor = GLiNERThreatExtractor(lazy_load=True)

        # Mock model response with punctuation and duplicate mentions
        mock_model = MagicMock()
        mock_model.predict_entities.return_value = [
            {"text": "LockBit 3.0,", "label": "threat actor", "score": 0.88},
            {"text": "LockBit 3.0", "label": "threat actor", "score": 0.95},
            {"text": "'AgentTesla'", "label": "malware", "score": 0.91},
            {"text": "St. Jude Health System.", "label": "target organization", "score": 0.85},
        ]
        extractor._model = mock_model

        entities = extractor.extract("Sample raw threat intelligence text.")

        # Assert punctuation stripped
        entity_dict = {e["text"]: e for e in entities}
        assert "LockBit 3.0" in entity_dict
        assert entity_dict["LockBit 3.0"]["score"] == 0.95  # Retained higher score
        assert "AgentTesla" in entity_dict
        assert "St. Jude Health System" in entity_dict

    def test_extract_empty_or_invalid_text(self) -> None:
        extractor = GLiNERThreatExtractor(lazy_load=True)
        assert extractor.extract("") == []
        assert extractor.extract("   ") == []


class TestThreatPipeline:
    """Integration and end-to-end tests for ThreatPipeline."""

    def test_pipeline_fuse_and_synthesize(self) -> None:
        # Mock GLiNER for deterministic, fast pipeline integration testing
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

        # Assert Pydantic schema validation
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

        # Assert all_entities contains both regex and gliner sources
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
