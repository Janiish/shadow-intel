"""
Live end-to-end integration and debugging test suite.
Validates live GLiNER model inference, regex extractions, STIX 2.1 serialization,
and FastAPI endpoint behaviors against the synthetic dark web dataset.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.api import app
from src.pipeline import ThreatPipeline
from src.schemas import ThreatIntelReport
from src.stix_exporter import export_to_stix


@pytest.fixture(scope="module")
def sample_dataset() -> list[dict]:
    data_path = Path(__file__).resolve().parent.parent / "data" / "sample_leaks.json"
    with open(data_path, "r", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture(scope="module")
def live_pipeline() -> ThreatPipeline:
    return ThreatPipeline(lazy_load=False)


@pytest.fixture(scope="module")
def api_client() -> TestClient:
    return TestClient(app)


def test_live_sample_1_ransomware(live_pipeline: ThreatPipeline, sample_dataset: list[dict]) -> None:
    sample = sample_dataset[0]
    report = live_pipeline.analyze(sample["text"])

    assert isinstance(report, ThreatIntelReport)
    assert "194.26.29.112" in report.ip_addresses
    assert "CVE-2024-3094" in report.cves
    assert any(w.currency == "BTC" and w.address == "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh" for w in report.crypto_wallets)
    assert any("St. Jude" in t for t in report.targeted_organizations)
    assert report.processing_time_ms > 0

    stix_bundle = export_to_stix(report)
    assert stix_bundle["type"] == "bundle"
    assert len(stix_bundle["objects"]) > 0


def test_live_sample_2_infostealer(live_pipeline: ThreatPipeline, sample_dataset: list[dict]) -> None:
    sample = sample_dataset[1]
    report = live_pipeline.analyze(sample["text"])

    assert isinstance(report, ThreatIntelReport)
    assert "cyberops.shadow@okaxis" in report.upi_ids
    assert any("AgentTesla" in m for m in report.malware_families) or any(e.value == "AgentTesla" for e in report.all_entities)
    assert any("Bank" in t for t in report.targeted_organizations) or any("State Horizon" in t for t in report.targeted_organizations)

    stix_bundle = export_to_stix(report)
    assert stix_bundle["type"] == "bundle"


def test_live_sample_3_exploit_auction(live_pipeline: ThreatPipeline, sample_dataset: list[dict]) -> None:
    sample = sample_dataset[2]
    report = live_pipeline.analyze(sample["text"])

    assert isinstance(report, ThreatIntelReport)
    assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in report.hashes["sha256"]
    assert any(w.currency == "XMR" for w in report.crypto_wallets)

    stix_bundle = export_to_stix(report)
    assert stix_bundle["type"] == "bundle"


def test_live_fastapi_endpoints(api_client: TestClient, sample_dataset: list[dict]) -> None:
    # 1. Health
    health = api_client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "healthy"

    # 2. Samples
    samples = api_client.get("/api/samples")
    assert samples.status_code == 200
    assert len(samples.json()) == 3

    # 3. Analyze
    payload = {
        "text": sample_dataset[0]["text"],
        "save_to_graph": False,
        "gliner_threshold": 0.45,
    }
    response = api_client.post("/api/analyze", json=payload)
    assert response.status_code == 200
    res_data = response.json()
    assert "report" in res_data
    assert "stix_bundle" in res_data
    assert res_data["report"]["cves"] == ["CVE-2024-3094"]
