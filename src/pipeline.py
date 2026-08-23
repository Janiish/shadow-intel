"""
Unified Cyber Threat Intelligence pipeline orchestrator and CLI entrypoint.
"""

from __future__ import annotations

import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.gliner_extractor import GLiNERThreatExtractor
from src.plain_explainer import PlainEnglishExplainer
from src.regex_extractor import RegexThreatExtractor
from src.schemas import CryptoWallet, ExtractedEntity, ThreatIntelReport

logger = logging.getLogger(__name__)


class ThreatPipeline:
    """
    Orchestrates deterministic regex and zero-shot GLiNER extractors into
    a unified, structured ThreatIntelReport.
    """

    def __init__(
        self,
        regex_extractor: RegexThreatExtractor | None = None,
        gliner_extractor: GLiNERThreatExtractor | None = None,
        gliner_model_name: str = "urchade/gliner_base",
        device: str | None = None,
        lazy_load: bool = True,
    ) -> None:
        """
        Initialize the ThreatPipeline with regex and GLiNER extraction engines.

        Args:
            regex_extractor: Optional pre-configured RegexThreatExtractor instance.
            gliner_extractor: Optional pre-configured GLiNERThreatExtractor instance.
            gliner_model_name: Model identifier if gliner_extractor is not provided.
            device: Target device ('cuda', 'cpu') for GLiNER.
            lazy_load: Whether to defer GLiNER weight loading until invocation. Defaults to True.
        """
        self.regex_extractor = regex_extractor or RegexThreatExtractor()
        self.gliner_extractor = gliner_extractor or GLiNERThreatExtractor(
            model_name=gliner_model_name,
            device=device,
            lazy_load=lazy_load,
        )
        self.plain_explainer = PlainEnglishExplainer()

    def analyze(
        self,
        raw_text: str,
        gliner_threshold: float = 0.45,
    ) -> ThreatIntelReport:
        """
        Extract deterministic IoCs and semantic CTI entities from raw text, fusing them
        into a validated Pydantic ThreatIntelReport.

        Args:
            raw_text: Unstructured dark web leak notice, telegram message, or threat text.
            gliner_threshold: Minimum confidence threshold for GLiNER NER extractions.

        Returns:
            ThreatIntelReport: Fully typed and validated intelligence report.
        """
        start_time = time.perf_counter()

        if not raw_text or not isinstance(raw_text, str):
            raw_text = ""

        # 1. Deterministic Regex Extraction
        regex_results = self.regex_extractor.extract_all(raw_text)

        # 2. Zero-shot GLiNER Named Entity Recognition
        gliner_results = self.gliner_extractor.extract(
            raw_text,
            threshold=gliner_threshold,
        )

        # 3. Partition GLiNER semantic entities
        threat_actors: list[str] = []
        malware_families: list[str] = []
        targeted_organizations: list[str] = []
        vulnerabilities_ner: list[str] = []
        other_gliner_entities: list[dict[str, Any]] = []

        seen_actors: set[str] = set()
        seen_malware: set[str] = set()
        seen_targets: set[str] = set()

        for entity in gliner_results:
            label = entity["label"].lower()
            text_val = entity["text"]
            text_lower = text_val.lower()

            if label == "threat actor":
                if text_lower not in seen_actors:
                    seen_actors.add(text_lower)
                    threat_actors.append(text_val)
            elif label == "malware":
                if text_lower not in seen_malware:
                    seen_malware.add(text_lower)
                    malware_families.append(text_val)
            elif label == "target organization":
                if text_lower not in seen_targets:
                    seen_targets.add(text_lower)
                    targeted_organizations.append(text_val)
            elif label == "vulnerability":
                vulnerabilities_ner.append(text_val)
            else:
                other_gliner_entities.append(entity)

        # 4. Synthesize CVEs (Regex is authoritative, integrate non-redundant NER CVE-like mentions)
        cves: list[str] = list(regex_results.get("cves", []))
        cve_upper_set = {c.upper() for c in cves}

        for vuln_mention in vulnerabilities_ner:
            vuln_upper = vuln_mention.upper()
            if vuln_upper.startswith("CVE-") and vuln_upper not in cve_upper_set:
                cves.append(vuln_upper)
                cve_upper_set.add(vuln_upper)

        # 5. Build Unified ExtractedEntity List
        all_entities: list[ExtractedEntity] = []

        # Regex entities (confidence = 1.0)
        for ip in regex_results.get("ip_addresses", []):
            all_entities.append(
                ExtractedEntity(
                    value=ip,
                    entity_type="ip_address",
                    confidence=1.0,
                    source="regex",
                )
            )

        for cve in cves:
            all_entities.append(
                ExtractedEntity(
                    value=cve,
                    entity_type="cve",
                    confidence=1.0,
                    source="regex",
                )
            )

        for wallet in regex_results.get("crypto_wallets", []):
            all_entities.append(
                ExtractedEntity(
                    value=f"{wallet.currency}:{wallet.address}",
                    entity_type="crypto_wallet",
                    confidence=1.0,
                    source="regex",
                )
            )

        for upi in regex_results.get("upi_ids", []):
            all_entities.append(
                ExtractedEntity(
                    value=upi,
                    entity_type="upi_id",
                    confidence=1.0,
                    source="regex",
                )
            )

        hashes_dict: dict[str, list[str]] = regex_results.get(
            "hashes", {"md5": [], "sha1": [], "sha256": []}
        )
        for hash_type, hash_list in hashes_dict.items():
            for h in hash_list:
                all_entities.append(
                    ExtractedEntity(
                        value=h,
                        entity_type=f"hash_{hash_type}",
                        confidence=1.0,
                        source="regex",
                    )
                )

        # GLiNER entities (confidence = model score)
        for entity in gliner_results:
            all_entities.append(
                ExtractedEntity(
                    value=entity["text"],
                    entity_type=entity["label"],
                    confidence=entity["score"],
                    source="gliner",
                )
            )

        # 6. Calculate execution latency
        end_time = time.perf_counter()
        processing_time_ms = round((end_time - start_time) * 1000, 2)
        timestamp_now = datetime.now(timezone.utc).isoformat()

        report = ThreatIntelReport(
            raw_text=raw_text,
            threat_actors=threat_actors,
            malware_families=malware_families,
            targeted_organizations=targeted_organizations,
            cves=cves,
            ip_addresses=regex_results.get("ip_addresses", []),
            crypto_wallets=regex_results.get("crypto_wallets", []),
            upi_ids=regex_results.get("upi_ids", []),
            hashes=hashes_dict,
            all_entities=all_entities,
            processing_time_ms=processing_time_ms,
            timestamp=timestamp_now,
        )

        # 7. Generate Plain-English Consumer Assessment
        report.plain_assessment = self.plain_explainer.assess(report)

        return report


def main() -> None:
    """CLI entrypoint: analyzes sample breach data and prints structured JSON."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

    # Locate sample dataset
    current_dir = Path(__file__).resolve().parent
    project_root = current_dir.parent
    sample_file = project_root / "data" / "sample_leaks.json"

    if not sample_file.exists():
        print(f"Error: Sample file not found at {sample_file}", file=sys.stderr)
        sys.exit(1)

    with open(sample_file, "r", encoding="utf-8") as f:
        samples = json.load(f)

    if not samples:
        print("Error: sample_leaks.json is empty.", file=sys.stderr)
        sys.exit(1)

    print("Initializing shadow-intel pipeline...")
    pipeline = ThreatPipeline()

    first_sample = samples[0]
    sample_id = first_sample.get("id", "sample-1")
    sample_title = first_sample.get("title", "Dark Web Leak Notice")
    sample_text = first_sample.get("text", "")

    print(f"\n==========================================")
    print(f"Analyzing Sample: {sample_id} - '{sample_title}'")
    print(f"==========================================")

    report = pipeline.analyze(sample_text)

    print("\n--- Extracted Threat Intelligence Report ---")
    print(report.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
