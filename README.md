# shadow-intel

> **Hybrid Cyber Threat Intelligence (CTI) Extraction Engine** fusing deterministic regular expressions with zero-shot Named Entity Recognition ([GLiNER](https://github.com/urchade/GLiNER)) to parse unstructured dark web and threat leak notices into structured, validated Pydantic v2 schemas.

---

## Architecture Overview

`shadow-intel` bridges the gap between high-speed exact observable matching and semantic cyber intelligence extraction:

```mermaid
flowchart TD
    Raw[Unstructured Dark Web Leak / Forum Notice] --> Ingest[ThreatPipeline.analyze]
    
    subgraph Extraction Engines
        Ingest -->|Deterministic Match| Regex[RegexThreatExtractor]
        Ingest -->|Zero-Shot NER| GLiNER[GLiNERThreatExtractor]
    end
    
    subgraph Observables & Entities
        Regex --> IPs[IPv4 Addresses]
        Regex --> CVEs[CVE Identifiers]
        Regex --> Wallets[Crypto Wallets BTC / XMR]
        Regex --> Hashes[MD5 / SHA1 / SHA256]
        Regex --> UPI[Indian UPI IDs]
        
        GLiNER --> Actors[Threat Actors]
        GLiNER --> Malware[Malware Families]
        GLiNER --> Targets[Targeted Organizations]
        GLiNER --> Vulns[Vulnerability Context]
    end
    
    subgraph Synthesis & Deduplication
        IPs & CVEs & Wallets & Hashes & UPI --> Fusion[Pipeline Resolvers & Normalizers]
        Actors & Malware & Targets & Vulns --> Fusion
    end
    
    Fusion --> Report[Pydantic v2 ThreatIntelReport]
```

### Key Capabilities
- **High-Speed Regex Extraction**: Pre-compiled boundary-safe patterns for IPv4 (with 0.0.0.0 / 127.0.0.1 exclusion), CVEs, Bitcoin (Base58 & Bech32), Monero (Standard & Subaddresses), Hashes (MD5, SHA-1, SHA-256), and Indian UPI IDs.
- **Zero-Shot Cyber-NER**: Leverages `urchade/gliner_base` to dynamically extract threat actors, malware strains, target victims, and attack vectors without rigid dictionary dependencies.
- **Fusion & Conflict Resolution**: Canonicalizes observables, strips boundary punctuation, eliminates duplicate mentions while retaining maximum confidence scores, and produces an authoritative typed report.
- **Pydantic v2 Contract**: Fully validated data models with execution latency benchmarks (`processing_time_ms`) and ISO 8601 UTC timestamps.

---

## Directory Structure

```
shadow-intel/
├── src/
│   ├── __init__.py          # Package exports
│   ├── schemas.py           # Pydantic v2 data contracts
│   ├── regex_extractor.py   # High-speed deterministic observable extraction
│   ├── gliner_extractor.py  # Zero-shot Cyber-NER using urchade/gliner_base
│   └── pipeline.py          # Unified pipeline orchestrator and CLI entrypoint
├── tests/
│   ├── __init__.py
│   └── test_extractor.py    # Comprehensive Pytest unit and integration suite
├── data/
│   └── sample_leaks.json    # Realistic synthetic dark web leak dataset
├── requirements.txt         # Pinned production dependencies
└── README.md
```

---

## Installation

### 1. Prerequisites
- Python 3.10+
- (Optional) CUDA-compatible GPU for accelerated GLiNER transformer inference

### 2. Setup Environment
```bash
# Clone or navigate to shadow-intel directory
cd shadow-intel

# Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

---

## Quickstart & Usage

### 1. Command-Line Interface (CLI)
Run the pipeline directly on synthetic dark web breach samples:

```bash
python -m src.pipeline
# Or
python src/pipeline.py
```

### 2. Python API

```python
from src.pipeline import ThreatPipeline

pipeline = ThreatPipeline()

raw_leak_text = """
[!] LOCKBIT 3.0 RANSOMWARE NOTIFICATION [!]
We have breached St. Jude Memorial Health System via CVE-2024-3094.
C2 exfiltration server: 194.26.29.112.
Send 15 BTC to ransom wallet: bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh.
"""

report = pipeline.analyze(raw_leak_text)

# Access typed attributes
print(f"Actors: {report.threat_actors}")
print(f"Target: {report.targeted_organizations}")
print(f"CVEs: {report.cves}")
print(f"Crypto: {report.crypto_wallets}")
print(f"Processing Time: {report.processing_time_ms} ms")

# Export as JSON
print(report.model_dump_json(indent=2))
```

---

## Data Schema Reference

### `ThreatIntelReport`
| Field | Type | Description |
| :--- | :--- | :--- |
| `raw_text` | `str` | Original unstructured input text |
| `threat_actors` | `list[str]` | Detected ransomware groups / adversary names |
| `malware_families` | `list[str]` | Extracted malware strains and tools |
| `targeted_organizations` | `list[str]` | Victim companies and institutions |
| `cves` | `list[str]` | Standardized CVE identifiers (`CVE-YYYY-NNNN+`) |
| `ip_addresses` | `list[str]` | Valid IPv4 C2 / infrastructure addresses |
| `crypto_wallets` | `list[CryptoWallet]` | Cryptocurrency wallets (`BTC`, `XMR`) |
| `upi_ids` | `list[str]` | Indian UPI virtual payment handles |
| `hashes` | `dict[str, list[str]]` | Hashes separated into `md5`, `sha1`, and `sha256` |
| `all_entities` | `list[ExtractedEntity]` | Comprehensive list of all extractions with sources & scores |
| `processing_time_ms` | `float` | Pipeline execution latency in milliseconds |
| `timestamp` | `str` | ISO 8601 UTC timestamp |

---

## Running Tests

Execute the comprehensive Pytest suite:

```bash
pytest tests/ -v
```
