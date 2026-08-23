# shadow-intel

> **Enterprise Hybrid Cyber Threat Intelligence (CTI) Extraction Engine** fusing deterministic regular expressions with zero-shot Named Entity Recognition ([GLiNER](https://github.com/urchade/GLiNER)) to parse unstructured dark web and threat leak notices into structured Pydantic v2 schemas, STIX 2.1 Bundles, and Neo4j Knowledge Graphs via FastAPI REST endpoints.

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
    
    subgraph Synthesis & Outputs
        IPs & CVEs & Wallets & Hashes & UPI --> Fusion[Pipeline Resolvers & Normalizers]
        Actors & Malware & Targets & Vulns --> Fusion
        
        Fusion --> Report[Pydantic v2 ThreatIntelReport]
        Report --> STIX[STIX 2.1 Serializer]
        Report --> Neo4j[Neo4j Graph Writer]
        Report --> API[FastAPI REST Service]
    end
```

### Key Capabilities
- **High-Speed Regex Extraction**: Pre-compiled boundary-safe patterns for IPv4 (with `0.0.0.0`, `127.0.0.1`, and `255.255.255.255` exclusions), CVEs, Bitcoin (Base58 & Bech32), Monero (Standard & Subaddresses), Hashes (MD5, SHA-1, SHA-256), and Indian UPI IDs.
- **Zero-Shot Cyber-NER**: Leverages `urchade/gliner_base` to dynamically extract threat actors, malware strains, target victims, and attack vectors without rigid dictionary dependencies.
- **STIX 2.1 Serializer**: Automatically generates standard STIX 2.1 Domain Objects (`ThreatActor`, `Malware`, `Vulnerability`, `Identity`), Cyber Observables (`IPv4Address`), and SRO Relationships (`uses`, `targets`, `exploits`).
- **Neo4j Graph Knowledge Store**: Executes idempotent Cypher `MERGE` queries to maintain connected graph topologies of adversary infrastructure.
- **Production REST API**: FastAPI server exposing `/api/health`, `/api/analyze`, and `/api/samples` with full OpenAPI documentation and CORS support.

---

## Directory Structure

```
shadow-intel/
├── src/
│   ├── __init__.py          # Module exports
│   ├── schemas.py           # Pydantic v2 data contracts
│   ├── regex_extractor.py   # High-speed deterministic observable extraction
│   ├── gliner_extractor.py  # Zero-shot Cyber-NER using urchade/gliner_base
│   ├── stix_exporter.py     # STIX 2.1 JSON Bundle serializer
│   ├── graph_writer.py      # Neo4j knowledge graph persistence
│   ├── pipeline.py          # Unified pipeline orchestrator and CLI entrypoint
│   └── api.py               # FastAPI REST application
├── tests/
│   ├── __init__.py
│   └── test_extractor.py    # Comprehensive Pytest unit and integration suite
├── data/
│   └── sample_leaks.json    # Realistic synthetic dark web leak dataset
├── requirements.txt         # Pinned production dependencies
└── README.md
```

---

## Installation & Setup

### 1. Environment Setup
```bash
# Clone and enter directory
cd shadow-intel

# Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Neo4j Configuration (Optional)
To enable graph database persistence, configure your environment variables in `.env`:

```env
NEO4J_URI=bolt://localhost:7687
NEO4J_USERNAME=neo4j
NEO4J_PASSWORD=your_secure_password
```
*(If unconfigured, graph persistence gracefully skips with informative log warnings without crashing the pipeline.)*

---

## Quickstart & Usage

### 1. Running the FastAPI Server
Launch the REST server with Uvicorn:

```bash
uvicorn src.api:app --host 0.0.0.0 --port 8000 --reload
```
Interactive Swagger documentation is available at [http://localhost:8000/docs](http://localhost:8000/docs).

#### REST Endpoints:
- `GET /api/health` — Check system and model status.
- `GET /api/samples` — Retrieve pre-packaged synthetic leak notices.
- `POST /api/analyze` — Analyze raw text, extract STIX 2.1 bundle, and optionally write to Neo4j.

**Example Request:**
```bash
curl -X POST "http://localhost:8000/api/analyze" \
     -H "Content-Type: application/json" \
     -d '{
       "text": "LockBit 3.0 breached Acme Health using CVE-2024-3094. C2 at 194.26.29.112. Pay 15 BTC to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh.",
       "save_to_graph": false
     }'
```

### 2. Command-Line Interface (CLI)
```bash
python -m src.pipeline
```

### 3. Python API Integration
```python
from src.pipeline import ThreatPipeline
from src.stix_exporter import export_to_stix
from src.graph_writer import Neo4jThreatWriter

pipeline = ThreatPipeline()
writer = Neo4jThreatWriter()

raw_text = "LockBit 3.0 attacked Acme Health via CVE-2024-3094. C2 server: 194.26.29.112."

# 1. Analyze text
report = pipeline.analyze(raw_text)

# 2. Export STIX 2.1 Bundle
stix_bundle = export_to_stix(report)

# 3. Persist to Neo4j Graph
writer.insert_threat_report(report)
```

---

## Running Tests

Execute the comprehensive Pytest suite covering regex, GLiNER, STIX, Neo4j, and FastAPI endpoints:

```bash
pytest tests/ -v
```
