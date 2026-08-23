"""
FastAPI REST API endpoints and web interface for shadow-intel CTI extraction engine.
Provides REST routes and visual web UI for analyzing unstructured threat text,
retrieving STIX 2.1 bundles, and querying synthetic sample leak datasets.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any
from dotenv import load_dotenv

load_dotenv()

from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from src.graph_writer import Neo4jThreatWriter
from src.pipeline import ThreatPipeline
from src.schemas import ThreatIntelReport
from src.stix_exporter import export_to_stix

logger = logging.getLogger(__name__)

# Paths
BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

# Initialize FastAPI application
app = FastAPI(
    title="shadow-intel API & Cockpit",
    description="Hybrid Cyber Threat Intelligence Extraction & Graph Ingestion Engine",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

# Enable CORS for local dashboards and web clients
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount static files for UI
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# Global singleton pipeline and graph writer instances
pipeline_instance = ThreatPipeline(lazy_load=True)
graph_writer_instance = Neo4jThreatWriter()


# --- Request and Response Models ---

class AnalyzeRequest(BaseModel):
    """Payload for threat analysis requests."""
    text: str = Field(..., min_length=1, description="Raw unstructured breach text to analyze")
    save_to_graph: bool = Field(
        default=False, description="Whether to persist extracted entities to Neo4j graph"
    )
    gliner_threshold: float = Field(
        default=0.45, ge=0.0, le=1.0, description="Minimum GLiNER NER confidence threshold"
    )


class AnalyzeResponse(BaseModel):
    """Unified response containing Pydantic report, STIX 2.1 bundle, and persistence status."""
    report: ThreatIntelReport = Field(..., description="Extracted threat intelligence report")
    stix_bundle: dict[str, Any] = Field(..., description="Serialized STIX 2.1 JSON Bundle")
    graph_saved: bool = Field(
        default=False, description="Indicates if graph persistence was performed successfully"
    )


class HealthResponse(BaseModel):
    """API health status and subsystem availability."""
    status: str = Field(default="healthy")
    model_loaded: bool = Field(..., description="Whether GLiNER model is currently resident in memory")
    neo4j_connected: bool = Field(..., description="Whether active Neo4j connection is verified")
    version: str = Field(default="1.0.0")


# --- REST & UI Routes ---

@app.get("/", include_in_schema=False)
def serve_ui() -> FileResponse:
    """Serve the interactive CTI Operations Cockpit UI."""
    index_file = STATIC_DIR / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="UI index file not found.")
    return FileResponse(str(index_file))


@app.get("/api/health", response_model=HealthResponse, tags=["System"])
def get_health() -> HealthResponse:
    """Check API health, transformer model status, and Neo4j connectivity."""
    is_model_loaded = (
        pipeline_instance.gliner_extractor._model is not None
    )
    return HealthResponse(
        status="healthy",
        model_loaded=is_model_loaded,
        neo4j_connected=graph_writer_instance.is_connected,
        version="1.0.0",
    )


@app.post("/api/analyze", response_model=AnalyzeResponse, tags=["Analysis"])
def analyze_threat_text(payload: AnalyzeRequest) -> AnalyzeResponse:
    """
    Extract deterministic IoCs and zero-shot CTI entities from raw breach text.
    Returns structured Pydantic report and STIX 2.1 bundle, with optional Neo4j ingestion.
    """
    try:
        # Run hybrid analysis pipeline
        report = pipeline_instance.analyze(
            raw_text=payload.text,
            gliner_threshold=payload.gliner_threshold,
        )

        # Generate STIX 2.1 Bundle
        stix_bundle = export_to_stix(report)

        # Ingest into Neo4j graph if requested
        graph_saved = False
        if payload.save_to_graph:
            graph_saved = graph_writer_instance.insert_threat_report(report)

        return AnalyzeResponse(
            report=report,
            stix_bundle=stix_bundle,
            graph_saved=graph_saved,
        )
    except Exception as exc:
        logger.error("Analysis failed: %s", exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Analysis pipeline error: {str(exc)}",
        ) from exc


@app.get("/api/samples", tags=["Datasets"])
def get_sample_leaks() -> list[dict[str, Any]]:
    """Retrieve pre-packaged synthetic dark web breach samples for testing and evaluation."""
    data_path = BASE_DIR / "data" / "sample_leaks.json"
    if not data_path.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Sample leaks dataset not found.",
        )

    try:
        with open(data_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to load sample dataset: {str(exc)}",
        ) from exc


# --- Chat Assistant Models & Endpoint ---

class ChatMessage(BaseModel):
    """A single chat message with role and text."""
    role: str = Field(..., description="Message role: 'user' or 'model'")
    text: str = Field(..., description="Message text content")


class ChatRequest(BaseModel):
    """Payload for chat assistant requests."""
    message: str = Field(..., min_length=1, description="User's chat message")
    history: list[ChatMessage] = Field(
        default_factory=list, description="Prior conversation history"
    )
    report_context: dict[str, Any] | None = Field(
        default=None, description="Serialized ThreatIntelReport for grounding context"
    )


class ChatResponse(BaseModel):
    """Chat assistant response."""
    reply: str = Field(..., description="Assistant's response text")
    available: bool = Field(
        default=True, description="Whether the chat service is configured and available"
    )


@app.post("/api/chat", response_model=ChatResponse, tags=["Chat"])
def chat_with_assistant(payload: ChatRequest) -> ChatResponse:
    """
    Send a message to the Gemini-powered Cyber Security Assistant.
    Optionally includes analysis context for grounded, contextual answers.
    """
    from src.chat_assistant import chat

    history = [{"role": m.role, "text": m.text} for m in payload.history]

    reply = chat(
        user_message=payload.message,
        conversation_history=history,
        report_context=payload.report_context,
    )

    is_available = "not available" not in reply.lower() and "GEMINI_API_KEY" not in reply
    return ChatResponse(reply=reply, available=is_available)

