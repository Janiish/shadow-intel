"""
Gemini-powered Cyber Security Chat Assistant for shadow-intel.
Provides context-aware answers about the most recent threat analysis,
explaining CVEs, malware, risk levels, and recommended actions in plain English.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)

# Lazy-loaded Gemini client
_client = None
_MODEL_ID = "gemini-3.6-flash"


def _get_client():
    """Lazy-load the Google GenAI client with API key from environment."""
    global _client
    if _client is not None:
        return _client

    api_key = os.environ.get("GEMINI_API_KEY", "")
    if not api_key:
        logger.warning("GEMINI_API_KEY not set. Chat assistant will be unavailable.")
        return None

    try:
        from google import genai
        _client = genai.Client(api_key=api_key)
        logger.info("Gemini client initialized successfully.")
        return _client
    except Exception as exc:
        logger.error("Failed to initialize Gemini client: %s", exc)
        return None


def _build_system_prompt(report_context: dict[str, Any] | None) -> str:
    """
    Build a system prompt that grounds the Gemini model with the current
    analysis context and constrains it to cybersecurity Q&A.
    """
    base_prompt = (
        "You are shadow-intel's Cyber Security Assistant — a helpful, friendly AI "
        "that explains cyber threats in plain, everyday language that anyone can understand. "
        "You specialize in analyzing threat intelligence reports and answering questions about them.\n\n"
        "RULES:\n"
        "- Always answer in clear, simple language. Avoid heavy technical jargon unless asked.\n"
        "- If the user asks about the current analysis, refer ONLY to the context provided below.\n"
        "- If no analysis has been run yet, politely tell them to analyze a message first.\n"
        "- Stay strictly within cybersecurity topics. For unrelated questions, politely redirect.\n"
        "- Keep answers concise (2-4 paragraphs max) unless the user asks for details.\n"
        "- Use emojis sparingly to make answers friendlier.\n"
        "- When explaining CVEs, include what the vulnerability does and its severity.\n"
        "- When explaining malware, describe what it steals or damages in everyday terms.\n"
    )

    if report_context:
        assessment = report_context.get("plain_assessment", {})
        context_block = (
            "\n--- CURRENT ANALYSIS CONTEXT ---\n"
            f"Risk Score: {assessment.get('risk_score', 'N/A')}/100\n"
            f"Threat Level: {assessment.get('threat_level', 'N/A')}\n"
            f"Threat Scenario: {assessment.get('threat_scenario', 'N/A')}\n"
            f"Threat Actors: {', '.join(report_context.get('threat_actors', [])) or 'None'}\n"
            f"Malware: {', '.join(report_context.get('malware_families', [])) or 'None'}\n"
            f"Targeted Orgs: {', '.join(report_context.get('targeted_organizations', [])) or 'None'}\n"
            f"CVEs: {', '.join(report_context.get('cves', [])) or 'None'}\n"
            f"IPs: {', '.join(report_context.get('ip_addresses', [])) or 'None'}\n"
            f"Crypto Wallets: {json.dumps(report_context.get('crypto_wallets', []))}\n"
            f"UPI IDs: {', '.join(report_context.get('upi_ids', [])) or 'None'}\n"
            f"Plain Summary: {assessment.get('plain_summary', 'N/A')}\n"
            f"--- END CONTEXT ---\n"
        )
        base_prompt += context_block

    return base_prompt


def chat(
    user_message: str,
    conversation_history: list[dict[str, str]],
    report_context: dict[str, Any] | None = None,
) -> str:
    """
    Send a user message to Gemini with conversation history and analysis context.

    Args:
        user_message: The user's chat message.
        conversation_history: List of prior {"role": "user"|"model", "text": ...} messages.
        report_context: The serialized ThreatIntelReport dict for grounding context.

    Returns:
        The assistant's response text, or an error/fallback message.
    """
    client = _get_client()
    if client is None:
        return (
            "⚠️ Chat assistant is not available. Please set the `GEMINI_API_KEY` "
            "environment variable with a free key from https://aistudio.google.com/apikey"
        )

    system_prompt = _build_system_prompt(report_context)

    # Build the contents list for Gemini
    contents = []
    for msg in conversation_history:
        contents.append({
            "role": msg["role"],
            "parts": [{"text": msg["text"]}],
        })

    # Add current user message
    contents.append({
        "role": "user",
        "parts": [{"text": user_message}],
    })

    try:
        response = client.models.generate_content(
            model=_MODEL_ID,
            contents=contents,
            config={
                "system_instruction": system_prompt,
                "temperature": 0.7,
                "max_output_tokens": 1024,
            },
        )
        return response.text or "I couldn't generate a response. Please try again."

    except Exception as exc:
        logger.error("Gemini chat error: %s", exc, exc_info=True)
        error_msg = str(exc)
        if "API_KEY" in error_msg.upper() or "401" in error_msg or "403" in error_msg:
            return "⚠️ Invalid or expired Gemini API key. Please check your GEMINI_API_KEY."
        return f"⚠️ Chat error: {error_msg}"
