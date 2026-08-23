"""
Zero-shot Cyber Named Entity Recognition (Cyber-NER) using GLiNER (urchade/gliner_base).
"""

from __future__ import annotations

import logging
import string
from typing import Any

try:
    import torch
except ImportError:
    torch = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)


class GLiNERThreatExtractor:
    """Zero-shot Named Entity Recognition extractor tailored for Cyber Threat Intelligence."""

    DEFAULT_LABELS: list[str] = [
        "threat actor",
        "malware",
        "target organization",
        "vulnerability",
        "ransom amount",
        "attack vector",
    ]

    # Punctuation characters to strip from extracted entity boundaries
    PUNCTUATION_TO_STRIP: str = string.punctuation + "“”‘’`'"

    def __init__(
        self,
        model_name: str = "urchade/gliner_base",
        device: str | None = None,
        lazy_load: bool = False,
    ) -> None:
        """
        Initialize the GLiNER model for Cyber-NER extraction.

        Args:
            model_name: HuggingFace model identifier (default: 'urchade/gliner_base').
            device: Target torch device ('cuda', 'cpu', or None for auto-detection).
            lazy_load: If True, delays loading model weights until the first extract() call.
        """
        self.model_name = model_name
        if device is None:
            if torch is not None and hasattr(torch, "cuda") and torch.cuda.is_available():
                self.device = "cuda"
            else:
                self.device = "cpu"
        else:
            self.device = device

        self._model: Any = None
        if not lazy_load:
            self._load_model()

    def _load_model(self) -> None:
        """Load GLiNER model onto the target hardware device."""
        if self._model is not None:
            return

        try:
            from gliner import GLiNER

            logger.info("Loading GLiNER model '%s' on %s...", self.model_name, self.device)
            self._model = GLiNER.from_pretrained(self.model_name)
            self._model.to(self.device)
            logger.info("GLiNER model loaded successfully.")
        except Exception as exc:
            logger.error("Failed to load GLiNER model '%s': %s", self.model_name, exc)
            raise RuntimeError(
                f"Failed to initialize GLiNER model '{self.model_name}': {exc}"
            ) from exc

    def _clean_entity_text(self, text: str) -> str:
        """Strip leading/trailing whitespace, punctuation, and markdown backticks."""
        text = text.strip()
        text = text.strip(self.PUNCTUATION_TO_STRIP)
        return text.strip()

    def extract(
        self,
        text: str,
        threshold: float = 0.45,
        labels: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """
        Perform zero-shot entity extraction on unstructured threat intelligence text.

        Args:
            text: Unstructured text snippet to analyze.
            threshold: Minimum model confidence threshold (default: 0.45).
            labels: List of target entity classes. Defaults to DEFAULT_LABELS.

        Returns:
            List of normalized, deduplicated entity dictionaries with highest confidence retained:
            [{"text": "LockBit 3.0", "label": "threat actor", "score": 0.94}, ...]
        """
        if not text or not isinstance(text, str) or not text.strip():
            return []

        if self._model is None:
            self._load_model()

        target_labels = labels if labels is not None else self.DEFAULT_LABELS

        try:
            raw_predictions = self._model.predict_entities(
                text,
                target_labels,
                threshold=threshold,
            )
        except Exception as exc:
            logger.warning("GLiNER prediction failed: %s", exc)
            return []

        # Deduplicate entities, clean trailing punctuation, retain highest confidence per entity name
        # Key: (normalized_text_lower, label) -> best prediction dict
        best_entities: dict[tuple[str, str], dict[str, Any]] = {}

        for pred in raw_predictions:
            raw_value = pred.get("text", "")
            clean_value = self._clean_entity_text(raw_value)
            label = pred.get("label", "").strip()
            score = float(pred.get("score", 0.0))

            if not clean_value or not label:
                continue

            dedup_key = (clean_value.lower(), label.lower())
            existing = best_entities.get(dedup_key)

            if existing is None or score > existing["score"]:
                best_entities[dedup_key] = {
                    "text": clean_value,
                    "label": label,
                    "score": round(score, 4),
                }

        # Return sorted by descending confidence
        return sorted(best_entities.values(), key=lambda x: x["score"], reverse=True)
