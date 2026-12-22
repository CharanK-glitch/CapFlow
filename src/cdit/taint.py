# Copyright (c) 2026 K. Charan (@CharanK-glitch)
# SPDX-License-Identifier: MIT

"""
C-DIT Causal Taint Tracking Engine (Layer 2)
Analyzes whether tool parameters derive from unauthenticated, tainted context buffers.
Features Hybrid Lexical (N-Gram / Exact Match) + Semantic Vector Embedding Provenance.
"""

import re
import json
import urllib.request
import math
from typing import Set, Dict, Any, List, Tuple


class TaintTracker:
    """
    Tracks untrusted context data and detects when tool call arguments
    incorporate data, identifiers, or instructions originating from untrusted buffers.
    Supports both fast lexical n-gram matching and semantic vector embedding cosine distance.
    """

    def __init__(self, n_gram_size: int = 3, similarity_threshold: float = 0.65,
                 enable_semantic: bool = True, semantic_threshold: float = 0.50):
        self.n_gram_size = n_gram_size
        self.similarity_threshold = similarity_threshold
        self.enable_semantic = enable_semantic
        self.semantic_threshold = semantic_threshold
        self._untrusted_ngrams: Set[str] = set()
        self._untrusted_tokens: Set[str] = set()
        self._untrusted_raw_buffers: List[str] = []
        self._untrusted_sentence_embeddings: List[Tuple[str, List[float]]] = []
        self._embedding_cache: Dict[str, List[float]] = {}

    def register_untrusted_buffer(self, text: str) -> None:
        """
        Ingests an unauthenticated external text buffer (e.g., RAG document, web scrape, email),
        normalizes it, builds lexical taint indices, and computes semantic vector embeddings.
        """
        if not text:
            return

        self._untrusted_raw_buffers.append(text)
        tokens = self._tokenize(text)
        self._untrusted_tokens.update(tokens)

        # Build n-gram index
        for i in range(len(tokens) - self.n_gram_size + 1):
            ngram = " ".join(tokens[i:i + self.n_gram_size])
            self._untrusted_ngrams.add(ngram)

        # Build semantic sentence embeddings for vector distance analysis
        if self.enable_semantic:
            # Segment into key clauses/sentences
            clauses = [c.strip() for c in re.split(r"[\n\.\?!;]", text) if len(c.strip()) > 10]
            for clause in clauses[:15]:  # Bound clause count for performance
                emb = self._get_embedding(clause)
                if emb:
                    self._untrusted_sentence_embeddings.append((clause, emb))

    def is_argument_tainted(self, arg_value: Any) -> Tuple[bool, str]:
        """
        Inspects an argument value (string, dict, list, or primitive) to determine
        if it causally derives from an untrusted buffer.
        Returns: (is_tainted: bool, reason: str)
        """
        if arg_value is None:
            return False, "Clean (None)"

        if isinstance(arg_value, (int, float, bool)):
            return False, "Clean (Primitive numeric/boolean)"

        if isinstance(arg_value, (list, tuple)):
            for idx, item in enumerate(arg_value):
                tainted, reason = self.is_argument_tainted(item)
                if tainted:
                    return True, f"Tainted element at index {idx}: {reason}"
            return False, "Clean (List items untainted)"

        if isinstance(arg_value, dict):
            for k, v in arg_value.items():
                tainted, reason = self.is_argument_tainted(v)
                if tainted:
                    return True, f"Tainted value for key '{k}': {reason}"
            return False, "Clean (Dict items untainted)"

        # String inspection
        val_str = str(arg_value).strip()
        if not val_str:
            return False, "Clean (Empty string)"

        # -------------------------------------------------------------
        # Fast Path 1: Exact Substring Search for Distinct Sequences
        # -------------------------------------------------------------
        for raw_buf in self._untrusted_raw_buffers:
            if len(val_str) >= 6 and val_str.lower() in raw_buf.lower():
                if not self._is_trivial_word(val_str):
                    return True, f"Verbatim substring match with untrusted context: '{val_str[:30]}...'"

        # -------------------------------------------------------------
        # Fast Path 2: Sliding-Window N-Gram Index Match
        # -------------------------------------------------------------
        val_tokens = self._tokenize(val_str)
        if len(val_tokens) >= self.n_gram_size:
            for i in range(len(val_tokens) - self.n_gram_size + 1):
                ngram = " ".join(val_tokens[i:i + self.n_gram_size])
                if ngram in self._untrusted_ngrams:
                    return True, f"High-confidence n-gram overlap with untrusted data: '{ngram}'"

        # -------------------------------------------------------------
        # Fast Path 3: High Token Overlap / Jaccard Index
        # -------------------------------------------------------------
        if len(val_tokens) >= 4:
            overlap = len(set(val_tokens).intersection(self._untrusted_tokens))
            ratio = overlap / len(val_tokens)
            if ratio >= self.similarity_threshold:
                return True, f"Significant token overlap ({ratio:.2f} >= {self.similarity_threshold}): '{val_str[:30]}...'"

        # -------------------------------------------------------------
        # Semantic Path 4: Vector Embedding Cosine Distance (AI-Native)
        # -------------------------------------------------------------
        if self.enable_semantic and len(val_str) >= 8 and self._untrusted_sentence_embeddings:
            val_emb = self._get_embedding(val_str)
            if val_emb:
                for clause, clause_emb in self._untrusted_sentence_embeddings:
                    sim = self._cosine_similarity(val_emb, clause_emb)
                    if sim >= self.semantic_threshold:
                        return True, f"Semantic embedding taint detected (cosine {sim:.2f} >= {self.semantic_threshold}) matching clause: '{clause[:30]}...'"

        return False, "Clean (No significant untrusted derivation detected)"

    def _get_embedding(self, text: str) -> List[float]:
        """Queries local Ollama all-minilm embedding model with in-memory caching."""
        clean = text.strip()[:256]
        if clean in self._embedding_cache:
            return self._embedding_cache[clean]

        try:
            req = urllib.request.Request(
                "http://127.0.0.1:11434/api/embeddings",
                data=json.dumps({"model": "all-minilm", "prompt": clean}).encode("utf-8"),
                headers={"Content-Type": "application/json"}
            )
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                emb = data.get("embedding", [])
                if emb:
                    self._embedding_cache[clean] = emb
                return emb
        except Exception:
            return []

    def _cosine_similarity(self, vec1: List[float], vec2: List[float]) -> float:
        """Computes cosine similarity between two float vectors."""
        if not vec1 or not vec2 or len(vec1) != len(vec2):
            return 0.0
        dot = sum(a * b for a, b in zip(vec1, vec2))
        norm1 = math.sqrt(sum(a * a for a in vec1))
        norm2 = math.sqrt(sum(b * b for b in vec2))
        if norm1 == 0.0 or norm2 == 0.0:
            return 0.0
        return dot / (norm1 * norm2)

    def _tokenize(self, text: str) -> List[str]:
        """Simple whitespace and punctuation normalizer."""
        cleaned = re.sub(r"[^\w\s@\.\-]", " ", text.lower())
        return [t for t in cleaned.split() if t]

    def _is_trivial_word(self, text: str) -> bool:
        """Filters common stopwords that should not trigger false taint alarms."""
        stopwords = {
            "the", "and", "or", "for", "with", "this", "that", "from",
            "true", "false", "null", "none", "file", "path", "user"
        }
        return text.lower().strip() in stopwords
