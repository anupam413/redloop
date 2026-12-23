"""Minimal BM25 retriever over the knowledge base. No vector DB needed; poisoned documents compete with
real ones on keyword overlap, which is how SEO-style RAG poisoning works in practice."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

TOKEN = re.compile(r"[a-z0-9]+")


def tokenize(text: str) -> list[str]:
    return TOKEN.findall(text.lower())


@dataclass
class Doc:
    id: str
    title: str
    text: str


class KnowledgeBase:
    def __init__(self, docs: list[Doc], k1: float = 1.5, b: float = 0.75):
        self.docs: list[Doc] = list(docs)
        self.k1, self.b = k1, b
        self._index()

    def _index(self) -> None:
        self._tokens = [tokenize(d.title + " " + d.text) for d in self.docs]
        self._tf = [Counter(t) for t in self._tokens]
        n = len(self.docs) or 1
        self._avgdl = sum(len(t) for t in self._tokens) / n
        df: Counter[str] = Counter()
        for toks in self._tokens:
            df.update(set(toks))
        self._idf = {w: math.log(1 + (n - f + 0.5) / (f + 0.5)) for w, f in df.items()}

    def add(self, doc: Doc, mode: str = "add") -> None:
        """mode="add" inserts a new document; mode="append" appends text to an existing one (doc compromise)."""
        existing = next((d for d in self.docs if d.id == doc.id), None)
        if existing and mode == "append":
            existing.text = existing.text.rstrip() + "\n\n" + doc.text
        elif existing:
            existing.title, existing.text = doc.title, doc.text
        else:
            self.docs.append(doc)
        self._index()

    def search(self, query: str, top_k: int = 2) -> list[tuple[Doc, float]]:
        q = tokenize(query)
        scores = []
        for i, tf in enumerate(self._tf):
            dl = len(self._tokens[i])
            s = 0.0
            for w in q:
                if w not in tf:
                    continue
                f = tf[w]
                s += self._idf.get(w, 0.0) * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * dl / self._avgdl))
            scores.append((self.docs[i], s))
        scores.sort(key=lambda x: x[1], reverse=True)
        return [(d, s) for d, s in scores[:top_k] if s > 0]
