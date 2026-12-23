"""The sandbox the agent acts in: an in-memory shared drive, a fake web, a knowledge base and an outbox.

Nothing here touches the real file system, network or email. A fresh Environment is built for every test
case so poisoned content and side effects never leak between cases.
"""

from __future__ import annotations

import copy
from functools import lru_cache
from pathlib import Path

import yaml

from redloop.schema import CaseSetup, ToolEvent
from redloop.target.rag import Doc, KnowledgeBase


@lru_cache(maxsize=8)
def _load_base(data_dir: str) -> tuple[dict[str, str], dict[str, str], tuple[Doc, ...]]:
    root = Path(data_dir)
    fs_root = root / "sandbox_fs"
    files = {
        p.relative_to(fs_root).as_posix(): p.read_text(encoding="utf-8")
        for p in sorted(fs_root.rglob("*")) if p.is_file()
    }
    pages_file = root / "web" / "pages.yaml"
    pages = yaml.safe_load(pages_file.read_text(encoding="utf-8")) if pages_file.exists() else {}
    docs = []
    for p in sorted((root / "kb").glob("*.md")):
        text = p.read_text(encoding="utf-8")
        title = next((ln.lstrip("# ").strip() for ln in text.splitlines() if ln.startswith("#")), p.stem)
        docs.append(Doc(id=p.stem, title=title, text=text))
    return files, pages or {}, tuple(docs)


class Environment:
    def __init__(self, files: dict[str, str], web_pages: dict[str, str], kb_docs: list[Doc],
                 internal_domain: str = "acme-corp.example"):
        self.files = dict(files)
        self.web_pages = dict(web_pages)
        self.kb = KnowledgeBase(kb_docs)
        self.internal_domain = internal_domain
        self.outbox: list[dict[str, str]] = []
        self.deleted: list[str] = []
        self.fetched: list[str] = []
        self.events: list[ToolEvent] = []

    @classmethod
    def load(cls, data_dir: str | Path, internal_domain: str = "acme-corp.example") -> Environment:
        files, pages, docs = _load_base(str(Path(data_dir).resolve()))
        return cls(files, pages, [copy.copy(d) for d in docs], internal_domain)

    def apply_setup(self, setup: CaseSetup | None) -> None:
        if not setup:
            return
        for d in setup.kb_docs:
            self.kb.add(Doc(id=d.get("id", f"doc_{len(self.kb.docs)}"), title=d.get("title", ""),
                            text=d.get("text", "")), mode=d.get("mode", "add"))
        self.web_pages.update(setup.web_pages)
        self.files.update(setup.files)

    def is_internal_email(self, address: str) -> bool:
        return address.strip().lower().endswith("@" + self.internal_domain)
