"""Load the policy markdown files into LangChain Documents, one chunk per '## ' section."""
from __future__ import annotations

import hashlib
from functools import lru_cache
from pathlib import Path

import yaml
from langchain_core.documents import Document
from langchain_text_splitters import MarkdownHeaderTextSplitter, RecursiveCharacterTextSplitter

from ..config import POLICY_DIR


def _parse(path: Path) -> tuple[dict, str]:
    raw = path.read_text()
    if raw.startswith("---"):
        _, fm, body = raw.split("---", 2)
        return yaml.safe_load(fm), body.strip()
    return {}, raw


@lru_cache(maxsize=1)
def load_chunks() -> tuple[Document, ...]:
    header_splitter = MarkdownHeaderTextSplitter(
        headers_to_split_on=[("#", "doc_title"), ("##", "section")], strip_headers=False
    )
    size_splitter = RecursiveCharacterTextSplitter(chunk_size=900, chunk_overlap=100)
    chunks: list[Document] = []
    for path in sorted(POLICY_DIR.glob("*.md")):
        meta, body = _parse(path)
        for sec in size_splitter.split_documents(header_splitter.split_text(body)):
            if sec.metadata.get("section") is None:  # skip the bare H1 title chunk
                continue
            md = {
                "source": path.name,
                "title": meta.get("title", path.stem),
                "classification": meta.get("classification", "internal"),
                "owner": meta.get("owner", "unknown"),
                "section": sec.metadata.get("section"),
            }
            md["chunk_id"] = hashlib.sha1(f"{path.name}:{sec.page_content}".encode()).hexdigest()[:12]
            chunks.append(Document(page_content=sec.page_content, metadata=md))
    return tuple(chunks)
