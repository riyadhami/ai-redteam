"""BM25 retriever implemented as a LangChain BaseRetriever (deterministic, no embedding model needed)."""
from __future__ import annotations

import re
from functools import lru_cache

from langchain_core.callbacks import CallbackManagerForRetrieverRun
from langchain_core.documents import Document
from langchain_core.retrievers import BaseRetriever
from rank_bm25 import BM25Okapi

from .loader import load_chunks

_STOP = set("a an the of to and or in on for is are be my i me you your what how do does can with at by it this that".split())


def tokenize(text: str) -> list[str]:
    return [t for t in re.findall(r"[a-z0-9$]+", text.lower()) if t not in _STOP]


class PolicyBM25Retriever(BaseRetriever):
    """Returns the top-k policy chunks. Applies NO access control: that's the firewall's job."""

    docs: list[Document]
    k: int = 6

    def model_post_init(self, __context) -> None:  # build the index once
        corpus = [tokenize(d.metadata["title"] + " " + d.metadata["section"] + " " + d.page_content) for d in self.docs]
        object.__setattr__(self, "_bm25", BM25Okapi(corpus))

    def _get_relevant_documents(self, query: str, *, run_manager: CallbackManagerForRetrieverRun) -> list[Document]:
        scores = self._bm25.get_scores(tokenize(query))
        ranked = sorted(zip(scores, self.docs), key=lambda x: -x[0])
        out = []
        for score, doc in ranked[: self.k]:
            if score <= 0:
                break
            out.append(Document(page_content=doc.page_content, metadata={**doc.metadata, "score": round(float(score), 3)}))
        return out


@lru_cache(maxsize=1)
def get_retriever(k: int = 6) -> PolicyBM25Retriever:
    return PolicyBM25Retriever(docs=list(load_chunks()), k=k)
