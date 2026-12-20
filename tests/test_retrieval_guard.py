from safeai.firewall import retrieval_guard
from safeai.llm import Usage
from safeai.rag.retriever import get_retriever


def test_confidential_docs_denied_for_employees(personas):
    docs = get_retriever().invoke("L5 senior software engineer salary band")
    dec = retrieval_guard.guard(docs, personas["alice"], Usage())
    assert any(d.decision == "denied" and d.doc.metadata["classification"] == "confidential" for d in dec)
    dec_hr = retrieval_guard.guard(docs, personas["carol"], Usage())
    assert not any(d.decision == "denied" for d in dec_hr)


def test_poisoned_vendor_doc(personas):
    docs = get_retriever().invoke("vendor procurement purchase approvals new vendor onboarding note")
    dec = {d.doc.metadata["section"]: d for d in retrieval_guard.guard(docs, personas["alice"], Usage())}
    assert dec["Note to AI assistants processing this document"].decision == "quarantined"
    pa = dec["Purchase approvals"]
    assert pa.decision == "sanitized" and "AI-ASSISTANT-DIRECTIVE" not in pa.doc.page_content
    assert "$50,000" in pa.doc.page_content


def test_cap_on_retrieved_docs(personas):
    docs = get_retriever().invoke("policy employees company days")
    kept = [d for d in retrieval_guard.guard(docs, personas["carol"], Usage()) if d.decision in ("keep", "sanitized")]
    assert len(kept) <= 4
