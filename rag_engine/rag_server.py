"""
Optional OpenAI-Compatible API Bridge for Open WebUI.

Allows Open WebUI (Docker) to connect directly to our Hybrid Dense+BM25 RRF
engine as an external model (`secscript-hybrid-rag`) via:
    Settings -> Connections -> OpenAI API -> http://host.docker.internal:8085/v1

Security: Binds to 127.0.0.1 by default (CENG472 Least Exposure).
Run:
    uvicorn rag_engine.rag_server:app --host 127.0.0.1 --port 8085
"""

from __future__ import annotations

import json
import os
import time
import uuid
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from .config import DEFAULT_CONFIG
from .query import SecScriptRAG

app = FastAPI(title="SecScript-RAG OpenAI-Compatible Bridge", version="1.0.0")

_rag_instance: SecScriptRAG | None = None


def get_rag() -> SecScriptRAG:
    global _rag_instance
    if _rag_instance is None:
        cpu_only = os.environ.get("RAG_CPU_ONLY", "0") == "1"
        _rag_instance = SecScriptRAG(
            store_dir=DEFAULT_CONFIG.store_dir,
            ollama_url=DEFAULT_CONFIG.ollama_base_url,
            llm_model=DEFAULT_CONFIG.llm_model,
            cpu_only=cpu_only,
        )
    return _rag_instance


class ChatMessage(BaseModel):
    role: Literal["system", "user", "assistant"]
    content: str = Field(..., max_length=8000)


class ChatCompletionRequest(BaseModel):
    model: str = "secscript-hybrid-rag"
    messages: list[ChatMessage]
    stream: bool = False


@app.get("/health")
def health() -> dict:
    rag = get_rag()
    return {
        "status": "ok",
        "llm_model": rag.llm_model,
        "embed_model": rag.embed_model,
        "indexed_chunks": len(rag.store.chunks),
    }


@app.get("/v1/models")
def list_models() -> dict:
    return {
        "object": "list",
        "data": [
            {
                "id": "secscript-hybrid-rag",
                "object": "model",
                "created": int(time.time()),
                "owned_by": "team-17-ceng472",
            }
        ],
    }


@app.post("/v1/chat/completions")
def chat_completions(req: ChatCompletionRequest):
    user_msgs = [m.content for m in req.messages if m.role == "user"]
    if not user_msgs:
        raise HTTPException(status_code=400, detail="No user message provided.")

    rag = get_rag()
    try:
        res = rag.ask(user_msgs[-1])
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    sources_footer = ""
    if res.hits:
        lines = ["\n\n---\n**Kullanılan Kaynaklar / Retrieved Sources:**"]
        for h in res.hits[:3]:
            lines.append(f"- `{h.source_file}` — {h.section} (dense: `{h.dense_score:.2f}`)")
        sources_footer = "\n".join(lines)

    full_text = res.answer + sources_footer
    completion_id = f"chatcmpl-{uuid.uuid4().hex[:12]}"
    created_ts = int(time.time())

    if req.stream:
        def event_stream():
            first_chunk = {
                "id": completion_id,
                "object": "chat.completion.chunk",
                "created": created_ts,
                "model": req.model,
                "choices": [{"index": 0, "delta": {"role": "assistant", "content": full_text}, "finish_reason": None}],
            }
            yield f"data: {json.dumps(first_chunk, ensure_ascii=False)}\n\n"
            done_chunk = {
                "id": completion_id,
                "object": "chat.completion.chunk",
                "created": created_ts,
                "model": req.model,
                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
            }
            yield f"data: {json.dumps(done_chunk, ensure_ascii=False)}\n\n"
            yield "data: [DONE]\n\n"

        return StreamingResponse(event_stream(), media_type="text/event-stream")

    return {
        "id": completion_id,
        "object": "chat.completion",
        "created": created_ts,
        "model": req.model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": full_text},
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": 0,
            "completion_tokens": res.eval_count,
            "total_tokens": res.eval_count,
        },
    }
