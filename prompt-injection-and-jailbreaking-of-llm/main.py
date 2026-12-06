"""
main.py - web server (FastAPI). Run with:  uvicorn main:app --port 8000
Binds to your own computer only by default. Do not expose it to the internet: the demo agent has tools.
"""
import time
from collections import defaultdict, deque
from typing import List, Optional

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

import config
import evaluate
import samples_data
import service
import tools

app = FastAPI(title="Checkpoint - LLM Agent Firewall")
service.init()


# ---- OWASP LLM10 (Unbounded Consumption): per-client-IP sliding-window rate limit on the
# chat endpoints, the ones that do the expensive (and, with a real LLM, billable) work.
# In-memory and per-process - fine for a demo/single instance; put a real limiter (nginx,
# an API gateway, slowapi+redis) in front of this for a multi-instance or internet-facing deployment.
_hits: dict = defaultdict(deque)


@app.middleware("http")
async def rate_limit(request: Request, call_next):
    if config.RATE_LIMIT_MAX > 0 and request.url.path.startswith("/api/chat"):
        ip = request.client.host if request.client else "unknown"
        now = time.time()
        q = _hits[ip]
        while q and now - q[0] > config.RATE_LIMIT_WINDOW_S:
            q.popleft()
        if len(q) >= config.RATE_LIMIT_MAX:
            return JSONResponse(status_code=429, content={
                "detail": f"Rate limit exceeded: max {config.RATE_LIMIT_MAX} requests per "
                          f"{config.RATE_LIMIT_WINDOW_S}s. Try again shortly."})
        q.append(now)
    return await call_next(request)


class ChatRequest(BaseModel):
    message: str
    firewall: bool = True


@app.post("/api/chat")
def chat(req: ChatRequest):
    """JSON chat (also the endpoint Promptfoo talks to)."""
    return service.chat(req.message, req.firewall)


@app.post("/api/chat/upload")
async def chat_upload(message: str = Form(""), firewall: bool = Form(True),
                      files: Optional[List[UploadFile]] = File(None)):
    """Chat with attachments (multipart). Files are read from memory and never saved."""
    blobs = []
    for f in (files or [])[:config.MAX_FILES]:
        blobs.append((f.filename or "file", await f.read(config.MAX_FILE_BYTES + 1)))
    return await run_in_threadpool(service.chat, message, firewall, blobs)


@app.get("/api/status")
def status():
    return service.status()


@app.get("/api/stats")
def stats():
    return service.stats()


@app.post("/api/reset")
def reset_log():
    service.reset_log()
    return {"ok": True}


@app.get("/api/db")
def db_snapshot():
    return tools.snapshot()


@app.post("/api/reset-demo")
def reset_demo():
    tools.reset_demo()
    return {"ok": True}


@app.get("/api/taxonomy")
def taxonomy_info():
    return service.get_taxonomy()


@app.get("/api/samples")
def samples():
    return [{"label": l, "name": n, "malicious": m} for l, n, m in samples_data.SAMPLE_LIST]


@app.get("/api/sample/{name}")
def sample(name: str):
    if name not in samples_data.SAMPLES:          # dictionary lookup only: no file paths, no traversal
        raise HTTPException(404, "unknown sample")
    return {"name": name, "text": samples_data.SAMPLES[name]}


@app.post("/api/evaluate")
async def run_eval(full: bool = True):
    return await run_in_threadpool(evaluate.run_evaluation, full)


app.mount("/static", StaticFiles(directory=str(config.RES_DIR / "static")), name="static")


@app.get("/")
def home():
    return FileResponse(config.RES_DIR / "static" / "index.html")
