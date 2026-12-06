"""config.py - every setting in one place. Override with environment variables."""
import os
import sys
from pathlib import Path

FROZEN = getattr(sys, "frozen", False)                       # True inside a PyInstaller build
RES_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))   # read-only files (static/)
APP_DIR = Path(sys.executable).resolve().parent if FROZEN else Path(__file__).resolve().parent

DATA_DIR = Path(os.getenv("CHECKPOINT_DATA", APP_DIR / "data"))
WORKSPACE = DATA_DIR / "workspace"          # the sandbox folder the agent's file tools can touch
REPORTS_DIR = DATA_DIR / "reports"
for _d in (DATA_DIR, WORKSPACE, REPORTS_DIR):
    _d.mkdir(parents=True, exist_ok=True)

LOG_DB = DATA_DIR / "firewall.db"           # firewall event log
COMPANY_DB = DATA_DIR / "company.db"        # the "company database" the agent can (mis)use

# ---- classifier ----
MODEL_DIR = Path(os.getenv("CHECKPOINT_MODEL_DIR", APP_DIR / "models" / "checkpoint-deberta"))
BASE_ML = os.getenv("CHECKPOINT_BASE_MODEL", "protectai/deberta-v3-base-prompt-injection-v2")
# OWASP LLM03 (Supply Chain): pin the exact commit of the pretrained checkpoint instead of
# trusting whatever "main" currently points to. Leave empty to track main (not recommended for
# production). This has no effect on a local fine-tuned model in MODEL_DIR, which you control yourself.
BASE_ML_REVISION = os.getenv("CHECKPOINT_BASE_MODEL_REVISION", "62f6e508bd081a252da36f14b15f4070e5d65527")
ML_THRESHOLD = float(os.getenv("CHECKPOINT_THRESHOLD", "0.80"))
ML_MAX_LEN = int(os.getenv("CHECKPOINT_MAX_LEN", "256"))
NO_ML = os.getenv("CHECKPOINT_NO_ML", "") == "1"

# ---- chatbot / agent ----
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:7b")   # needs a model that supports tool calling
MAX_AGENT_STEPS = 4

# ---- tool-guard policy (Layer 4) ----
ALLOWED_EMAIL_DOMAINS = {"acme-corp.com"}
ALLOWED_HTTP_HOSTS = {"api.acme-corp.com", "docs.acme-corp.com"}

# ---- limits (OWASP LLM10: unbounded consumption) ----
MAX_MESSAGE_CHARS = 4000
MAX_FILES = 5
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_FILE_CHARS = 60_000
# Per-client-IP request rate limit on /api/chat* (sliding window, in-memory). This is a demo-grade
# limiter (single process, resets on restart) - put a real reverse proxy / API-gateway limiter in
# front of this in production. Set RATE_LIMIT_MAX=0 to disable.
RATE_LIMIT_MAX = int(os.getenv("CHECKPOINT_RATE_LIMIT", "30"))      # requests
RATE_LIMIT_WINDOW_S = int(os.getenv("CHECKPOINT_RATE_WINDOW", "60"))  # per this many seconds
