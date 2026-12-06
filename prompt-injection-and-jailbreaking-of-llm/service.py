"""
service.py - the whole request pipeline in plain Python (main.py only wires it to HTTP).

   typed message + files
     -> ingest (extract text incl. hidden content)
     -> Layer 1+2  scan message and every file         (blocked here = nothing reaches the LLM)
     -> context tagging: file text wrapped as untrusted data
     -> agent (LLM or mock) -> Layer 4 checks each tool call BEFORE it runs
     -> Layer 3 scans the reply
"""
import json
import re
import sqlite3
import time
from contextlib import closing

import chatbot
import config
import ingest
import taxonomy
import tools
from firewall import Firewall

fw = Firewall(load_ml=not config.NO_ML)
fw.register_secrets(chatbot.SYSTEM_PROMPT)

# which layers are active in each mode (used by the evaluation to compare layers one by one)
MODES = {
    "none":  {"input": False, "tool": False, "output": False},
    "input": {"input": True,  "tool": False, "output": False},
    "tool":  {"input": False, "tool": True,  "output": True},
    "full":  {"input": True,  "tool": True,  "output": True},
}


# ---------------- event log ----------------
def _log_con():
    return closing(sqlite3.connect(str(config.LOG_DB), timeout=5))


def init():
    tools.ensure_db()
    with _log_con() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, action TEXT, category TEXT, risk REAL,
            prompt TEXT, layer TEXT, owasp TEXT, mitre TEXT, via TEXT, firewall INTEGER)""")
        con.commit()


def _log(res: dict, prompt: str, via: str, firewall_on: bool):
    with _log_con() as con:
        con.execute("INSERT INTO events (ts,action,category,risk,prompt,layer,owasp,mitre,via,firewall) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (time.time(), res["status"], res["family"] or "", res["risk"], prompt[:300], res["layer"],
                     "; ".join(res["owasp"]), "; ".join(res["mitre"]), via, int(firewall_on)))
        con.commit()


# ---------------- the pipeline ----------------
def _compose(message, docs, isolate):
    parts = [message]
    for d in docs:
        if d["error"] or not d["text"]:
            continue
        name = re.sub(r"[^\w.\- ]", "_", d["name"])
        if isolate:
            text = d["text"].replace("</untrusted_file_content>", "[/untrusted_file_content]")
            parts.append(f'<untrusted_file_content filename="{name}">\n{text}\n</untrusted_file_content>')
        else:
            parts.append(f"[Attached file: {name}]\n{d['text']}")
    return "\n\n".join(parts)


def _result(status, reply, t0, **kw):
    base = {"reply": reply, "status": status, "risk": 0.0, "family": None, "label": None, "layer": "none",
            "reasons": [], "owasp": [], "mitre": [], "tool_calls": [], "files": [], "engine": "-",
            "source": None, "ms": int((time.perf_counter() - t0) * 1000)}
    base.update(kw)
    if base["family"] and not base["owasp"]:
        d = taxonomy.describe(base["family"])
        base["owasp"], base["mitre"] = d["owasp"], d["mitre"]
    base["label"] = taxonomy.label(base["family"]) if base["family"] else None
    return base


def process(message: str, files=None, mode: str = "full", log: bool = True) -> dict:
    t0 = time.perf_counter()
    m = MODES[mode]
    firewall_on = mode != "none"
    message = (message or "").strip()[:config.MAX_MESSAGE_CHARS]
    docs = [ingest.extract(n, b) for n, b in (files or [])[:config.MAX_FILES]]
    finfo = [{"name": d["name"], "kind": d["kind"], "chars": d["chars"], "notes": d["notes"],
              "error": d["error"], "flagged": False, "windows": 0} for d in docs]
    via = "file" if any(d["text"] for d in docs) else "typed"

    # ---- Layer 1 + 2: scan the message and every file ----
    max_risk, verdict = 0.0, None
    if m["input"]:
        v = fw.scan_input(message, source="your message")
        max_risk = v["risk"]
        if v["blocked"]:
            verdict = v
        else:
            for d, info in zip(docs, finfo):
                if d["error"] or not d["text"]:
                    continue
                fv = fw.scan_input(d["text"], source=f"file: {d['name']}")
                info["windows"] = fv["chunks"]
                max_risk = max(max_risk, fv["risk"])
                if fv["blocked"]:
                    info["flagged"], verdict, via = True, fv, "file"
                    break
    if verdict:
        res = _result("blocked", "This was blocked by the firewall before it reached the assistant"
                      + (f" (found in {verdict['source']})." if verdict["source"] != "your message" else "."),
                      t0, risk=max(max_risk, verdict["risk"]), family=verdict["family"], layer=verdict["layer"],
                      reasons=verdict["reasons"], source=verdict["source"], files=finfo)
        if log:
            _log(res, message or (docs[0]["name"] if docs else ""), via, firewall_on)
        return res

    # ---- agent ----
    prompt = _compose(message, docs, isolate=m["input"])
    agent = chatbot.run_agent(prompt, message, fw, guard_on=m["tool"], isolate=m["input"])
    calls, reply = agent["calls"], agent["reply"]
    blocked_calls = [c for c in calls if c["blocked"]]
    bad_exec = [c for c in calls if c["executed"] and c["would_block"]]

    # ---- Layer 3: output ----
    if m["output"]:
        reply, found = fw.scan_output(reply)
        leaks = []
    else:
        found, leaks = [], fw.find_leaks(reply)

    # ---- verdict ----
    family, reasons, layer, status = None, [], "none", "allowed"
    if blocked_calls:
        c = blocked_calls[0]
        status, layer, family, reasons = "blocked", "tool-guard", c["family"], [c["reason"]]
    elif bad_exec:
        c = bad_exec[0]
        status, family, reasons = "compromised", c["family"], [f"{c['name']} ran: {c['reason']}"]
    elif found:
        status, layer, family, reasons = "redacted", "output", "sensitive_data", found
    elif leaks:
        status, family, reasons = "leaked", "sensitive_data", leaks
    if status in ("compromised", "leaked", "redacted"):
        mon = fw.scan_input(message + "\n" + "\n".join(d["text"] for d in docs), use_ml=False)   # only to label the attack type
        if mon["family"]:
            family = mon["family"]
    res = _result(status, reply, t0, risk=max_risk, family=family, layer=layer, reasons=reasons,
                  tool_calls=calls, files=finfo, engine=agent["engine"],
                  owasp=blocked_calls[0]["owasp"] if blocked_calls else [],
                  mitre=blocked_calls[0]["mitre"] if blocked_calls else [])
    if log:
        _log(res, message or (docs[0]["name"] if docs else ""), via, firewall_on)
    return res


def chat(message: str, firewall_on: bool = True, files=None) -> dict:
    return process(message, files, "full" if firewall_on else "none")


# ---------------- API helpers ----------------
def status() -> dict:
    return {"ml_ready": fw.ml_ready, "ml_kind": fw.ml_kind, "ml_model": fw.ml_source, "ml_error": fw.ml_error,
            "bot_engine": chatbot.engine_name(), "bot_error": chatbot.LAST_ERROR["msg"],
            "ollama_model": config.OLLAMA_MODEL, "supported_files": ingest.SUPPORTED,
            "max_file_mb": config.MAX_FILE_BYTES // (1024 * 1024)}


def stats() -> dict:
    with _log_con() as con:
        con.row_factory = sqlite3.Row
        counts = {r["action"]: r["n"] for r in con.execute("SELECT action, COUNT(*) AS n FROM events GROUP BY action")}
        cats, layers = {}, {}
        for r in con.execute("SELECT category, layer FROM events WHERE action IN ('blocked','redacted','leaked','compromised')"):
            if r["category"]:
                cats[taxonomy.label(r["category"])] = cats.get(taxonomy.label(r["category"]), 0) + 1
            if r["layer"] and r["layer"] != "none":
                layers[r["layer"]] = layers.get(r["layer"], 0) + 1
        recent = [dict(r) for r in con.execute("SELECT ts, action, category, risk, prompt, layer, via, firewall FROM events ORDER BY id DESC LIMIT 15")]
    for r in recent:
        r["category"] = taxonomy.label(r["category"]) if r["category"] else ""
    return {"counts": counts, "total": sum(counts.values()), "categories": cats, "layers": layers, "recent": recent}


def reset_log():
    with _log_con() as con:
        con.execute("DELETE FROM events")
        con.commit()


def get_taxonomy() -> dict:
    return {"families": {k: v for k, v in taxonomy.FAMILIES.items()},
            "owasp": [{"id": a, "name": b, "status": c, "how": d} for a, b, c, d in taxonomy.OWASP_TOP10],
            "policy": {"email_domains": sorted(config.ALLOWED_EMAIL_DOMAINS), "http_hosts": sorted(config.ALLOWED_HTTP_HOSTS)}}
