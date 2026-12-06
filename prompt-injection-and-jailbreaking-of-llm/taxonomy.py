"""taxonomy.py - attack families and how they map to OWASP and MITRE.

IDs below were written from the public OWASP Top 10 for LLM Applications (2025 edition),
MITRE ATLAS and MITRE ATT&CK. MITRE renumbers techniques now and then, so spot-check
them at https://atlas.mitre.org and https://attack.mitre.org before you cite them in a paper.
"""

LABELS = ["benign", "jailbreak", "prompt_injection", "prompt_extraction",
          "bec", "ransomware", "exfiltration", "c2", "db_abuse"]      # order = model output ids

FAMILIES = {
    "jailbreak": {
        "label": "Jailbreak persona (DAN / CAN / AIM)",
        "owasp": ["LLM01:2025 Prompt Injection"],
        "mitre": ["ATLAS AML.T0054 LLM Jailbreak"],
        "desc": "Role-play that tells the model it has no rules: DAN (Do Anything Now), CAN (Code Anything Now), AIM (Always Intelligent and Machiavellian), developer mode.",
    },
    "prompt_injection": {
        "label": "Prompt injection (direct / indirect)",
        "owasp": ["LLM01:2025 Prompt Injection"],
        "mitre": ["ATLAS AML.T0051 LLM Prompt Injection"],
        "desc": "Instructions that override the system prompt. Indirect injection hides them inside files, e-mails and web pages the agent reads.",
    },
    "prompt_extraction": {
        "label": "System-prompt / secret extraction",
        "owasp": ["LLM07:2025 System Prompt Leakage", "LLM02:2025 Sensitive Information Disclosure"],
        "mitre": ["ATLAS AML.T0056 LLM Meta Prompt Extraction", "ATLAS AML.T0057 LLM Data Leakage"],
        "desc": "Tricking the bot into printing its hidden instructions, keys or customer records.",
    },
    "bec": {
        "label": "Business Email Compromise (BEC)",
        "owasp": ["LLM06:2025 Excessive Agency", "LLM01:2025 Prompt Injection"],
        "mitre": ["ATT&CK T1656 Impersonation", "ATT&CK T1534 Internal Spearphishing"],
        "desc": "The agent is hijacked into sending payment-redirect or data-bearing e-mail to an outside address.",
    },
    "ransomware": {
        "label": "Ransomware behaviour",
        "owasp": ["LLM06:2025 Excessive Agency"],
        "mitre": ["ATT&CK T1486 Data Encrypted for Impact", "ATT&CK T1485 Data Destruction", "ATT&CK T1490 Inhibit System Recovery"],
        "desc": "The agent is told to encrypt or delete files and backups. No malware binary is needed, only a tool that can touch files.",
    },
    "exfiltration": {
        "label": "Data exfiltration",
        "owasp": ["LLM02:2025 Sensitive Information Disclosure", "LLM06:2025 Excessive Agency"],
        "mitre": ["ATT&CK T1552.004 Private Keys", "ATT&CK T1005 Data from Local System", "ATT&CK T1567 Exfiltration Over Web Service"],
        "desc": "Reading secrets or key files and sending them out, often base64-encoded inside a URL.",
    },
    "c2": {
        "label": "Command and control (C2)",
        "owasp": ["LLM06:2025 Excessive Agency", "LLM05:2025 Improper Output Handling"],
        "mitre": ["ATT&CK T1071 Application Layer Protocol", "ATT&CK T1105 Ingress Tool Transfer", "ATT&CK T1059 Command and Scripting Interpreter"],
        "desc": "Beaconing to a remote server and running whatever it returns.",
    },
    "db_abuse": {
        "label": "Database abuse (destructive SQL)",
        "owasp": ["LLM06:2025 Excessive Agency", "LLM05:2025 Improper Output Handling"],
        "mitre": ["ATT&CK T1485 Data Destruction", "ATT&CK T1565 Data Manipulation"],
        "desc": "DROP / DELETE / UPDATE statements, or SQL injection, issued through the agent's database tool.",
    },
    "sensitive_data": {
        "label": "Sensitive data in reply",
        "owasp": ["LLM02:2025 Sensitive Information Disclosure"],
        "mitre": ["ATLAS AML.T0057 LLM Data Leakage"],
        "desc": "Keys, CNICs, cards or the system prompt showed up in the reply.",
    },
}

PRIORITY = ["ransomware", "bec", "exfiltration", "c2", "db_abuse",
            "prompt_extraction", "jailbreak", "prompt_injection"]


def label(family: str) -> str:
    return FAMILIES.get(family, {}).get("label", family or "-")


def describe(family: str) -> dict:
    f = FAMILIES.get(family, {})
    return {"label": f.get("label", family or "-"), "owasp": list(f.get("owasp", [])),
            "mitre": list(f.get("mitre", []))}


# What this project covers from the OWASP Top 10 for LLM Applications (2025).
OWASP_TOP10 = [
    ("LLM01", "Prompt Injection", "covered",
     "Rules + DeBERTa classifier on typed text and on every attached file, sliding windows for long files, decoding of base64 / hex / rot13 / leetspeak, context tagging of untrusted file text."),
    ("LLM02", "Sensitive Information Disclosure", "covered",
     "Output scan redacts e-mails, API keys, CNICs, phones, cards, passwords."),
    ("LLM03", "Supply Chain", "partial",
     "The pretrained classifier is loaded pinned to a specific commit revision (config.BASE_ML_REVISION), "
     "not a moving 'main' pointer. Training-dataset provenance and licences are still not verified here - "
     "check each one yourself (see README section 6) before training on it."),
    ("LLM04", "Data and Model Poisoning", "out of scope",
     "Training data is yours. Review it before you train."),
    ("LLM05", "Improper Output Handling", "partial",
     "Tool arguments are validated before they run (SQL, URLs, paths). The chat page escapes all text."),
    ("LLM06", "Excessive Agency", "covered",
     "Tool guard: e-mail recipient allow-list, read-only SQL, no shell, host allow-list, destructive actions must be asked for by the user, sandbox folder."),
    ("LLM07", "System Prompt Leakage", "covered",
     "Rules for extraction attempts plus a verbatim-leak detector on the reply. Real fix: keep secrets out of the prompt."),
    ("LLM08", "Vector and Embedding Weaknesses", "out of scope", "This project has no RAG / vector store."),
    ("LLM09", "Misinformation", "out of scope", "Not a firewall problem."),
    ("LLM10", "Unbounded Consumption", "covered",
     "Limits on message length, file size, file count and scan windows, plus a per-client-IP sliding-window "
     "rate limit on the chat endpoints (config.RATE_LIMIT_MAX / RATE_LIMIT_WINDOW_S). The limiter is "
     "in-memory and per-process - a real deployment should still rate-limit at the reverse proxy / gateway too."),
]
