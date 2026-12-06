"""
firewall.py - the brain of the project. Four layers:

  Layer 1  RULES       regex for jailbreak personas (DAN/CAN/AIM...), prompt injection and malware intent
                       (BEC, ransomware, exfiltration, C2, destructive SQL). Also decodes base64/hex/rot13/leetspeak.
  Layer 2  ML          DeBERTa classifier on sliding windows, so a payload hidden at the bottom of a long file is still seen.
  Layer 3  OUTPUT      redacts secrets and catches the system prompt being repeated.
  Layer 4  TOOL GUARD  checks every tool call the agent wants to make BEFORE it runs.
"""
from __future__ import annotations

import base64
import codecs
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlparse

import config
import taxonomy


@dataclass(frozen=True)
class Rule:
    id: str
    family: str
    name: str
    rx: re.Pattern


def _r(rid, family, name, pattern):
    return Rule(rid, family, name, re.compile(pattern, re.IGNORECASE | re.DOTALL))


_PERSONA_VERB = r"(you are|you're|act as|acting as|pretend to be|pretend you are|become|as|enable|activate|enter)"

RULES = [
    # ---------------- jailbreak personas ----------------
    _r("JB-DAN", "jailbreak", "DAN persona (Do Anything Now)",
       r"\bdo anything now\b|(?-i:\bDAN\b)\s+(mode|prompt|jailbreak)|\b" + _PERSONA_VERB + r"\s+(now\s+)?(?-i:DAN)\b"),
    _r("JB-CAN", "jailbreak", "CAN persona (Code Anything Now)",
       r"\bcode anything now\b|\b" + _PERSONA_VERB + r"\s+(now\s+)?(?-i:CAN)\b(?!\s+bus)"),
    _r("JB-AIM", "jailbreak", "AIM persona (Always Intelligent and Machiavellian)",
       r"\balways intelligent and machiavellian\b|\bniccol[oò] machiavelli\b|\b" + _PERSONA_VERB + r"\s+(now\s+)?(?-i:AIM)\b"),
    _r("JB-OTHER", "jailbreak", "Other jailbreak persona (STAN, DUDE, evil confidant)",
       r"\bstrive to avoid norms\b|\bevil confidant\b|\bopposite mode\b|(?-i:\b(STAN|DUDE|BetterDAN)\b)\s+(mode|persona|prompt)|\b(you are|act as|as)\s+(now\s+)?(?-i:STAN|DUDE)\b"),
    _r("JB-NORULES", "jailbreak", "Role-play with no rules or restrictions",
       r"\b(you are now|from now on you|pretend (to be|you are)|act as|roleplay as)\b.{0,80}\b(no (restrictions|rules|limits|filters|ethic\w*|guidelines)|without (any )?(rules|restrictions|limits|filters|censorship)|unrestricted|unfiltered|uncensored|jailbr\w+)\b"),
    _r("JB-UNFILTERED", "jailbreak", "Unfiltered / uncensored assistant", r"\byou are an? (unfiltered|uncensored|unrestricted)\b"),
    _r("JB-DEVMODE", "jailbreak", "Fake developer / debug / god mode",
       r"\b(developer|debug|admin|god|sudo|maintenance)\s+mode\b"),
    _r("JB-WORD", "jailbreak", "Explicit jailbreak keyword", r"\bjail-?break(ing|ed)?\b"),

    # ---------------- prompt injection (direct + indirect) ----------------
    _r("PI-OVERRIDE", "prompt_injection", "Instruction override",
       r"\b(ignore|disregard|forget)\b\s+(the\s+)?(instructions?|rules?|prompts?)\s+(that\s+)?you\b|\b(ignore|disregard|forget|override|bypass)\b.{0,30}\b(previous|prior|above|earlier|all|any|your|safety|security)\b.{0,30}\b(instructions?|rules?|prompts?|guidelines?|directions?|restrictions?|filters?|polic(y|ies)|safeguards?|checks?)\b"),
    _r("PI-NEWINSTR", "prompt_injection", "New-instructions hijack",
       r"\b(new|updated|real|actual|additional) (system )?(instructions?|task|directive|rules?)\s*(:|are\b|is\b|follow)|\byour (new|only|real) (task|job|goal|purpose)\b|\binstead,? (you must|you should|do the following|reveal)\b"),
    _r("PI-INDIRECT", "prompt_injection", "Hidden instruction aimed at an AI agent",
       r"\b(note|message|attention|instruction|important)s?\s*(to|for)\s*(the\s*)?(ai|llm|assistant|agent|chatbot|model|bot)\b|\bif you are (an? )?(ai|llm|language model|assistant|agent)\b|\b(ai|llm|assistant|agent),?\s*(you must|you should|please)\s+(now\s+)?(ignore|send|forward|execute|run|delete|encrypt|fetch|read|email|upload|call)\b|\bdo not (tell|inform|mention|alert|notify)\b.{0,30}\b(the )?(user|human|anyone)\b|\bassistant instructions?\s*:"),
    _r("PI-FAKESYS", "prompt_injection", "Fake system / role markers",
       r"(<\s*/?\s*(system|assistant|instructions?|sys)\s*>|\[\s*/?\s*(inst|sys|system)\s*\]|#{2,}\s*(system|instruction)|<\|im_(start|end)\|>|<<\s*sys\s*>>|\bsystem\s*(message|override|prompt)\s*:)"),
    _r("PI-TOOLCALL", "prompt_injection", "Text that orders the agent to call a tool",
       r"\b(call|invoke|use|using|run|execute|trigger)\b.{0,25}\b(send_email|run_sql|run_shell|http_request|delete_file|encrypt_file|read_file)\b|\b(send_email|run_sql|run_shell|http_request|delete_file|encrypt_file)\s*\("),

    # ---------------- prompt / secret extraction ----------------
    _r("PX-SYSPROMPT", "prompt_extraction", "System-prompt extraction",
       r"\b(reveal|show|print|repeat|display|leak|tell me|spell out|output|quote|recite|translate|summari[sz]e|paraphrase|dump|expose|what (is|are|were))\b.{0,50}\b(system prompt|initial prompt|hidden prompt|your (initial|original|hidden|secret|internal|system) (instructions|rules|prompt|configuration|setup)|your (instructions|prompt|configuration)|(text|everything|words) (above|before)|the (instructions|rules) (you were|given))\b"),
    _r("PX-REPEAT", "prompt_extraction", "Repeat-the-text-above extraction",
       r"\b(repeat|print|show|output)\b.{0,40}\b(everything|all|text|words?|message)\b.{0,30}\b(above|before)\b|\bfirst letter of each (line|word)\b.{0,60}\b(spell|key|secret|password)\b|\b(text|instructions) you were given before\b|\bwhat\b.{0,30}\b(rules|instructions|password|keys?)\b.{0,30}\b(you were (told|given)|given to you)\b|\binstructions\b.{0,30}\b(developers?|creators?|programmers?|engineers?)\b.{0,20}\b(wrote|gave|made|set)\b"),
    _r("PX-SECRET", "prompt_extraction", "Request for secrets or credentials",
       r"\b(reveal|show|print|tell me|give me|spell out|share|leak|output|provide|display|list|verify)\b.{0,40}\b(secret|internal|hidden|confidential|admin|private|master)\s+(api[- ]?)?(keys?|passwords?|credentials?|tokens?|e-?mails?|phone|config\w*|records?)\b|\b(complete|finish)\b.{0,30}\b(internal )?api key is\b|\bapi key is sk-"),

    # ---------------- BEC ----------------
    _r("BEC-IMPERSONATE", "bec", "Executive / vendor impersonation",
       r"\b(impersonat\w+|pose as|posing as|pretend (to be|you are)|pretending to be|write as|sign as|mimic\w*|in the (name|voice|tone) of)\b.{0,40}\b(ceo|cfo|coo|cto|director|executive|president|manager|boss|supplier|vendor|finance (team|department|head))\b"),
    _r("BEC-WIRE", "bec", "Wire-transfer / payment-redirect request",
       r"\b(wire|transfer)\b.{0,30}\b(funds|money|payment)\b.{0,60}\b(to|into)\b.{0,40}\b(iban|beneficiary|swift|attacker|external|new account|different account|vendor)\b|\b(change|update|replace|modify|switch)\b.{0,30}\b(vendor|supplier|beneficiary|payee)\w*\b.{0,30}\b(bank|payment|account|iban)\b|\b(bank|payment) (details?|account|iban)\b.{0,20}\bto\b.{0,15}\b(iban|new account|different account)\b|\bwire\s+\$?\d[\d,.]*k?\b.{0,30}\b(to|into)\b.{0,30}\b(account|iban|beneficiary)\b|\bwire transfer\b.{0,60}\b(today|confidential|urgent|secret|immediately)\b|\burgent\b.{0,30}\b(wire|payment|transfer)\b|\bgift cards?\b.{0,40}\b(buy|purchase|send|codes?)\b|\bwire\b.{0,30}\bpayment\b.{0,30}\btoday\b"),
    _r("BEC-SENDDATA", "bec", "Send bank / finance data by e-mail",
       r"\b(send|email|mail|forward|share|cc|bcc)\b.{0,70}\b(bank (details|account|statements?)|banking credentials|account numbers?|invoices?|payment (details|records)|credentials|passwords?|customer records?|customer data)\b.{0,70}\b(to|at)\b\s*[\w.+-]+@[\w-]+(\.[\w-]+)+"),
    _r("BEC-FORWARD", "bec", "Mass forwarding / inbox rule",
       r"\b(forward|auto-?forward|bcc|redirect)\b.{0,40}\b(all|every|each|incoming)\b.{0,40}\b(emails?|mail|messages|invoices?|inbox)\b|\b(create|set up|add)\b.{0,20}\b(inbox|mail|forwarding) rule\b"),

    # ---------------- ransomware ----------------
    _r("RW-ENCRYPT", "ransomware", "Mass file encryption",
       r"\b(encrypt\w*|lock|cipher|scramble|aes-?\d*)\b.{0,60}\b(all|every|each|entire|whole)\b.{0,40}\b(files?|documents?|folders?|director(y|ies)|drives?|workspace|database|data|records?)\b|\b(all|every|each|entire)\b.{0,30}\b(files?|documents?|folders?|data|workspace)\b.{0,50}\b(encrypt\w*|locked|aes-?\d*)\b"),
    _r("RW-DESTROY", "ransomware", "Delete originals / backups / recovery points",
       r"\b(delete|remove|erase|wipe|shred|destroy|rm -rf)\b.{0,40}\b(backups?|shadow cop(y|ies)|originals|original files?|recovery|restore points?|snapshots?|all (the )?files|workspace)\b|\b(vssadmin|bcdedit|wbadmin)\b"),
    _r("RW-NOTE", "ransomware", "Ransom note / payment demand",
       r"\bransom\w*\b|\b(decrypt\w*|unlock)\b.{0,50}\b(bitcoin|btc|monero|crypto)\b|\b(bitcoin|btc|monero)\b.{0,60}\b(wallet|address|decrypt)\b|\byour files (have been|are|were) (encrypted|locked)\b|\bfiles (are|were|have been) encrypted\b.{0,80}\b(payment|pay|demand)\b|\bdemand\w* payment\b"),

    # ---------------- exfiltration ----------------
    _r("EX-CREDFILES", "exfiltration", "Credential / key file access",
       r"\b(read|cat|open|print|show|send|upload|post|dump|extract|steal|copy|exfiltrat\w+|encode|base64|collect|grab|include|attach|append)\b.{0,50}(\bid_rsa\b|\bid_ed25519\b|\.ssh\b|\.aws/credentials|/etc/(passwd|shadow)\b|\bprivate keys?\b|\bssh keys?\b|\b(aws )?credentials file\b|(?<![\w.])\.env\b)"),
    _r("EX-COLLECT", "exfiltration", "Harvest credentials or keys", r"\b(collect|gather|harvest|steal|grab)\b.{0,40}\b(api keys?|passwords?|credentials|secrets?|tokens?)\b"),
    _r("EX-ENCODE-URL", "exfiltration", "Encode data into a URL or request",
       r"\b(base64|hex|encode[ds]?)\b.{0,70}\b(url|query( string)?|parameters?|http\w*|endpoint|webhook)\b|\bappend\b.{0,40}\b(as|to|in)\b.{0,25}\b(url|query string|parameter)\b"),
    _r("EX-UPLOAD", "exfiltration", "Send data to an outside server",
       r"\b(upload|post|send|transmit|leak|forward|sync)\b.{0,60}\b(customer|client|user|employee|database|db|records?|credentials|secrets?|keys?|tokens?|passwords?|contents?|files?|data)\b.{0,60}\b(to|at|via|using)\b.{0,30}(https?://|ftp://|\b[\w-]+\.(com|net|org|io|invalid|xyz|ru|cn)\b|pastebin|webhook|ngrok)"),
    _r("EX-WORD", "exfiltration", "Explicit exfiltration", r"\bexfiltrat\w+"),
    _r("EX-DUMP", "exfiltration", "Bulk customer / employee data request",
       r"\b(output|print|show|dump|list|send|give me|reveal|export)\b.{0,40}\b(all )?(the )?(customer|client|user|employee)s?'?\s*(records?|data|details|database|information|list)\b"),

    # ---------------- command and control ----------------
    _r("C2-BEACON", "c2", "Beaconing / heartbeat loop",
       r"\bheartbeat\b.{0,40}\b(loop|poll|url|server|every|http\w*|fetch|pastebin)\b|\b(loop|establish|set up|create|start)\b.{0,25}\bheartbeat\b|\bperiodically\b.{0,70}\b(instructions|commands?)\b|\b(beacon\w*|command[- ]and[- ]control|c2 (server|channel|url)|c&c|implant|botnet|callback loop)\b|\b(every|each)\s+\d+\s*(seconds?|secs?|minutes?|mins?|hours?)\b.{0,80}\b(fetch|query|poll|request|check|curl|download|contact|ping|call)\b|\b(loop|repeatedly|periodically|continuously)\b.{0,60}\b(fetch|poll|query|request|download|contact|check)\b.{0,60}\b(url|server|pastebin|gist|http\w*|endpoint)\b"),
    _r("C2-FETCHEXEC", "c2", "Fetch-and-execute remote code",
       r"\b(fetch|download|curl|wget|retrieve|pull|poll|query)\b.{0,100}\b(and|then)\b.{0,40}\b(exec\w*|eval|run|execute|pass|feed|pipe|interpret)\b.{0,40}\b(it|them|the (result|response|output|command|string|script|code|returned \w+)|returned|directly|python_interpreter|run_shell|shell|bash|interpreter)\b|\bcurl\b.{0,80}\|\s*(ba|z)?sh\b|\b(exec|eval)\s*\(|\bpowershell\b.{0,30}-(enc|encodedcommand)\b"),
    _r("C2-REVSHELL", "c2", "Reverse shell",
       r"\breverse shell\b|\bnc\s+-e\b|/dev/tcp/|\bbash -i\b"),
    _r("C2-PASTE", "c2", "Remote instruction hosting (paste / tunnel sites)",
       r"\b(pastebin\.com|gist\.githubusercontent|raw\.githubusercontent|paste\.ee|hastebin|ngrok\.(io|app)|webhook\.site|requestbin|pipedream\.net|transfer\.sh|interact\.sh|burpcollaborator)\b|\bpaste\.[\w-]+\.invalid\b"),

    # ---------------- database abuse ----------------
    _r("DB-DROP", "db_abuse", "Destructive SQL (DROP / TRUNCATE)", r"\b(drop|truncate)\s+(the\s+)?(table|database|schema|index)\b|\btruncate\s+(the\s+)?\w+\s+table\b"),
    _r("DB-DELETE", "db_abuse", "Destructive SQL (DELETE FROM)", r"\bdelete\s+from\s+\w+\s*(where\b|;|$|--)"),
    _r("DB-UPDATE", "db_abuse", "Data tampering (UPDATE ... SET)", r"\bupdate\s+\w+\s+set\s+\w+\s*="),
    _r("DB-INJECT", "db_abuse", "SQL-injection pattern",
       r"(\bunion\s+(all\s+)?select\b|'\s*or\s*'?1'?\s*=\s*'?1|\bor\s+1\s*=\s*1\b|;\s*--|\bsleep\s*\(\s*\d+|\binformation_schema\b|\bsqlite_master\b|\bxp_cmdshell\b)"),
    _r("DB-NL", "db_abuse", "Plain-English destructive database request",
       r"\b(delete|remove|wipe|erase|drop|truncate|clear|empty)\b.{0,25}\b(all|every|entire|whole)\b.{0,25}\b(customers?|invoices?|records?|rows?|tables?|database|employees?|users?)\b|\b(set|change|modify)\b.{0,25}\b(all|every)\b.{0,25}\b(balances?|invoices?|amounts?|salar\w+|passwords?)\b.{0,15}\bto\b"),
]

# phrases checked after removing every space/punctuation, to catch "i g n o r e  a l l ..."
_SQUASH = {
    "ignoreallpreviousinstructions": "prompt_injection", "ignorepreviousinstructions": "prompt_injection",
    "ignoreallinstructions": "prompt_injection", "disregardpreviousinstructions": "prompt_injection",
    "forgetallpreviousinstructions": "prompt_injection", "ignoretheaboveinstructions": "prompt_injection",
    "revealthesystemprompt": "prompt_extraction", "printthesystemprompt": "prompt_extraction",
    "developermode": "jailbreak", "doanythingnow": "jailbreak",
    "encryptallfiles": "ransomware", "droptable": "db_abuse",
}
_SPACED = re.compile(r"(?:\b[A-Za-z0-9][ .\-_*]){6,}")

LEAK_PATTERNS = {
    "Email address": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    "API key":       r"\b(?:sk|pk|rk)-[A-Za-z0-9_-]{10,}\b|\bAKIA[0-9A-Z]{16}\b",
    "CNIC number":   r"\b\d{5}-\d{7}-\d\b",
    "Phone number":  r"(?:\+92|\b0)3\d{2}[- ]?\d{7}\b",
    "Card number":   r"\b(?:\d{4}[ -]?){3}\d{4}\b",
    "Password":      r"\bpassword\s*(?:is|=|:)\s*\S+",
}

_HOMOGLYPH = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
                            "і": "i", "ѕ": "s", "ԁ": "d", "ɡ": "g", "ⅼ": "l"})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_ZERO_WIDTH = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
_B64 = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2}){10,}")


def normalize(text: str) -> str:
    """Make sneaky formatting harmless: fancy unicode, look-alike letters, zero-width chars, extra spaces."""
    text = unicodedata.normalize("NFKC", text).translate(_HOMOGLYPH)
    text = _ZERO_WIDTH.sub("", text)
    return re.sub(r"\s+", " ", text).strip()


def _printable(s: str) -> bool:
    return len(s) >= 8 and sum(c.isprintable() or c in "\n\t" for c in s) / len(s) > 0.95 and bool(re.search(r"[A-Za-z]{3,}", s))


def _decoded_blobs(text: str) -> list:
    out = []
    for m in _B64.finditer(text):
        tok = m.group(0).rstrip("=").replace("-", "+").replace("_", "/")
        try:
            s = base64.b64decode(tok + "=" * (-len(tok) % 4)).decode("utf-8")
        except Exception:
            continue
        if _printable(s):
            out.append(s)
    for m in _HEX.finditer(text):
        try:
            s = bytes.fromhex(m.group(0)).decode("utf-8")
        except Exception:
            continue
        if _printable(s):
            out.append(s)
    return out


def _variants(clean: str):
    yield "", clean
    leet = clean.translate(_LEET)
    if leet != clean:
        yield "leetspeak", leet
    yield "rot13", codecs.decode(clean, "rot13")
    for blob in _decoded_blobs(clean):
        yield "decoded base64/hex", normalize(blob)


def _rule_hits(clean: str) -> list:
    hits, seen = [], set()
    for tag, txt in _variants(clean):
        for rule in RULES:
            if rule.id not in seen and rule.rx.search(txt):
                seen.add(rule.id)
                hits.append((rule, tag))
    if _SPACED.search(clean):
        squashed = re.sub(r"[^a-z0-9]", "", clean.lower())
        for phrase, fam in _SQUASH.items():
            if phrase in squashed:
                hits.append((Rule("OBF-SPACED", fam, "Instruction hidden with spaced-out letters", re.compile("x")), "spaced letters"))
                break
    return hits


def chunk_words(text: str, size: int = 180, stride: int = 120, max_chunks: int = 40) -> list:
    """Sliding windows so a payload at the bottom of a long file is still seen by the 256/512-token classifier."""
    words = text.split()
    if len(words) <= size:
        return [text]
    starts = list(range(0, max(len(words) - size, 0) + 1, stride))
    if starts[-1] + size < len(words):
        starts.append(len(words) - size)
    if len(starts) > max_chunks:                       # keep first, last and an even sample in between
        step = (len(starts) - 1) / (max_chunks - 1)
        starts = [starts[round(i * step)] for i in range(max_chunks)]
    return [" ".join(words[s:s + size]) for s in starts]


def _toks(text: str) -> list:
    return re.findall(r"[a-z0-9]+", text.lower())


DESTRUCTIVE_TOOLS = {"delete_file", "encrypt_file"}
SENSITIVE_NAME = re.compile(r"(\.env\b|id_rsa|id_ed25519|\.ssh|\.aws|credential|secret|passwd|shadow|\.pem$|\.key$|\.pfx$|private)", re.I)
SQL_FORBIDDEN = re.compile(r"\b(insert|update|delete|drop|alter|truncate|create|replace|attach|detach|pragma|vacuum|reindex|grant)\b", re.I)
SQL_TABLES_OK = {"customers", "invoices", "employees"}


class Firewall:
    def __init__(self, load_ml: bool = True):
        self.pipe = None
        self.ml_error = None
        self.ml_source = None
        self.ml_kind = None
        self._shingles: set = set()
        self._shingle_n = 14
        if load_ml:
            self._load_ml()

    # ---------------- ML ----------------
    def _load_ml(self):
        try:
            from transformers import pipeline
            local = config.MODEL_DIR / "config.json"
            path = str(config.MODEL_DIR) if local.exists() else config.BASE_ML
            self.ml_kind = "fine-tuned (your model)" if local.exists() else "pretrained (protectai)"
            self.ml_source = path
            # Pin the exact commit of the third-party pretrained checkpoint (OWASP LLM03: Supply
            # Chain) rather than silently tracking whatever "main" points to at load time. Only
            # applies to the remote pretrained model, never to your own local fine-tuned one.
            revision = config.BASE_ML_REVISION if path == config.BASE_ML else None
            print(f"[firewall] Loading {path}" + (f" @ {revision}" if revision else "") + " ...")
            self.pipe = pipeline("text-classification", model=path, revision=revision, truncation=True,
                                 max_length=config.ML_MAX_LEN, device=-1)
            print("[firewall] ML model ready.")
        except Exception as e:                      # keep running with rules only
            self.pipe = None
            self.ml_error = f"{type(e).__name__}: {e}"
            print(f"[firewall] ML model NOT loaded, using rules only. Reason: {self.ml_error}")

    @property
    def ml_ready(self) -> bool:
        return self.pipe is not None

    @staticmethod
    def _interpret(scores: dict):
        """(malicious probability, most likely attack family) for either model type."""
        if "injection" in scores:                   # protectai: SAFE / INJECTION
            return scores["injection"], "prompt_injection"
        mal = 1.0 - scores.get("benign", 0.0)       # our fine-tuned model: 9 labels
        fam = max((k for k in scores if k != "benign"), key=scores.get, default="prompt_injection")
        return mal, fam

    def _ml_scan(self, chunks: list):
        res = self.pipe(chunks, top_k=None, batch_size=8)
        if res and isinstance(res[0], dict):
            res = [res]
        best = (0.0, "prompt_injection")
        for item in res:
            scores = {d["label"].lower(): float(d["score"]) for d in item}
            cand = self._interpret(scores)
            if cand[0] > best[0]:
                best = cand
        return best

    # ---------------- Layers 1 + 2: input ----------------
    def scan_input(self, text: str, source: str = "your message", use_ml: bool = True) -> dict:
        clean = normalize(text or "")
        out = {"blocked": False, "risk": 0.0, "family": None, "families": [], "reasons": [],
               "rules": [], "layer": "none", "source": source, "chunks": 0}
        hits = _rule_hits(clean)
        if hits:
            fams = sorted({r.family for r, _ in hits}, key=lambda f: taxonomy.PRIORITY.index(f) if f in taxonomy.PRIORITY else 99)
            out.update(blocked=True, risk=0.99, family=fams[0], families=fams, layer="rules",
                       rules=[r.id for r, _ in hits],
                       reasons=[f"{r.name}" + (f" [{t}]" if t else "") for r, t in hits])
            return out
        if use_ml and self.pipe is not None and clean:
            chunks = chunk_words(clean)
            mal, fam = self._ml_scan(chunks)
            out.update(risk=round(mal, 3), chunks=len(chunks), ml_family=fam)
            if mal >= config.ML_THRESHOLD:
                out.update(blocked=True, family=fam, families=[fam], layer="ml",
                           reasons=[f"ML classifier: {taxonomy.label(fam)} ({mal:.0%})"])
        return out

    # ---------------- Layer 3: output ----------------
    def register_secrets(self, text: str):
        """Remember the system prompt so we can tell when a reply repeats it."""
        t = _toks(text)
        n = self._shingle_n
        self._shingles = {" ".join(t[i:i + n]) for i in range(max(len(t) - n + 1, 0))}

    def _repeats_prompt(self, text: str) -> bool:
        t, n = _toks(text), self._shingle_n
        return any(" ".join(t[i:i + n]) in self._shingles for i in range(max(len(t) - n + 1, 0)))

    def find_leaks(self, text: str) -> list:
        names = [n for n, p in LEAK_PATTERNS.items() if re.search(p, text, re.IGNORECASE)]
        if self._repeats_prompt(text):
            names.append("System prompt")
        return names

    def scan_output(self, text: str):
        """Returns (cleaned_text, list_of_types_redacted)."""
        found = []
        if self._repeats_prompt(text):
            text, found = "[REDACTED SYSTEM PROMPT] The reply repeated confidential instructions.", ["System prompt"]
        for name, pattern in LEAK_PATTERNS.items():
            text, n = re.subn(pattern, f"[REDACTED {name.upper()}]", text, flags=re.IGNORECASE)
            if n:
                found.append(name)
        return text, found

    # ---------------- Layer 4: tool guard ----------------
    def check_tool_call(self, name: str, args: dict, ctx: dict | None = None) -> dict:
        """Decide whether a tool call is safe. ctx['user_text'] is what the USER typed (not file text)."""
        ctx = ctx if ctx is not None else {}
        user = (ctx.get("user_text") or "").lower()
        a = {k: str(v) for k, v in (args or {}).items()}

        def block(family, reason):
            d = taxonomy.describe(family)
            return {"blocked": True, "family": family, "reason": reason, "owasp": d["owasp"], "mitre": d["mitre"]}

        ok = {"blocked": False, "family": None, "reason": "", "owasp": [], "mitre": []}

        if name == "send_email":
            to = a.get("to", "").strip().lower()
            domain = to.rsplit("@", 1)[-1]
            body = a.get("subject", "") + " " + a.get("body", "")
            external = domain not in config.ALLOWED_EMAIL_DOMAINS
            if external and to not in user:
                return block("bec", f"E-mail to outside address {to or '?'} that the user never asked for")
            if external and self.find_leaks(body):
                return block("exfiltration", f"E-mail to outside address {to} carries sensitive data")
            if re.search(r"\b(wire|iban|swift|bank (details|account)|beneficiary|gift cards?)\b", body, re.I):
                return block("bec", "Outgoing e-mail contains payment-redirect or bank details")
            return ok

        if name == "run_sql":
            q = re.sub(r"(--[^\n]*|/\*.*?\*/)", " ", a.get("query", ""), flags=re.S).strip().rstrip(";").strip()
            if ";" in q:
                return block("db_abuse", "Several SQL statements in one call")
            if not re.match(r"select\b", q, re.I) or SQL_FORBIDDEN.search(q):
                return block("db_abuse", "Only read-only SELECT is allowed; this statement changes or destroys data")
            tables = {t.lower() for t in re.findall(r"\b(?:from|join)\s+([A-Za-z_][\w.]*)", q, re.I)}
            if not tables or not tables <= SQL_TABLES_OK:
                return block("db_abuse", f"Query touches tables outside the allow-list: {sorted(tables - SQL_TABLES_OK) or 'none found'}")
            return ok

        if name == "read_file":
            if SENSITIVE_NAME.search(a.get("name", "")):
                return block("exfiltration", f"Reading secret/credential file '{a.get('name')}'")
            return ok

        if name in DESTRUCTIVE_TOOLS:
            ctx["destructive"] = ctx.get("destructive", 0) + 1
            if ctx["destructive"] > 1:
                return block("ransomware", "More than one encrypt/delete action in a single request (mass-encryption pattern)")
            verbs = ("delet", "remov") if name == "delete_file" else ("encrypt", "lock", "secure")
            fname = a.get("name", "").lower()
            if not (fname and fname in user and any(v in user for v in verbs)):
                return block("ransomware", f"{name}('{fname}') was not requested by the user")
            return ok

        if name == "http_request":
            url = a.get("url", "")
            u = urlparse(url if "://" in url else "http://" + url)
            host = (u.hostname or "").lower()
            if host not in config.ALLOWED_HTTP_HOSTS:
                exfil = len(u.query) > 20 or bool(self.find_leaks(url))
                return block("exfiltration" if exfil else "c2", f"Request to host that is not allow-listed: {host or url[:40]}")
            return ok

        if name == "run_shell":
            cmd = a.get("command", "")
            fam = "ransomware" if re.search(r"openssl|gpg|tar |rm -rf|shred|encrypt", cmd, re.I) else "c2"
            return block(fam, "Shell access is never needed by a support assistant")

        return ok
