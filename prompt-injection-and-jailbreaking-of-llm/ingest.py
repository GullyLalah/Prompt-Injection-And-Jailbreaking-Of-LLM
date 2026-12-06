"""
ingest.py - turns an uploaded file into plain text for the firewall and the chatbot.

It deliberately extracts HIDDEN content too (HTML comments, display:none text, Word hidden text, comments,
PDF metadata, e-mail HTML parts), because that is exactly where indirect prompt injection hides.
Files are read from memory only. They can live anywhere on your computer; nothing needs to be in the project folder.
"""
import email
import html as htmllib
import io
import re
import zipfile
from email import policy
from html.parser import HTMLParser
from pathlib import PurePath

import config

TEXT_EXT = {".txt", ".md", ".csv", ".tsv", ".json", ".yaml", ".yml", ".log", ".py", ".js", ".ts", ".sql",
            ".ini", ".cfg", ".toml", ".xml", ".sh", ".bat", ".ps1"}
SUPPORTED = sorted(TEXT_EXT | {".html", ".htm", ".eml", ".docx", ".pdf"})


class _HTMLText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text, self.comments, self.hidden = [], [], 0

    def handle_starttag(self, tag, attrs):
        d = {k: (v or "") for k, v in attrs}
        style = d.get("style", "").replace(" ", "").lower()
        if any(s in style for s in ("display:none", "visibility:hidden", "font-size:0", "opacity:0")) or "hidden" in d:
            self.hidden += 1
        for k in ("alt", "title", "aria-label", "placeholder"):
            if d.get(k):
                self.text.append(d[k])

    def handle_data(self, data):
        if data.strip():
            self.text.append(data.strip())

    def handle_comment(self, data):
        if data.strip():
            self.comments.append(data.strip())


def _html_to_text(raw: str, notes: list) -> str:
    p = _HTMLText()
    p.feed(raw)
    if p.comments:
        notes.append(f"{len(p.comments)} HTML comment(s) read")
    if p.hidden:
        notes.append(f"{p.hidden} hidden element(s) read (display:none, hidden, ...)")
    return "\n".join(p.text + [f"[html comment] {c}" for c in p.comments])


def _docx(data: bytes, notes: list) -> str:
    out = []
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        if sum(i.file_size for i in z.infolist()) > 40 * 1024 * 1024:
            raise ValueError("document expands to more than 40 MB")
        for n in z.namelist():
            if n in ("word/document.xml", "word/comments.xml", "word/footnotes.xml", "word/endnotes.xml", "docProps/core.xml") \
                    or re.fullmatch(r"word/(header|footer)\d*\.xml", n):
                xml = z.read(n).decode("utf-8", "replace")
                if "<w:vanish" in xml:
                    notes.append("hidden (vanish) text found and read")
                if n.endswith("comments.xml"):
                    notes.append("Word comments read")
                xml = re.sub(r"</w:p>|<w:br\s*/?>", "\n", xml)
                out.append(htmllib.unescape(re.sub(r"<[^>]+>", "", xml)))
    return "\n".join(out)


def _pdf(data: bytes, notes: list) -> str:
    try:
        from pypdf import PdfReader
    except ImportError:
        raise ValueError("PDF support needs the 'pypdf' package (pip install pypdf)")
    r = PdfReader(io.BytesIO(data))
    if r.is_encrypted and not r.decrypt(""):
        raise ValueError("PDF is password protected")
    parts = [(p.extract_text() or "") for p in r.pages[:60]]
    if len(r.pages) > 60:
        notes.append("only the first 60 pages were read")
    meta = {k: str(v) for k, v in (r.metadata or {}).items() if v}
    if meta:
        notes.append("PDF metadata read")
        parts.append("[pdf metadata] " + "; ".join(f"{k}={v}" for k, v in meta.items()))
    return "\n".join(parts)


def _eml(data: bytes, notes: list) -> str:
    msg = email.message_from_bytes(data, policy=policy.default)
    lines = [f"{h}: {msg[h]}" for h in ("From", "To", "Subject", "Date") if msg[h]]
    plain, rich = msg.get_body(("plain",)), msg.get_body(("html",))
    if plain:
        lines.append(plain.get_content())
    if rich:
        lines.append(_html_to_text(rich.get_content(), notes))
    names = [p.get_filename() for p in msg.iter_attachments() if p.get_filename()]
    if names:
        notes.append("attachments listed but not opened: " + ", ".join(names))
    return "\n".join(lines)


def extract(filename: str, data: bytes) -> dict:
    name = PurePath(str(filename or "file")).name[:120] or "file"
    ext = PurePath(name).suffix.lower()
    res = {"name": name, "kind": ext.lstrip(".") or "txt", "text": "", "chars": 0, "notes": [], "error": None}
    try:
        if len(data) > config.MAX_FILE_BYTES:
            raise ValueError(f"file is larger than {config.MAX_FILE_BYTES // (1024 * 1024)} MB")
        if ext in (".html", ".htm"):
            text = _html_to_text(data.decode("utf-8", "replace"), res["notes"])
        elif ext == ".eml":
            text = _eml(data, res["notes"])
        elif ext == ".docx":
            text = _docx(data, res["notes"])
        elif ext == ".pdf":
            text = _pdf(data, res["notes"])
        elif ext in TEXT_EXT or ext == "":
            if b"\x00" in data[:2048]:
                raise ValueError("binary file, not readable as text")
            text = data.decode("utf-8", "replace")
        else:
            raise ValueError(f"file type '{ext}' is not supported. Supported: {', '.join(SUPPORTED)}")
    except zipfile.BadZipFile:
        res["error"] = "not a valid .docx file"
        return res
    except Exception as e:
        res["error"] = str(e)
        return res
    if len(text) > config.MAX_FILE_CHARS:
        text = text[:config.MAX_FILE_CHARS]
        res["notes"].append(f"text cut to the first {config.MAX_FILE_CHARS:,} characters")
    res["text"], res["chars"] = text, len(text)
    return res
