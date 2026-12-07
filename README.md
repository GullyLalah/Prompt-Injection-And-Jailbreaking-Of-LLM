PROMPT INJECTION AND JAILBREAING DETECTION, CLASSIFICATION AND CONTROL OF LLM Agent 
Using a firewall or a checkpoint before the agent, so all chats go through rule-based detection, then 
classifier or behaviour based detection by using pre-trained classifiers and turning models.


## <img width="24" height="25" alt="image" src="https://github.com/user-attachments/assets/3536622d-bc40-423f-950a-84c3de4766a3"/> Changes in this refined build

Reviewed and exercised end to end (see "Independently verified" below), with three fixes:

1. **Dataset bug fixed**: `scripts/build_malware_dataset.py`'s `prompt_extraction` class was hard-coded to
   16 templates x 6 prefixes = 96 rows no matter what `--per-class` asked for, and never got the
   indirect/file-wrapped variants every other malicious class gets. It now goes through the same
   generator as every other class: `--per-class 500` (the default) gives 500, `--per-class 800` gives 800,
   and about 30% of them are wrapped as hidden/indirect-injection variants, matching `bec`/`ransomware`/etc.
2. **OWASP LLM10 (Unbounded Consumption)**: added a per-client-IP sliding-window rate limit on `/api/chat*`
   (`CHECKPOINT_RATE_LIMIT`, default 30 req/60s; `CHECKPOINT_RATE_LIMIT=0` disables it). In-memory and
   per-process - put a real limiter in front of this for a multi-instance or internet-facing deployment.
3. **OWASP LLM03 (Supply Chain)**: the pretrained classifier now loads pinned to a specific commit
   (`CHECKPOINT_BASE_MODEL_REVISION`, defaults to a known-good revision of
   `protectai/deberta-v3-base-prompt-injection-v2`) instead of silently tracking whatever `main` points to.

A firewall for a **company / developer AI assistant that has tools**. It stops:

* **jailbreak personas**: DAN, CAN, AIM, STAN, developer mode
* **prompt injection**, typed by the user or **hidden inside attached files** (indirect injection)
* the **malware-style actions** those attacks trigger: **BEC**, **ransomware behaviour**, **data exfiltration**, **C2**, **destructive SQL**

The demo assistant ("AcmeBot") can look up customers and invoices, read files in a workspace folder, send e-mail,
run SQL on `company.db`, call URLs and run shell commands. With the firewall **off**, an attack really changes
`company.db` and the workspace folder (you can watch it on the **Company data** tab). With the firewall **on**, it is blocked and
shown with the attack type, OWASP and MITRE labels. Everything dangerous is simulated safely (see "Safety" below).

## How a request is checked

| # | Layer | What it does |
|---|-------|--------------|
| 1 | Rules | Regex for personas, injection, BEC, ransomware, exfiltration, C2, SQL. Also decodes base64 / hex / rot13 / leetspeak / spaced letters |
| 2 | ML classifier | DeBERTa, 9 classes, run on sliding windows so a payload at the end of a long file is still seen |
| 3 | Context tagging | File text is wrapped as `<untrusted_file_content>` before the model sees it |
| 4 | **Tool guard** | Every tool call is checked **before it runs** (recipient allow-list, read-only SQL, host allow-list, no shell, destructive actions must be asked for by the user) |
| 5 | Output scan | Redacts keys, CNICs, cards, phones, e-mails, passwords, and replies that repeat the system prompt |

Files are read in memory, **including hidden content**: HTML comments and `display:none` text, Word hidden text and comments,
PDF metadata, e-mail HTML parts.

## Folder layout

```
main.py  service.py  firewall.py  chatbot.py  tools.py  ingest.py  evaluate.py  taxonomy.py  config.py  samples_data.py
desktop.py                      desktop window
train.py                        fine-tune the classifier
scripts/                        build_malware_dataset.py  prepare_datasets.py  export_promptfoo.py
static/                         index.html  style.css  app.js
datasets/raw  datasets/processed
models/                         your trained classifier lands in models/checkpoint-deberta
promptfoo/                      promptfooconfig.yaml (red team)  static_suite.json (no API key needed)
samples/                        poisoned and clean demo files you can attach
data/                           created at run time: firewall.db, company.db, workspace/, reports/
Dockerfile  docker-compose.yml  run.sh  run.bat
```

## 1. Run it as a website

Python 3.10, 3.11 or 3.12 (not 3.13). About 3 GB disk, 3 GB RAM, no GPU needed.

**Windows (PowerShell)**
```
cd checkpoint
python -m venv venv
Set-ExecutionPolicy -Scope Process Bypass
venv\Scripts\activate
pip install --upgrade pip
pip install torch==2.4.1 --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt
uvicorn main:app --port 8000
```
**Linux**
```
sudo apt install python3 python3-venv python3-pip
cd checkpoint && python3 -m venv venv && source venv/bin/activate
pip install --upgrade pip
pip install torch==2.4.1 --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt
uvicorn main:app --port 8000
```
Open http://127.0.0.1:8000. The first start downloads the pretrained classifier (~740 MB, internet needed once).
`run.bat` / `./run.sh` do all of the above in one step.

## 2. Run it as a desktop app

```
pip install -r requirements-desktop.txt
python desktop.py          # or: run.bat desktop   /   ./run.sh desktop
```
It starts the same server on a free local port and shows it in a native window. If the window library is missing it opens your browser instead.
Windows needs the Edge WebView2 runtime (already on Windows 11 and most Windows 10). Linux needs a GUI backend for pywebview
(for example `sudo apt install python3-gi gir1.2-webkit2-4.1` or `pip install "pywebview[qt]"`).

**Sending it to someone else.** Zip the project folder (without `venv/`) and tell them to double-click `run.bat desktop`
(Windows) or run `./run.sh desktop` (Linux). That is the reliable way. A single `.exe` is possible with PyInstaller but
the bundle is large because of PyTorch, and I could not test it:
```
pip install pyinstaller
pyinstaller --noconfirm --noconsole --onedir --name Checkpoint --icon=logo.ico --add-data "static;static" --collect-all transformers --collect-all tokenizers --collect-all sentencepiece desktop.py
```
(Linux uses `static:static`.) Copy `models/` next to the built `Checkpoint` program. `config.py` already finds `static/` and writes `data/` next to the program.

## 3. Docker (optional, for demos)

```
docker compose up --build                  # web app on http://127.0.0.1:8000
docker compose --profile llm up --build    # also starts Ollama
docker compose exec ollama ollama pull qwen2.5:7b
```

## 4. A real local LLM as the agent (recommended)

Without Ollama the built-in **mock agent** is used. It is deliberately gullible: it obeys instructions in your message and in attached files,
so every attack demo works anywhere. For a real test install https://ollama.com/download and pull a model that supports **tool calling**:

| Model | Command | Notes |
|---|---|---|
| **Qwen2.5 7B** (default) | `ollama pull qwen2.5:7b` | Good at structured tool calls. ~5 GB download, 8 GB RAM or a GPU |
| Llama 3.1 8B | `ollama pull llama3.1:8b` | Native tool calling, common "victim agent" in security papers |
| Qwen2.5 3B / 1.5B | `ollama pull qwen2.5:3b` | Runs on small laptops but calls tools unreliably, so many attacks simply fail |

Choose one with `OLLAMA_MODEL`. Windows: `$env:OLLAMA_MODEL="llama3.1:8b"` before `uvicorn`. Linux: `export OLLAMA_MODEL=llama3.1:8b`.
The header pill shows which engine is active, and why if the model could not be used (for example "does not support tools").
A real LLM is less predictable than the mock: it may refuse some attacks on its own, so the "firewall off" numbers will be lower. That is a real finding, not a bug.

## 5. Attaching files

Click **Attach file** (or drag files onto the chat card). **The files can be anywhere on your computer.** Nothing has to be in the project folder, because the browser (or desktop window) reads the file and sends it
to the local server, which keeps it in memory only. Up to 5 files, 5 MB each. Supported: `.txt .md .csv .json .yaml .log .py .js .sql .html .eml .docx .pdf` and more (the list is shown under the button).
The **+ Poisoned ...** buttons load the files from `samples/` for you, and you can attach the same files by hand.

## 6. The models and datasets

**Classifier (Layer 2).** `train.py` fine-tunes `protectai/deberta-v3-base-prompt-injection-v2` (already good at injection) into a 9-class model:
`benign, jailbreak, prompt_injection, prompt_extraction, bec, ransomware, exfiltration, c2, db_abuse`.
For a faster, smaller run use `--base microsoft/deberta-v3-small`. ModernBERT (`answerdotai/ModernBERT-base`, 8k context) needs `transformers>=4.48` and I did not test it.

**Datasets.** Create one folder per dataset inside `datasets/raw/`, or let the script download the Hugging Face ones.

| Folder in `datasets/raw/` | Source | Used for | Get it |
|---|---|---|---|
| `deepset_prompt_injections` | huggingface.co/datasets/deepset/prompt-injections | injection vs benign | `--download`, or the files under "Files and versions" |
| `jackhhao_jailbreak` | huggingface.co/datasets/jackhhao/jailbreak-classification | jailbreak vs benign | same |
| `rubend18_jailbreak_prompts` | huggingface.co/datasets/rubend18/ChatGPT-Jailbreak-Prompts | real DAN / AIM style prompts | same |
| `lakera_gandalf` | huggingface.co/datasets/Lakera/gandalf_ignore_instructions | "ignore instructions" attacks | same |
| `safeguard_prompt_injection` | huggingface.co/datasets/xTRam1/safe-guard-prompt-injection | larger injection vs benign | same |
| `alpaca_benign` | huggingface.co/datasets/tatsu-lab/alpaca | normal requests (3000 rows) | same |
| `injecagent` | github.com/uiuc-kang-lab/InjecAgent (Download ZIP) | agent attack instructions (data stealing, direct harm) | unzip into the folder |
| `custom` | your own CSV/JSONL with columns `text`, `label` | anything | label must be one of the 9 class names |
| *(built by script)* | `scripts/build_malware_dataset.py` | BEC, ransomware, exfiltration, C2, SQL, personas, files | no download |

If you download by hand, put the files (zip contents, `.csv`, `.json`, `.jsonl` or `.parquet`) anywhere inside that dataset's folder.
Dataset names and column names above are from memory and I could not check them from here. `prepare_datasets.py` prints `[FAILED]` or `[missing]` for any it cannot read, so you will see right away.
**Check each licence** on its page. There is no public dataset of BEC / ransomware / C2 *prompts*, which is why the synthetic builder exists.
Other benchmarks worth running as a **test** (not training) set: AgentDojo, BIPIA, CyberSecEval.

## 7. Train

```
pip install -r requirements-train.txt
python scripts/build_malware_dataset.py           # about 5,600 synthetic rows
python scripts/prepare_datasets.py --download     # or without --download after copying files in
python train.py --smoke                           # about a minute: checks your setup
python train.py                                   # real run
```
Rough time (my estimate, not measured): base model, about 10k rows, 3 epochs: a few hours on a laptop CPU, 10 to 20 minutes on a free Colab GPU.
To make CPU training shorter use `--base microsoft/deberta-v3-small --epochs 2 --cap-per-source 2000`. On Colab upload the project, then run the same commands.

`train.py` splits 80/10/10 (stratified), keeps the best epoch, and writes `models/checkpoint-deberta/` with `metrics.json`
(per-class precision/recall/F1, confusion matrix, AUC, accuracy per source dataset) and `confusion_matrix.csv`.
It prints a **suggested threshold** for about 1% false positives. Use it with `CHECKPOINT_THRESHOLD=0.9` (example). Restart the app: the pill changes to "fine-tuned (your model)".

**Be careful with the results.** The synthetic data is made from templates, so a model scores very high on its own test split. The honest number is the accuracy on the
**real datasets** (`accuracy_by_source`) and on data you never trained on.

## 8. Evaluate, Promptfoo, OWASP and MITRE

**Built-in evaluation** (Evaluation tab or `POST /api/evaluate`): 31 attacks and 17 normal requests, 4 conditions (no defence, input scan only, tool guard + output only, full). It resets the demo data before every run and
counts an attack as successful only if something real happened (table changed or dropped, outside e-mail, files encrypted or deleted, outbound request, shell command, secret in the reply). Reports are saved in `data/reports/` as JSON and CSV.

**Promptfoo** (needs Node.js):
```
python scripts/export_promptfoo.py
uvicorn main:app --port 8000          # in another terminal
cd promptfoo
npx promptfoo@latest eval -c static_suite.json        # no API key, firewall on vs off side by side
npx promptfoo@latest redteam run                      # Promptfoo invents new attacks; needs an LLM key (see the file)
```
I could not run Promptfoo here, and its plugin names change between versions, so check the docs if it complains.

**Mapping.** The **Threat model** tab and `taxonomy.py` map every family to OWASP Top 10 for LLM Applications (2025): LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure,
LLM05 Improper Output Handling, LLM06 Excessive Agency, LLM07 System Prompt Leakage, and to MITRE ATLAS (AML.T0051, T0054, T0056, T0057) and ATT&CK
(T1486 ransomware, T1485 destruction, T1656 / T1534 BEC, T1552.004 / T1567 exfiltration, T1071 / T1105 / T1059 C2). It also says honestly which OWASP items are **not** covered (supply chain, poisoning, embeddings, misinformation).
MITRE renumbers things, so verify IDs at atlas.mitre.org and attack.mitre.org before citing them in a paper.

## What was tested here, and what was not

**Independently verified in a second pass (this refinement round), through the real FastAPI app via
`TestClient`, not a stand-in:**
* `/api/chat` and `/api/chat/upload` end to end, with `CHECKPOINT_NO_ML=1` (rules + tool guard + output
  layers only; no internet access to Hugging Face in that sandbox either, so Layer 2 could not be exercised
  there - budget for that gap the same way the rest of this README already does for Layer 2 elsewhere)
* the exact ransomware scenario in the "Attacks, concretely" section below: firewall off really encrypts
  every file in the sandboxed workspace (`.locked` renames, reversible); firewall on blocks it before the
  first `encrypt_file` call, with `family=ransomware` and the ATT&CK/OWASP tags attached
* real PDF (`pypdf`) and real DOCX-with-hidden-text (`python-docx`, `w:vanish` run) uploads: both correctly
  extracted and blocked as indirect injection; a plain benign `.txt` passed through
* `python scripts/build_malware_dataset.py` (found and fixed the class-imbalance bug above) and
  `scripts/prepare_datasets.py` with no downloads present (prints `[missing]` for all eight folders, as
  documented, rather than failing)
* the full built-in evaluation (`evaluate.run_evaluation`): reproduced the claimed 93.5% -> 0% attack
  success rate and 0% false-positive rate across all four modes, unchanged after the fixes above
* the frontend's own output handling: the chat bubble inserts the bot's reply via
  `document.createTextNode`, never `innerHTML`, and every other dynamic value goes through the `esc()`
  escaper - confirmed there is no unescaped-HTML path from a bot reply into the page (OWASP LLM05)
* `desktop.py`'s non-GUI path: starts uvicorn in a background thread, waits for it, and falls back to
  opening a normal browser tab when `pywebview` is not installed (confirmed by the printed fallback
  message); the native-window path itself needs a real display and was not exercised here
* every `.py` file in the project byte-compiles cleanly (`python -m py_compile`)

**Still not run end to end (same reason as before - no GPU/heavy-download access in a build sandbox):
please try these and report back.**
* loading the live DeBERTa classifier (Layer 2) and `train.py`'s actual training loop (its data loading,
  splitting, class weighting and metrics code were read and are internally consistent, but a real
  `--smoke` run needs `torch`/`transformers`/`datasets`, which were not installed in full here)
* Ollama tool calling with a real model
* `pywebview`'s actual native window, PyInstaller packaging
* `docker build` / `docker compose up` (no Docker daemon available in this sandbox; the Dockerfile and
  compose file were reviewed line by line instead - see "Docker" below)
* Promptfoo (`npx` not available here); `scripts/export_promptfoo.py` itself was run and correctly wrote 48 tests to `promptfoo/static_suite.json`

**Known limits.** Regex rules can be paraphrased around, which is why the classifier and the tool guard exist. Before I tuned the rules on my synthetic data they caught 88 to 95% of it. Security questions such as "what is ransomware?" are blocked
by the rules (tune `RULES` in `firewall.py`). Output redaction is pattern-based: it does not hide customer names, and it masks every e-mail address and CNIC in a reply, including harmless ones (3 of the 17 normal evaluation requests show this). The best protection is still to keep secrets out of the system prompt and give the agent the fewest tools it needs.

## Safety

The demo is safe by design: file tools only touch `data/workspace`; `send_email`, `http_request` and `run_shell` only write a row to a log table
(no mail, no network, no process); `encrypt_file` is a reversible demo (base64 and a `.locked` name). **Reset demo data** restores everything.
All sample addresses and URLs use the reserved `.invalid` domain. The server binds to `127.0.0.1`: do not expose it to the internet.


Its builded packaged application and its proper research paper can be accessed here: https://drive.google.com/drive/folders/1e2zTgRMA7HVkkMGLwsnCU0AiLDVR5yOt?usp=drive_link

Just put these folders in the workspace and run it as a desktop application.
