# LureLens by CaspCore

**Local-First Social Engineering Detection, Prevention & Defense Platform**

LureLens is the pre-click, human-layer & communication threat defense counterpart to **TraceGraph by CaspCore**. It runs 100% locally on Windows (`127.0.0.1:8742`) with zero telemetry, PII masking enabled by default, and deterministic multi-language (`AZ`, `RU`, `EN`) analysis across 17 digital, physical, and hybrid social engineering vectors.

---

## Download for Windows (`.exe`)

Pre-built standalone Windows packages (include the Python detection engine, React UI, and offline watchlist — no Python or Node.js installation required):

| Package | Description | Direct Download |
| --- | --- | --- |
| **Windows Installer (`.exe`)** | Standard NSIS setup wizard with Start Menu & Desktop shortcuts | [Download `LureLens-Setup-1.2.0.exe`](https://github.com/MuradxPulsar/lurelens/releases/latest/download/LureLens-Setup-1.2.0.exe) |
| **Windows Portable (`.exe`)** | Single self-contained executable — run immediately without installing | [Download `LureLens-1.2.0-portable.exe`](https://github.com/MuradxPulsar/lurelens/releases/latest/download/LureLens-1.2.0-portable.exe) |
| **All Releases** | Release notes and checksums | [View Latest Release](https://github.com/MuradxPulsar/lurelens/releases/latest) |

---

## Key Capabilities & Unified 5-Layer Output

Every analysis module returns a standardized 5-layer forensic output:
1. **Detection:** Technical indicators, header/URL/file telemetry, language detection, and itemized findings.
2. **Manipulation Map:** Deterministic scoring across 7 Cialdini principles (`authority`, `urgency`, `scarcity`, `reciprocity`, `social_proof`, `liking`, `commitment`) plus `fear`, `reward`, and `curiosity`, with exact inline highlighted spans.
3. **Verdict:** Human Risk Score (`0–100`), severity (`CLEAN`, `SUSPICIOUS`, `HIGH RISK`, `CRITICAL`), confidence score, explanation, and MITRE ATT&CK mapping.
4. **Playbook:** Second-channel `Verify-First` script + code-word suggestion and 5 victim-action branches (`I clicked`, `I entered a password`, `I opened a file`, `I sent money`, `I gave info by phone`).
5. **Learning:** Auto-generated *"Would you fall for it?"* quiz scenario built directly from the analyzed sample.

---

## Module Inventory (17 Modules)

### A. Digital Attack Modules
1. **Email Forensics & Live Mail Defense:** Manual `.eml`/RFC-5322 parsing, `SPF`/`DKIM`/`DMARC` alignment, `Received` hop chain, Display-Name spoofing, lookalike domains, clone-phishing checks, URL & attachment triage, plus **Live IMAP Inbox Monitoring** (Gmail/Outlook/Yandex/Mail.ru read-only `BODY.PEEK[]` polling) and **Local `.eml` Folder Watcher**.
2. **Messages & Smishing (SMS, WhatsApp, Telegram, DM):** Fake courier/customs/tax/job/investment/romance templates, short-links, and 4-stage *"Pig-Butchering"* classifier.
3. **Vishing & Callback Phishing (TOAD):** Call transcript/notes analysis + live *"red flags during the call"* checklist.
4. **Payload & QR (Quishing):** Local `jsQR` decoding + zero-execution URL deconstruction.
5. **Fake Login Page Analysis:** Static HTML/URL inspection for password/OTP fields, brand impersonation, form-action mismatch, and IDN/homoglyphs.
6. **Attachment Static Inspection:** SHA-256/MD5, double extensions, Unicode RLO (`U+202E`), magic-byte vs. extension mismatch, HTML smuggling (`atob`/`Blob`), password-protected/dangerous ZIP inspection.
7. **BEC & Invoice Fraud:** IBAN/beneficiary change requests, *"CEO urgent transfer"*, vendor impersonation, and payment pressure.
8. **Tech-Support Scam / Scareware:** Fake antivirus/OS alert detection, callback phone numbers, and remote-access tool (`AnyDesk`/`TeamViewer`) lures.
9. **Sextortion & Blackmail:** Automated template recognition + calm defensive step-by-step playbook.
10. **MFA Fatigue Analyzer:** CSV/JSON authentication log parsing for push bombing bursts, off-hours prompts (`00:00–05:59`), and impossible travel.
11. **Deepfake Voice/Video Protocol:** Transparently states detector limitations (no synthetic AI detector claims) and provides second-channel callback, team code-word, challenge questions, and observable-signs checklist.
12. **AI-Written Phishing Signal:** Weak supporting stylistic signal only (capped, never used as the sole verdict).

### B. Physical & Hybrid Modules (Decision Support)
13. **Tailgating & Physical Impersonation:** Verification script and incident scoring.
14. **Baiting (Found USB):** *"I found a USB"* containment wizard and incident form.
15. **Pretexting by Phone:** *"Can this question be answered?"* sensitive-info classifier (`DO_NOT_ANSWER`, `VERIFY_FIRST`, `SAFE_PUBLIC`).
16. **Insider Manipulation / Quid Pro Quo:** Policy-bypass inducement detection and confidential escalation path.
17. **Organization Physical-Security Audit:** Facility posture checklist (`0–100`) covering badge control, clean desk, privacy screens, shredders, and USB port locks.

### C. Azerbaijan Ecosystem & Intelligence
- **Brand & Institution Watchlist:** Kapital Bank / Birbank, ABB, PASHA Bank, Leobank, Azərpoçt, ASAN Imza, e-Gov / myGov, DGK / SmartCustoms, Taxes.gov.az, Azercell, Bakcell, Nar, Bolt, Wolt, plus global brands.
- **Homoglyph / IDN / Punycode Detector:** Latin, Cyrillic, and Azerbaijani (`ə ı ö ü ç ş ğ`) confusables + Levenshtein distance.
- **Campaign Correlation & IOC Export:** Relationship graph clustering shared domains/senders/phones/IBANs; export to `STIX 2.1`, `CSV`, `JSON`, and blocklists; editable `CERT.az`, Registrar, and Hosting takedown letters.
- **Training & Localization:** Interactive quiz simulator, 17-attack Technique Library, and `AZ` / `EN` / `RU` UI switching.

---

## Screenshots

| Overview & Metrics | Live IMAP Inbox Monitor |
| --- | --- |
| ![Overview](docs/screenshots/overview.png) | ![Live IMAP Monitor](docs/screenshots/live_imap_monitor.png) |

| 5-Layer Email Analysis | Campaign Graph |
| --- | --- |
| ![Email 5-Layer](docs/screenshots/email_5layer.png) | ![Campaigns](docs/screenshots/campaign_graph.png) |

---

## Evaluation Summary (`n = 120`, Synthetic AZ/RU/EN Dataset)

Evaluated via `eval/evaluate.py` on 120 balanced samples (60 malicious, 60 legitimate across `AZ`, `RU`, `EN`):
- **Accuracy:** `99.17%` (`119 / 120`)
- **Precision:** `100.00%` (`FP = 0`)
- **Recall:** `98.33%` (`TP = 59`, `FN = 1`)
- **F1 Score:** `99.16%`

See `eval/README.md`, `eval/results.json`, and `eval/confusion_matrix.png` for full breakdowns and limitations.

---

## Architecture

```
LureLens/
├── backend/         # FastAPI local engine (127.0.0.1:8742), SQLite, ReportLab PDF, CLI
├── frontend/        # React 18 + TypeScript + Vite + Tailwind CSS workbench (AZ/EN/RU)
├── electron/        # Electron desktop shell + NSIS / portable Windows packager
├── extension/       # Chromium Manifest V3 pre-click guard extension
├── eval/            # 120-sample labeled AZ/RU/EN evaluation suite & confusion matrix
├── samples/         # Safe synthetic demonstration fixtures (.eml, QR .png)
└── docs/            # Academic deliverables (.docx, .pptx, screenshots, demo script)
```

---

## Installation & Build

### Option 1: Windows Installer / Portable
Download `LureLens-Setup-1.2.0.exe` or `LureLens-1.2.0-portable.exe` from Releases. The desktop app automatically starts and stops the bundled local engine.

### Option 2: Run from Source (Windows)
```powershell
uv venv --python 3.12 .venv
uv pip install --python .venv\Scripts\python.exe -r backend\requirements.txt
npm --prefix frontend install
npm --prefix frontend run build
.\.venv\Scripts\python.exe backend\main.py
```

### Build Windows `.exe` Installer & Portable
```powershell
npm --prefix electron install
npm run package
```

### Run Tests & Evaluation
```powershell
npm test
```

### Browser Extension (`extension/`)
1. Open `brave://extensions` or `chrome://extensions`.
2. Enable **Developer mode**, click **Load unpacked**, and select `extension/`.

---

## Ethics & Limitations
- **Strictly Defensive:** LureLens does not send phishing emails, harvest credentials, or perform offensive exploitation.
- **No Unreliable Deepfake Claims:** Voice/video deepfake defense relies on procedural out-of-band verification rather than fragile acoustic classifiers.
- **Weak AI Phishing Signal:** Stylistic phrasing is weighted strictly as a minor supporting cue, never as a standalone verdict.
- **Local Privacy:** PII (IBANs, card numbers, phone numbers, email local parts) is masked by default before storage and export.

## Roadmap
- Native Tauri/Rust sidecar option for smaller binary footprint
- Automated YARA rule generation for attachments
- Shared team awareness leaderboard export
