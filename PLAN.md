# LureLens by CaspCore — Implementation Plan

## Architecture
- **Engine (`backend/`):** Python 3.12 + FastAPI (`127.0.0.1:8742`) running 100% locally with SQLite persistence (`backend/lurelens.db`), optional localhost token protection, PII masking by default, and offline-first deterministic detection across AZ, RU, and EN.
- **Workbench (`frontend/`):** React 18 + TypeScript + Vite 5 + Tailwind CSS 3 (`#0B0E14` / `#11151C` / `#161B24` / `#3B82F6`), multi-language (`AZ`, `EN`, `RU`), reusing TraceGraph animations (`CaspCoreSplash`, `CaspCoreMiniSpinner`, subtle surface transitions, pulse indicators) with `prefers-reduced-motion` and a Settings animation toggle.
- **Browser Companion (`extension/`):** Manifest V3 Chromium extension checking pages/links against `http://127.0.0.1:8742` with offline heuristic fallback.
- **CLI (`backend/cli.py`):** Local CLI for headless email, text, URL, file analysis, and IOC export.
- **Desktop Packaging (`electron/`):** PyInstaller-bundled `lurelens-engine.exe` wrapped in Electron (`electron-builder`) producing both an NSIS installer (`LureLens-Setup-1.0.0.exe`) and a portable executable.

## Unified 5-Layer Analysis Schema
Every analysis module returns:
1. `detection`: technical indicators, language (`AZ`/`RU`/`EN`), findings, IOCs, masking status.
2. `manipulation_map`: 0–100 scores for 7 Cialdini principles (`authority`, `urgency`, `scarcity`, `reciprocity`, `social_proof`, `liking`, `commitment`) + `fear`, `reward`, `curiosity`, plus exact highlighted spans.
3. `verdict`: Human Risk Score `0–100`, label (`CLEAN`, `SUSPICIOUS`, `HIGH RISK`, `CRITICAL`), `confidence`, `explanation`, and `mitre_techniques`.
4. `playbook`: 5 response branches (`clicked`, `entered_password`, `opened_file`, `sent_money`, `gave_info_phone`) + `verify_first` second-channel script and code-word generator.
5. `learning`: auto-generated `"Would you fall for it?"` quiz item derived from the analyzed sample.

## Module Inventory (17 Attack & Defense Modules)
- **Digital (1–12):** Email Forensics (incl. clone-phishing similarity), Messages/Smishing/Pig-Butchering, Vishing & TOAD Callback, Payload & QR (Quishing), Fake Login Page Analyzer, Attachment Static Analysis, BEC & Invoice Fraud, Tech-Support/Scareware, Sextortion/Blackmail, MFA Fatigue Log Analyzer, Deepfake Verification Protocol, AI-Written Phishing (weak supporting signal only).
- **Physical & Hybrid (13–17):** Tailgating/Impersonation, Baiting ("I found a USB" wizard), Phone Pretext Classifier, Insider Manipulation/Quid Pro Quo, Organization Physical-Security Audit Checklist.
- **Intelligence & Local Context:** Azerbaijan Brand/Institution Watchlist (`Kapital Bank`, `ABB`, `Pasha Bank`, `Leobank`, `Azərpoçt`, `ASAN`, `e-Gov`, `DGK`, `Azercell`, `Bakcell`, `Nar`, `Bolt`, `Wolt`), Homoglyph/IDN detector, Campaign Correlation Graph, CSV/JSON/STIX 2.1 IOC & blocklist export, Takedown/CERT.az Report Templates, Organization Department Dashboard, Training Simulator & Technique Library.

## Execution Phases
- Phase 0: Git init, `PLAN.md`, dependencies (`pyinstaller`, `python-docx`, `python-pptx`, `matplotlib`).
- Phase 1: Unified 5-layer schema, PII masking, expanded AZ watchlist, AZ/RU/EN Cialdini engine.
- Phase 2: All 17 digital/physical modules, campaign correlation, STIX 2.1, takedown templates, CLI.
- Phase 3: AZ/EN/RU frontend UI, TraceGraph animations + new visualizations, all module screens.
- Phase 4: 120-sample labeled evaluation dataset (`/eval`), honest metrics & confusion matrix, full unit tests.
- Phase 5: PyInstaller + Electron NSIS & portable `.exe` packaging, GitHub docs & CI/Release workflows.
- Phase 6: Live screenshots, Azerbaijani academic `.docx`, `.pptx`, and 5-minute demo script (`/docs`).
