# LureLens Evaluation Dataset (`/eval`)

## Dataset Construction Methodology
- **Total samples:** 120 synthetic and fully anonymized cases (zero real victim PII or live credentials).
- **Class balance:** 60 malicious social engineering samples (`label = 1`) and 60 legitimate benign communications (`label = 0`), including challenging borderline legitimate notices (IT maintenance alerts, bank statements, courier delivery confirmations without payment lures).
- **Language coverage:** Balanced across Azerbaijani (`AZ`), Russian (`RU`), and English (`EN`).
- **Channel coverage:** `email` (`.eml`-formatted headers + body), `messages` (`sms`, `whatsapp`, `telegram`), `vishing` (transcripts), `bec` (invoice/IBAN requests), `scareware` (fake popups), and `sextortion` (extortion templates).

## Running Evaluation

```powershell
.venv\Scripts\python.exe eval\evaluate.py
```

Outputs real measured metrics to `eval/results.json` and `eval/confusion_matrix.png`.
