# Contributing to LureLens by CaspCore

Thank you for helping improve defensive human-layer security tooling.

## Guidelines
1. **Strictly Defensive:** Pull requests containing offensive phishing templates for live delivery, credential-harvesting infrastructure, or deceptive automation will be rejected.
2. **Privacy & Anonymization:** Never commit real victim emails, phone numbers, IBANs, or credentials. All test fixtures and evaluation samples must be synthetic or fully anonymized.
3. **Deterministic & Explainable:** Detection rules must provide clear human-readable reasons, Cialdini/psychological mappings, and MITRE ATT&CK alignment.
4. **Verification:** Before submitting a PR, ensure both backend tests and the frontend production build pass:

```powershell
.\.venv\Scripts\pytest.exe backend\tests\test_lurelens.py -v
npm --prefix frontend run build
```
