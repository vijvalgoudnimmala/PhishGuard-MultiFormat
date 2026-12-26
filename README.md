# PhishGuard — Multi-Format Phishing & Quishing Detection System

Static, execution-free detection engine for **DOCX, XLSX, PDF, HTML, and QR Codes** built on the methodology of **CIC-Trap4Phish** (`arXiv:2602.09015v3`, UNB CIC, Feb 2026), extended with SHAP explainability, Indian UPI QR intent checks, and downloadable PDF security reports.

## Key Features
- **Unified magic-byte router (`src/engine.py`)** — identifies files from binary headers rather than trusting extensions.
- **5 static, zero-execution extractors (`src/extractors/`):**
  - **DOCX (10 features)** & **XLSX (10 features)** — macros, DDE, OLE objects, remote templates, entropy, XML structure.
  - **PDF (10 features)** — stream entropy, filter counts, header validity, object/stream balance, XMP metadata.
  - **HTML (13 features)** — forms, inline JS entropy, URL punctuation/digit counts, internal vs. external links.
  - **QR Code** — OpenCV decoding → **UPI intent (`upi://pay?...`) risk check** or **URL-only lexical XGBoost + SHAP**.
- **Model comparison & explainability:** Decision Tree, Random Forest, and XGBoost baselines with ROC-AUC, PR-AUC, 5-fold CV, and SHAP feature importance (`reports/`).
- **FastAPI service (`backend/main.py`)** — `/scan`, `/scan/report` (ReportLab PDF download), `/metrics`, `/health`.

## Research Note (Why Independent Validation Matters)
In `CIC-Trap4Phish`, benign Word/Excel files came from Google/Wikipedia and synthetic scripts while malicious samples came from MalwareBazaar—inflating reported F1 to ~0.999–1.000. Our URL experiments explicitly separate **webpage-derived features** from **pure URL-string lexical features** so the deployed scanner works safely *before* loading an untrusted link.

## Run Locally
```bash
pip install -r requirements.txt
export PHISHGUARD_MODELS_DIR=./models   # path to saved .joblib models
uvicorn backend.main:app --reload
