import json
import os
import tempfile
from pathlib import Path
from fastapi import FastAPI, File, UploadFile, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from src.engine import analyze_file
from src.report_generator import generate_pdf_report

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB limit
MODELS_DIR = os.getenv("PHISHGUARD_MODELS_DIR", "/content/drive/MyDrive/phishguard/models")
REPORTS_DIR = Path("reports")

app = FastAPI(
    title="PhishGuard API",
    description="Multi-format static phishing & quishing detection engine (based on CIC-Trap4Phish).",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def _cleanup_file(path: str):
    try:
        if path and os.path.exists(path):
            os.remove(path)
    except OSError:
        pass

async def _save_upload_safely(upload: UploadFile) -> str:
    data = await upload.read()
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds 10 MB limit.")

    suffix = os.path.splitext(upload.filename or "")[1]
    fd, tmp_path = tempfile.mkstemp(prefix="phishguard_", suffix=suffix)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return tmp_path

@app.get("/health")
def health():
    return {"status": "ok", "models_dir": MODELS_DIR}

@app.get("/metrics")
def get_metrics():
    """Returns saved benchmark JSON files for the React/Recharts dashboard."""
    output = {}
    for name in ("url_baseline_metrics.json", "url_lexical_metrics.json", "url_top12_features.json"):
        p = REPORTS_DIR / name
        if p.exists():
            with open(p, "r") as f:
                output[name.replace(".json", "")] = json.load(f)
    return output

@app.post("/scan")
async def scan_file(file: UploadFile = File(...)):
    tmp_path = await _save_upload_safely(file)
    try:
        result = analyze_file(tmp_path, models_dir=MODELS_DIR)
        result["file_name"] = file.filename or result["file_name"]
        return result
    finally:
        _cleanup_file(tmp_path)

@app.post("/scan/report")
async def scan_and_download_report(background_tasks: BackgroundTasks, file: UploadFile = File(...)):
    tmp_in = await _save_upload_safely(file)
    fd, tmp_pdf = tempfile.mkstemp(prefix="phishguard_report_", suffix=".pdf")
    os.close(fd)
    try:
        result = analyze_file(tmp_in, models_dir=MODELS_DIR)
        result["file_name"] = file.filename or result["file_name"]
        generate_pdf_report(result, tmp_pdf)
    finally:
        _cleanup_file(tmp_in)

    background_tasks.add_task(_cleanup_file, tmp_pdf)
    return FileResponse(
        tmp_pdf,
        media_type="application/pdf",
        filename=f"phishguard_report_{Path(file.filename or 'scan').stem}.pdf",
    )
