import hashlib
import os
import zipfile
from datetime import datetime, timezone
import joblib
import pandas as pd

from src.extractors.docx_extractor import extract_docx_features
from src.extractors.xlsx_extractor import extract_xlsx_features
from src.extractors.pdf_extractor import extract_pdf_features
from src.extractors.html_extractor import extract_html_features
from src.extractors.qr_scanner import scan_qr

DEFAULT_MODELS_DIR = "/content/drive/MyDrive/phishguard/models"

def compute_sha256(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def detect_file_type(file_path: str) -> str:
    """Magic-byte identification — never trust filename extension alone."""
    with open(file_path, "rb") as f:
        head = f.read(2048)

    if head.startswith(b"%PDF-"):
        return "PDF"
    if head.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"BM")) or (head[:4] == b"RIFF" and b"WEBP" in head[:16]):
        return "QR"
    if head.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(file_path, "r") as z:
                names = [n.lower() for n in z.namelist()]
                if any(n.startswith("word/") for n in names):
                    return "DOCX"
                if any(n.startswith("xl/") for n in names):
                    return "XLSX"
        except zipfile.BadZipFile:
            pass
    head_low = head.lower()
    if any(tok in head_low for tok in (b"<!doctype html", b"<html", b"<script", b"<form", b"<body")):
        return "HTML"

    # Fallback by extension only if magic bytes are inconclusive
    ext = os.path.splitext(file_path)[1].lower()
    return {".pdf": "PDF", ".docx": "DOCX", ".xlsx": "XLSX", ".html": "HTML", ".htm": "HTML",
            ".png": "QR", ".jpg": "QR", ".jpeg": "QR", ".webp": "QR"}.get(ext, "UNKNOWN")

def _observed_indicators(file_type: str, feats: dict) -> tuple[list[str], int]:
    """Extract factual static indicators and a transparent rule-based fallback score."""
    flags, rule_score = [], 0

    if file_type == "DOCX":
        if feats.get("macro_present"): flags.append("Embedded VBA macro detected"); rule_score += 45
        if feats.get("dde_present"): flags.append("DDE command execution pattern detected"); rule_score += 40
        if feats.get("ole_object_count", 0) > 0: flags.append(f"Embedded OLE objects: {feats['ole_object_count']}"); rule_score += 25
        if feats.get("vba_keywords_count", 0) > 0: flags.append(f"Suspicious VBA keywords: {feats['vba_keywords_count']}"); rule_score += 25
        if feats.get("entropy", 0) > 7.5: flags.append(f"High file entropy ({feats['entropy']})"); rule_score += 15

    elif file_type == "XLSX":
        if feats.get("remote_template_present"): flags.append("Remote external template reference detected"); rule_score += 45
        if feats.get("macro_chr_count", 0) > 0: flags.append(f"Obfuscated Chr/ChrW calls in macro: {feats['macro_chr_count']}"); rule_score += 35
        if feats.get("macro_max_line_length", 0) > 200: flags.append(f"Long concatenated macro line ({feats['macro_max_line_length']} chars)"); rule_score += 25
        if feats.get("macro_token_count", 0) > 0: flags.append(f"VBA macro tokens present: {feats['macro_token_count']}"); rule_score += 25

    elif file_type == "PDF":
        if not feats.get("valid_pdf_header"): flags.append("Invalid or malformed PDF header"); rule_score += 35
        if feats.get("stream_count") != feats.get("endstream_count"): flags.append("Mismatched stream/endstream markers"); rule_score += 30
        if feats.get("entropy_of_streams", 0) > 7.5: flags.append(f"High stream entropy ({feats['entropy_of_streams']})"); rule_score += 20
        if feats.get("text_length", 0) < 20 and feats.get("file_size", 0) > 10000: flags.append("Very low extractable text (possible image/obfuscated PDF)"); rule_score += 20

    elif file_type == "HTML":
        if feats.get("form_count", 0) > 0: flags.append(f"Contains {feats['form_count']} HTML form(s) (possible credential harvest)"); rule_score += 25
        if feats.get("embedded_js_count", 0) > 0: flags.append(f"Inline JavaScript blocks: {feats['embedded_js_count']}"); rule_score += 20
        if feats.get("script_entropy", 0) > 5.0: flags.append(f"Elevated JS entropy ({feats['script_entropy']}) — possible obfuscation"); rule_score += 25
        if feats.get("external_link_count", 0) > feats.get("internal_link_count", 0) + 2: flags.append("Heavy external link redirection"); rule_score += 20
        if feats.get("url_digit_count", 0) > 15: flags.append(f"High digit count in URLs ({feats['url_digit_count']})"); rule_score += 15

    return flags, min(rule_score, 100)

def _score_to_verdict(score: float) -> str:
    if score >= 70:
        return "Malicious"
    if score >= 35:
        return "Suspicious"
    return "Benign"

def analyze_file(file_path: str, models_dir: str = DEFAULT_MODELS_DIR) -> dict:
    file_type = detect_file_type(file_path)
    base = {
        "file_name": os.path.basename(file_path),
        "file_size_bytes": os.path.getsize(file_path),
        "sha256": compute_sha256(file_path),
        "detected_type": file_type,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }

    if file_type == "UNKNOWN":
        return {**base, "verdict": "Suspicious", "risk_score": 50.0,
                "scoring_mode": "unsupported_format", "model_confidence": None,
                "observed_indicators": ["Unrecognized file format — manual review recommended."],
                "extracted_features": {}}

    if file_type == "QR":
        qr_res = scan_qr(file_path, model_path=os.path.join(models_dir, "url_lexical_xgb.joblib"))
        return {
            **base,
            "verdict": qr_res["verdict"],
            "risk_score": float(qr_res["risk_score"]),
            "scoring_mode": qr_res["payload_type"],
            "model_confidence": qr_res.get("model_confidence_legit"),
            "decoded_payload": qr_res.get("payload"),
            "observed_indicators": qr_res.get("top_risk_indicators") or qr_res.get("observed_indicators", []),
            "extracted_features": qr_res.get("extracted_features", {}),
        }

    extractors = {
        "DOCX": extract_docx_features,
        "XLSX": extract_xlsx_features,
        "PDF": extract_pdf_features,
        "HTML": extract_html_features,
    }
    feats = extractors[file_type](file_path)
    flags, rule_score = _observed_indicators(file_type, feats)

    # Use trained ML model if present; otherwise transparently report static rule score
    model_path = os.path.join(models_dir, f"{file_type.lower()}_xgboost.joblib")
    if os.path.exists(model_path):
        clf = joblib.load(model_path)
        X_one = pd.DataFrame([feats])
        prob_mal = float(clf.predict_proba(X_one)[0, 1])
        risk_score = round(prob_mal * 100, 2)
        scoring_mode = "ml_xgboost"
        model_conf = round(prob_mal, 4)
    else:
        risk_score = float(rule_score)
        scoring_mode = "static_indicators_only (train ML model to enable)"
        model_conf = None

    return {
        **base,
        "verdict": _score_to_verdict(risk_score),
        "risk_score": risk_score,
        "scoring_mode": scoring_mode,
        "model_confidence": model_conf,
        "observed_indicators": flags or ["No suspicious static indicators detected."],
        "extracted_features": feats,
    }
