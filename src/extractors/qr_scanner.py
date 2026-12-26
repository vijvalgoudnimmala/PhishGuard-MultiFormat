import math
import re
from urllib.parse import urlparse, parse_qs
import cv2
import numpy as np
import pandas as pd
import joblib
import shap

SUSPICIOUS_WORDS = [
    'login', 'verify', 'update', 'secure', 'account', 'bank',
    'kyc', 'pay', 'confirm', 'signin', 'refund', 'reward', 'urgent'
]
SHORTENERS = ('bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'cutt.ly', 'rb.gy', 'is.gd')

def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)

def extract_url_features(url: str) -> dict:
    url = str(url).strip()
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = parsed.netloc.lower()
    path = parsed.path
    query = parsed.query

    digits = sum(c.isdigit() for c in url)
    letters = sum(c.isalpha() for c in url)
    specials = len(url) - digits - letters

    return {
        "url_len": len(url),
        "host_len": len(host),
        "path_len": len(path),
        "query_len": len(query),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "slash_count": url.count("/"),
        "at_count": url.count("@"),
        "question_count": url.count("?"),
        "amp_count": url.count("&"),
        "eq_count": url.count("="),
        "digit_ratio": digits / max(len(url), 1),
        "special_ratio": specials / max(len(url), 1),
        "subdomain_count": max(host.count(".") - 1, 0),
        "is_https": int(url.lower().startswith("https://")),
        "has_ip": int(bool(re.search(r'(\d{1,3}\.){3}\d{1,3}', host))),
        "is_shortener": int(any(s in host for s in SHORTENERS)),
        "suspicious_word_count": sum(w in url.lower() for w in SUSPICIOUS_WORDS),
        "url_entropy": _shannon_entropy(url),
        "host_entropy": _shannon_entropy(host),
    }

def analyze_upi_payload(payload: str) -> dict:
    parsed = urlparse(payload)
    params = parse_qs(parsed.query)
    pa = params.get("pa", [""])[0]
    pn = params.get("pn", [""])[0]
    am = params.get("am", [""])[0]
    tn = params.get("tn", [""])[0].lower()

    indicators = []
    score = 10  # baseline caution for payment QR

    if not pn:
        indicators.append("Missing payee name (pn)")
        score += 20
    if am:
        indicators.append(f"Pre-filled payment amount detected (₹{am})")
        score += 25
    if any(w in tn for w in ['kyc', 'refund', 'cashback', 'lottery', 'prize', 'verify', 'urgent']):
        indicators.append(f"Suspicious transaction note: '{tn}'")
        score += 35
    if not re.match(r'^[\w.\-]+@[\w]+$', pa):
        indicators.append(f"Unusual UPI VPA format: '{pa}'")
        score += 25

    score = min(score, 100)
    verdict = "Malicious" if score >= 70 else ("Suspicious" if score >= 35 else "Benign")
    return {
        "payload_type": "UPI_PAYMENT",
        "payload": payload,
        "payee_vpa": pa,
        "payee_name": pn or "(missing)",
        "amount": am or "(user enters)",
        "risk_score": score,
        "verdict": verdict,
        "observed_indicators": indicators or ["Standard UPI format; still verify payee name before paying."],
    }

def decode_qr(image_path: str) -> str:
    img = cv2.imread(image_path)
    if img is None:
        raise ValueError(f"Could not read image: {image_path}")
    detector = cv2.QRCodeDetector()
    data, _, _ = detector.detectAndDecode(img)
    return data.strip()

def scan_qr(image_path: str, model_path: str = "/content/drive/MyDrive/phishguard/models/url_lexical_xgb.joblib") -> dict:
    payload = decode_qr(image_path)
    if not payload:
        return {
            "payload_type": "UNREADABLE",
            "verdict": "Suspicious",
            "risk_score": 50,
            "observed_indicators": ["No readable QR payload found; image may be blurred or tampered."]
        }

    # Handle Indian UPI payment QR codes safely
    if payload.lower().startswith("upi://"):
        return analyze_upi_payload(payload)

    # Otherwise treat as URL / text link and score with XGBoost + SHAP
    feats = extract_url_features(payload)
    X_one = pd.DataFrame([feats])

    model = joblib.load(model_path)
    prob_legit = float(model.predict_proba(X_one)[0, 1])
    risk_score = round((1.0 - prob_legit) * 100, 2)

    base_model = model.calibrated_classifiers_[0].estimator if hasattr(model, "calibrated_classifiers_") else model; explainer = shap.TreeExplainer(base_model)
    sv = explainer.shap_values(X_one)[0]
    # Negative SHAP pushes toward class 0 (phishing)
    top_idx = np.argsort(sv)[:3]
    top_reasons = [
        f"{X_one.columns[i]}={X_one.iloc[0, i]:.3f} (risk impact: {abs(float(sv[i])):.3f})"
        for i in top_idx if sv[i] < 0
    ]

    if risk_score >= 70:
        verdict = "Malicious"
    elif risk_score >= 35:
        verdict = "Suspicious"
    else:
        verdict = "Benign"

    return {
        "payload_type": "URL",
        "payload": payload,
        "verdict": verdict,
        "risk_score": risk_score,
        "model_confidence_legit": round(prob_legit, 4),
        "top_risk_indicators": top_reasons or ["No strong phishing indicators detected."],
        "extracted_features": feats,
    }
