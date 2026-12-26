import os, random, joblib
import pandas as pd
from ucimlrepo import fetch_ucirepo
from sklearn.calibration import CalibratedClassifierCV
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, roc_auc_score
from xgboost import XGBClassifier

from src.extractors.qr_scanner import extract_url_features

random.seed(42)
MODEL_OUT = "/content/drive/MyDrive/phishguard/models/url_lexical_xgb.joblib"

print("Loading PhiUSIIL dataset...")
ds = fetch_ucirepo(id=967)
df = pd.concat([ds.data.features, ds.data.targets], axis=1)[["URL", "label"]].dropna()

# Augment 30% of benign URLs with realistic paths & query strings
benign_paths = [
    "/", "/about", "/contact", "/events/2026", "/docs/guide",
    "/?verify=CARD-2026-AB12", "/?id=48291", "/profile?user=student12",
    "/search?q=python", "/verify?code=NC-1-XYZ", "/membership/card"
]
benign_sample = df[df["label"] == 1].sample(frac=0.30, random_state=42).copy()
benign_sample["URL"] = benign_sample["URL"].apply(
    lambda u: str(u).rstrip("/") + random.choice(benign_paths)
)
df_aug = pd.concat([df, benign_sample], ignore_index=True)

X = pd.DataFrame([extract_url_features(u) for u in df_aug["URL"]])
y = df_aug["label"]
X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)

base_xgb = XGBClassifier(
    n_estimators=250, learning_rate=0.08, max_depth=5,
    eval_metric="logloss", random_state=42, n_jobs=-1
)
model = CalibratedClassifierCV(base_xgb, method="sigmoid", cv=3)
model.fit(X_tr, y_tr)

probs = model.predict_proba(X_te)[:, 1]
print(f"ROC-AUC: {roc_auc_score(y_te, probs):.4f}")
print(classification_report(y_te, (probs >= 0.5).astype(int), digits=4))

os.makedirs(os.path.dirname(MODEL_OUT), exist_ok=True)
joblib.dump(model, MODEL_OUT)
print("Saved ->", MODEL_OUT)

tests = [
    "https://navigatorkmce.netlify.app/?verify=NC-1-MSTWQNBN",
    "http://192.168.1.55/secure-bank-kyc-login-verify-account/update?id=948321",
    "https://www.google.com/search?q=phishguard",
]
print("\n=== Sanity Check ===")
for u in tests:
    p_legit = float(model.predict_proba(pd.DataFrame([extract_url_features(u)]))[0, 1])
    print(f"Risk {round((1.0 - p_legit) * 100, 2):5.1f}/100 | {u}")
