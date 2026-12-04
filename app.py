from flask import Flask, request, render_template, jsonify
import joblib
import json
import numpy as np
import pandas as pd
from urllib.parse import urlparse
import requests

# Feature extractor
from features import extract_features_live

app = Flask(__name__)

MODEL_FILE = "model.joblib"
FEATURES_FILE = "feature_names.json"
STATS_FILE = "feature_stats.json"

model = joblib.load(MODEL_FILE)

with open(FEATURES_FILE, "r") as f:
    FEATURE_ORDER = json.load(f)

with open(STATS_FILE, "r") as f:
    FEATURE_STATS = json.load(f)

# -----------------------------------
# TRUSTED DOMAIN WHITELIST
# -----------------------------------
WHITELIST = {
    "youtube.com",
    "google.com",
    "gmail.com",
    "drive.google.com",
    "github.com",
    "stackoverflow.com",
    "m.youtube.com",
    "youtu.be"
}


# -----------------------------------
# DOMAIN NORMALIZATION
# -----------------------------------
def normalize_domain(domain):
    """Normalize domains like www.youtube.com → youtube.com"""

    if domain is None:
        return ""

    domain = domain.lower().strip()

    # Remove port numbers (example.com:443)
    if ":" in domain:
        domain = domain.split(":")[0]

    # Remove leading "www."
    if domain.startswith("www."):
        domain = domain[4:]

    return domain


# -----------------------------------
# FEATURE NORMALIZATION
# -----------------------------------
def normalize(df):
    df = df.copy()
    for col in df.columns:
        mean = FEATURE_STATS["mean"].get(col, 0)
        std = FEATURE_STATS["std"].get(col, 1)
        if std == 0:
            std = 1
        df[col] = (df[col] - mean) / std
    return df


# -----------------------------------
# SAFETY LABEL
# -----------------------------------
def compute_safety_label(prob):
    if prob > 0.75:
        return "High Risk", int(prob * 100)
    elif prob > 0.40:
        return "Suspicious", int(prob * 100)
    else:
        return "Safe", int((1 - prob) * 100)


# -----------------------------------
# SIMPLE EXPLANATION
# -----------------------------------
def explain_top_features(df_row, top_n=5):
    abs_values = df_row.abs().sort_values(ascending=False)
    explanation = []

    for feat in abs_values.head(top_n).index:
        explanation.append({
            "feature": feat,
            "value": round(float(df_row[feat]), 3),
            "friendly_reason": "This feature influenced the decision."
        })

    return explanation


# -----------------------------------
# HTTP STATUS CODE
# -----------------------------------
def get_status_code(url):
    try:
        # Normal SSL verification (YouTube rejects verify=False)
        resp = requests.get(url, timeout=5)
        return resp.status_code
    except:
        return -1


# -----------------------------------
# MAIN ROUTE
# -----------------------------------
@app.route("/", methods=["GET", "POST"])
def home():
    if request.method == "POST":
        url = request.form.get("url", "").strip()

        # Auto-add https:// if missing
        if not url.startswith("http://") and not url.startswith("https://"):
            url = "https://" + url

        # Get status code
        status_code = get_status_code(url)

        parsed = urlparse(url)
        raw_domain = parsed.netloc

        # Normalize domain
        normalized_domain = normalize_domain(raw_domain)

        # -------- FEATURE EXTRACTION --------
        feats = extract_features_live(url)
        feats["normalized_domain"] = normalized_domain

        raw_df = pd.DataFrame([feats])
        df = raw_df.reindex(columns=FEATURE_ORDER, fill_value=0)

        # Normalize features
        df_norm = normalize(df)

        # -------- WHITELIST OVERRIDE --------
        if normalized_domain in WHITELIST:
            predicted_label = 0          # Legitimate
            predicted_prob = 0.05        # Very safe
            safety_label = "Safe"
            safety_score = 95

        else:
            # -------- MODEL PREDICTION --------
            predicted_label = model.predict(df_norm)[0]
            predicted_prob = model.predict_proba(df_norm)[0][1]
            safety_label, safety_score = compute_safety_label(predicted_prob)

        explanation = explain_top_features(df_norm.iloc[0])

        return render_template(
            "index.html",
            result=("Legitimate" if predicted_label == 0 else "Phishing"),
            predicted_label=predicted_label,
            predicted_prob=predicted_prob,
            safety_label=safety_label,
            safety_score=safety_score,
            features=feats,
            explanation=explanation,
            domain_info=(normalized_domain, parsed.scheme),
            status_code=status_code,
            url_preview=url
        )

    return render_template("index.html", url_preview=None)


# -----------------------------------
# FEEDBACK ENDPOINT
# -----------------------------------
@app.route("/feedback", methods=["POST"])
def feedback():
    try:
        data = request.get_json()
        entry = {
            "url": data.get("url", ""),
            "correct": data.get("correct", False)
        }

        # Append to feedback_log.json
        with open("feedback_log.json", "a") as f:
            json.dump(entry, f)
            f.write("\n")

        return jsonify({"ok": True})

    except Exception as e:
        return jsonify({"ok": False, "error": str(e)})


if __name__ == "__main__":
    app.run(debug=False, use_reloader=False)