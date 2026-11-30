# Phishing & Scam Message Detector

> 🛡️ An intelligent web app that checks SMS, WhatsApp messages, and email bodies for phishing and scam indicators — built for the Indian context.

---

## Features

- 🤖 **ML Model** — TF-IDF + Naive Bayes trained on the UCI SMS Spam Collection augmented with 175 Indian-context scam and legitimate messages (KYC, UPI, OTP, lottery, courier, job scams)
- 🔗 **URL Heuristics** — detects IP-address hosts, suspicious TLDs (.xyz, .top, .click…), URL shorteners, missing HTTPS, suspicious keywords
- 📋 **Keyword Rules** — detects urgency language, OTP/PIN/CVV requests (with negation detection), prize/lottery wording, financial threats
- 🎯 **Fusion** — three signals combined into a single phishing score with risk level (Low / Medium / High)
- 🖥️ **Streamlit UI** — badge, confidence bar, warning list, model performance dashboard
- 🔒 **Privacy** — no message content is stored or logged; runs fully offline after setup

---

## Screenshot

> Run the app and take a screenshot of the Detector tab, then place it here as `docs/screenshots/01_home.png`.

---

## Quick Start

```bash
# 1. Create and activate a virtual environment
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate    # macOS/Linux

# 2. Install dependencies
pip install -r requirements.txt
python -m nltk.downloader punkt punkt_tab stopwords

# 3. Place the SMS Spam Collection in data/raw/
#    Download from: https://archive.ics.uci.edu/ml/datasets/SMS+Spam+Collection
#    or Kaggle:     https://www.kaggle.com/datasets/uciml/sms-spam-collection-dataset
#    File name:     SMSSpamCollection (tab-separated, no header) OR spam.csv

# 4. Train the model (produces models/ and reports/)
python train_model.py

# 5. Run unit tests
pytest -q

# 6. Run the 28 labelled test cases
python tests/run_test_cases.py

# 7. Launch the app
streamlit run app.py
```

---

## Project Structure

```
phishing-detector/
├── app.py                  # Streamlit UI (Member 3)
├── train_model.py          # ML training pipeline (Member 1)
├── detector.py             # predict() — combines all signals (Member 2)
├── url_features.py         # URL extraction & heuristics (Member 2)
├── indicators.py           # Rule-based text analysis (Member 2)
├── requirements.txt
├── src/
│   └── preprocessing.py   # clean_text() — shared by train & predict
├── data/
│   ├── raw/               # Place SMSSpamCollection or spam.csv here
│   ├── indian_scams.csv   # 175 Indian-context messages before cleaning
│   └── combined_dataset.csv  (produced by train_model.py)
├── models/
│   ├── model.pkl          (produced by train_model.py)
│   └── vectorizer.pkl     (produced by train_model.py)
├── reports/
│   ├── metrics.json
│   ├── model_comparison.csv
│   └── confusion_matrix_*.png
├── notebooks/
│   └── model_evaluation.ipynb
├── tests/
│   ├── test_cases.csv     # 28 labelled messages
│   ├── test_indicators.py
│   ├── test_url_features.py
│   ├── test_detector.py
│   └── run_test_cases.py
└── docs/
    ├── test_results.csv   (produced by run_test_cases.py)
    ├── report_outline.md
    ├── ppt_outline.md
    └── screenshots/
```

---

## How Detection Works

1. **Text preprocessing** (`src/preprocessing.py`): lowercase, replace URLs/emails/phones/amounts with tokens, remove stopwords, stem.
2. **TF-IDF + ML** (`train_model.py` / `detector.py`): bigram TF-IDF vectorisation → selected model's phishing probability.
3. **URL heuristics** (`url_features.py`): extract URLs from the message; score each on 10 features (IP host, TLD, shortener, HTTPS…).
4. **Keyword rules** (`indicators.py`): regex matching for urgency, OTP/PIN requests (with negation detection), prize/lottery, financial threats.
5. **Fusion** (`detector.py`): weighted combination + overrides → `phishing_score` → label + confidence + risk level.

---

## Evaluation Summary

| Model | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| Logistic Regression | 97.94% | 89.16% | 97.37% | 93.08% |
| Naive Bayes | 98.69% | 95.39% | 95.39% | 95.39% |

**Selected model:** Naive Bayes (highest phishing-class F1)

The combined detector correctly classified 26 of 28 labeled cases (92.9%).

---

## Team Roles

| Member | Role | Files |
|---|---|---|
| 1 | Data & ML | `src/preprocessing.py`, `train_model.py`, `data/indian_scams.csv`, `notebooks/`, `models/`, `reports/` |
| 2 | Backend | `detector.py`, `url_features.py`, `indicators.py` |
| 3 | Frontend, Testing, Docs | `app.py`, `tests/`, `docs/`, `README.md` |

---

## Limitations & Disclaimer

> ⚠️ **Advisory only.** This tool gives an automated estimate and **can be wrong**. Never enter passwords, OTPs, card numbers, UPI PINs, or other sensitive data on this app, and never trust a message just because this tool marks it "Legitimate". When in doubt, contact your bank through its official app or number.

- The dataset is small (~5 500 messages) and English-centric.
- Hinglish and regional-language scams are only partially covered.
- Nothing is stored: no message content is logged or saved anywhere.

🚨 **Report cyber fraud at 1930 or https://cybercrime.gov.in**

