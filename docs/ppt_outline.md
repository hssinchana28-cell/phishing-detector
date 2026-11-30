# PPT Outline — Phishing & Scam Message Detector

**12–14 slides.** For each slide: title, 3–5 bullet points, visual/chart to include.

---

## Slide 1 — Title

**Title:** Phishing & Scam Message Detector

**Bullets:**
- Detecting SMS, WhatsApp, and email scams with AI
- Indian-context augmentation: KYC, UPI, OTP, lottery fraud
- Three-signal fusion: ML + URL heuristics + keyword rules
- Tech: Python · scikit-learn · Streamlit

**Visual:** Project logo / shield icon + team names

---

## Slide 2 — The Problem

**Title:** The Rising Threat of Digital Fraud in India

**Bullets:**
- Thousands of UPI/KYC fraud cases reported daily (CERT-In)
- Scammers impersonate SBI, HDFC, RBI, Income Tax dept.
- Victims share OTPs, UPI PINs, Aadhaar/PAN under urgency pressure
- Existing SMS filters trained on Western datasets miss India-specific patterns

**Visual:** Bar chart of cybercrime statistics (illustrative) or headline screenshot

---

## Slide 3 — Objectives

**Title:** What We Built

**Bullets:**
- Classify messages as Phishing or Legitimate with confidence score
- Handle Indian scam patterns: KYC, UPI refund, lottery, courier, job scams
- Combine ML + URL analysis + text rules for better coverage
- Explain why a message was flagged (human-readable warnings)
- Advisory tool — not a replacement for human judgment

**Visual:** App screenshot of main result card (docs/screenshots/02_phishing_kyc_result.png)

---

## Slide 4 — System Architecture

**Title:** How the Detector Works

**Bullets:**
- Input: raw message + optional URL
- 3 parallel signals: ML model, URL heuristics, keyword rules
- Combiner weights signals and applies overrides for high-risk cases
- Output: label, confidence, risk level, warning list

**Visual:** Architecture flowchart (mermaid from report Section 6)

---

## Slide 5 — Dataset

**Title:** Training Data: SMS Spam Collection + Indian Augmentation

**Bullets:**
- UCI SMS Spam Collection: 5,574 messages (13% spam)
- Added 120+ Indian scam messages: KYC, UPI, OTP, lottery, courier, job, tax
- Added 60+ Indian legitimate messages: OTP alerts, debit/credit notices
- Class balancing via `class_weight="balanced"`
- Train/test split: 80/20, stratified by label × source

**Visual:** Pie chart of dataset composition (phishing vs legitimate, Indian vs UCI)

---

## Slide 6 — Preprocessing & TF-IDF

**Title:** Text Normalisation & Feature Extraction

**Bullets:**
- Tokens: `urltoken`, `emailtoken`, `phonetoken`, `moneytoken`, `numtoken`
- Remove stopwords, keep phishing-signal words: not, urgent, immediately
- TF-IDF: bigrams, 5000 features, sublinear TF — fit on train only
- Same `clean_text()` function at training AND inference (no skew)

**Visual:** Before/after table for 2 messages showing clean_text transformation

---

## Slide 7 — ML Models & Comparison

**Title:** Logistic Regression vs Naive Bayes

**Bullets:**
- Logistic Regression: `class_weight=balanced, C=1.0`
- MultinomialNB: `alpha=0.1`
- Evaluated: accuracy, precision, recall, F1 (phishing class), CV F1
- Selected model: **Naive Bayes**

**Visual:** Bar chart comparing LR vs NB on 4 metrics (from reports/model_comparison.csv)

---

## Slide 8 — URL Heuristics

**Title:** URL Feature Engineering

**Bullets:**
- 14 features: IP address host, @ symbol, suspicious TLD (.xyz .top .click…)
- URL shorteners (bit.ly, tinyurl.com, t.co…)
- Length >75, multiple hyphens, many subdomains
- Suspicious keywords in host/path: login, verify, kyc, otp
- Additive scoring 0–1; e.g., IP host alone = 0.35

**Visual:** Table of URL features with weights (from spec Section 5.1)

---

## Slide 9 — Rule-Based Indicators

**Title:** Text Rule Categories

**Bullets:**
- Urgency (0.25): immediately, urgent, within 24 hours, will be blocked
- Sensitive info request (0.40): share/enter OTP/PIN/CVV — with negation detection
- Prize/lottery (0.30): you have won, KBC, lucky draw, congratulations
- Financial threat (0.15): KYC, account blocked, income tax, customs
- Money request (0.20): pay/transfer + fee/amount

**Visual:** App warning list screenshot (docs/screenshots/05_warnings_expander.png)

---

## Slide 10 — Combination Logic

**Title:** Fusing Three Signals

**Bullets:**
- With URL: `0.55 × ML + 0.25 × rules + 0.20 × URL`
- Without URL: `0.70 × ML + 0.30 × rules`
- Override 1: sensitive info + urgency → score ≥ 0.85
- Override 2: URL score ≥ 0.7 → score ≥ 0.75
- Risk levels: Low (<0.35), Medium (0.35–0.75), High (≥0.75)

**Visual:** Decision flow diagram showing overrides

---

## Slide 11 — App Demo

**Title:** Streamlit User Interface

**Bullets:**
- Detector tab: message input, optional URL, 4 example buttons
- Results: badge (red/green), confidence bar, risk chip, warning list
- Technical details expander with URL feature table
- Model Performance tab: metrics, confusion matrices, top features
- Disclaimer on sidebar and results panel

**Visuals:** docs/screenshots/01_home.png + docs/screenshots/04_legitimate_result.png side by side

---

## Slide 12 — Results & Confusion Matrix

**Title:** Evaluation Results

**Bullets:**
- Accuracy: 98.69% | Precision: 95.39% | Recall: 95.39% | F1: 95.39%
- Confusion matrix — false positives and false negatives discussed
- 5-fold CV F1: 0.9199 ± 0.0207
- 28 test-case accuracy: 26/28 (92.9%)

**Visual:** docs/screenshots/07_confusion_matrices.png

---

## Slide 13 — Limitations & Future Work

**Title:** What We Know It Can't Do (Yet)

**Bullets:**
- English-centric: Hinglish/regional languages partially supported
- Small dataset: ~5 500 messages vs millions of real scams
- Spam ≠ Phishing: some false positives on marketing messages
- Future: multilingual transformers, browser extension, live URL reputation APIs, WhatsApp bot

**Visual:** Word cloud of top phishing-indicative terms (from reports/top_features.csv)

---

## Slide 14 — Conclusion & Q&A

**Title:** Summary & Thank You

**Bullets:**
- Built a 3-signal phishing detector tailored for Indian SMS/WhatsApp scams
- Selected model achieves >95% accuracy on the held-out test set
- Open source, fully offline, runs in browser via Streamlit
- Advisory tool — promotes user awareness of scam patterns

**Visual:** QR code or URL to run the app + team names + report link

