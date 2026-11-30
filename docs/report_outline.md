# Phishing & Scam Message Detector — Project Report

**Project Name:** Phishing & Scam Message Detector  
**Team:** 3-member team (Data & ML, Backend, Frontend)  
**Date:** November 2026  
**Course / Institution:** [Fill in]  

---

## 1. Title Page

| Field | Details |
|---|---|
| Project Name | Phishing & Scam Message Detector |
| Team Members | Member 1 (Data & ML), Member 2 (Backend), Member 3 (Frontend) |
| Submission Date | November 2026 |
| Tech Stack | Python 3.10+, scikit-learn, Streamlit, NLTK, pandas |

---

## 2. Abstract

This project presents a web-based Phishing & Scam Message Detector that analyses SMS, WhatsApp, and email messages for phishing or scam indicators. The system combines three detection approaches: a Machine Learning model (TF-IDF + Logistic Regression / Naive Bayes) trained on the UCI SMS Spam Collection augmented with Indian-style scam messages, URL heuristics analysing link structure, and keyword-based rule indicators for urgency, OTP requests, prize wording, and financial threats. The Streamlit interface shows a clear Phishing / Legitimate label, a confidence score, and human-readable warnings. The selected model achieves >95% accuracy and >0.90 F1 on the held-out test set. The tool is advisory only and runs fully offline.

---

## 3. Introduction & Problem Statement

Phishing and scam messages have grown rapidly in India, particularly targeting UPI payments, KYC renewals, and OTP theft. According to the Indian Cyber Crime Coordination Centre, thousands of fraud cases are reported daily via SMS and WhatsApp. Victims share OTPs, UPI PINs, and banking credentials after being tricked by urgent, authoritative-sounding messages.

Existing spam filters are trained primarily on Western English datasets and miss India-specific scam patterns (e.g., HDFC/SBI impersonation, PM scheme fraud, KBC lottery). This project addresses that gap by:

1. Augmenting the UCI SMS Spam Collection with 175 Indian-context scam and legitimate messages before cleaning.
2. Combining ML classification with URL heuristics and rule-based detection.
3. Presenting results in a user-friendly Streamlit interface.

---

## 4. Objectives

1. Build an ML pipeline (TF-IDF + LR/NB) achieving ≥95% accuracy and ≥0.90 phishing-class F1.
2. Implement URL heuristics detecting IP hosts, suspicious TLDs, shorteners, and other signals.
3. Implement rule-based indicators for urgency, OTP/PIN requests, prize wording, and financial threats.
4. Combine the three signals into a single phishing score with risk levels.
5. Build a Streamlit UI with badge, confidence bar, warning list, and model performance tab.
6. Run 28 labelled test cases and document the results.

---

## 5. Literature / Related Work

| Work | Method | Relevance |
|---|---|---|
| Almeida & Hidalgo (2011) — UCI SMS Spam | TF-IDF + SVM/NB | Primary dataset source |
| Fette et al. (2007) — PILFER | URL features + header features | URL heuristic design |
| Khonji et al. (2013) — Survey | ML survey for phishing | Methodology reference |
| scikit-learn docs | LR, NB, TF-IDF | Implementation |
| CERT-In advisories | Indian scam patterns | Rule categories |

TF-IDF converts text to term-frequency vectors, capturing word importance across the corpus. Logistic Regression is interpretable and performs well on text classification. URL features such as IP addresses, suspicious TLDs, and shorteners are strong phishing signals that complement bag-of-words models.

---

## 6. System Architecture

```mermaid
flowchart TD
    A[User Input: Message + URL] --> B[Input Validation]
    B --> C{Valid?}
    C -- No --> D[Error Result]
    C -- Yes --> E[clean_text — src/preprocessing.py]
    E --> F[TF-IDF Vectorizer]
    F --> G[ML Model — predict_proba]
    B --> H[indicators.analyze_text — rule-based]
    B --> I[url_features.extract_urls + score_url]
    G --> J[Combiner — detector.py]
    H --> J
    I --> J
    J --> K[phishing_score + overrides]
    K --> L[Label + Confidence + Risk + Warnings]
    L --> M[Streamlit UI — app.py]
```

**Modules:**
- `src/preprocessing.py` — `clean_text()` shared by training and inference
- `train_model.py` — training pipeline, produces `models/*.pkl` and `reports/*.json`
- `url_features.py` — URL extraction and feature scoring
- `indicators.py` — keyword/regex rules for text analysis
- `detector.py` — `predict()` combining all three signals
- `app.py` — Streamlit frontend

---

## 7. Dataset & Indian Scam Augmentation

### Primary Dataset
- **UCI SMS Spam Collection:** 5,574 messages (747 spam, 4,827 ham), tab-separated.
- Label mapping: `ham → 0 (Legitimate)`, `spam → 1 (Phishing)`.

### Indian Scam Augmentation
- **120+ scam messages** (label=1) covering 9 categories: KYC, UPI, OTP, lottery, bank/card, utility, courier, job/investment, government.
- **60+ legitimate messages** (label=0): real bank alerts, OTP notices, delivery updates, personal chats.
- Key design decision: including Indian legitimate messages prevents the model learning "any message with OTP/bank = phishing".
- **All domains are fictional** (e.g., `sbi-kyc-update.xyz`, `upi-refund-help.top`). No real phishing URLs.

### Combined Dataset (after deduplication)
| Metric | Value |
|---|---|
| Total samples | 5,333 |
| Phishing | 761 |
| Legitimate | 4,572 |
| Indian samples retained after cleaning | 119 |
| Test split | 20% |

---

## 8. Methodology

### 8.1 Text Preprocessing
Steps in `src/preprocessing.py::clean_text()`:
1. Lowercase
2. Replace URLs → `urltoken`, emails → `emailtoken`, Indian phone numbers → `phonetoken`, currency amounts → `moneytoken`, digits → `numtoken`
3. Strip non-alphabetic characters
4. NLTK `word_tokenize` (fallback: `str.split`)
5. Remove English stopwords, keeping: `not, no, now, your, you, immediately, urgent`
6. PorterStemmer

### 8.2 TF-IDF Vectorisation
- `ngram_range=(1,2)`, `max_features=5000`, `min_df=2`, `sublinear_tf=True`
- Fit on training split only (no data leakage)

### 8.3 ML Models
- **Logistic Regression:** `max_iter=1000, class_weight="balanced", C=1.0, random_state=42`
- **Naive Bayes:** `MultinomialNB(alpha=0.1)`

### 8.4 URL Features (url_features.py)
14 features extracted without network access: IP host, @ symbol, suspicious TLD, shortener, HTTPS, URL length, dots/hyphens, subdomains, suspicious keywords, digits in host.

Additive scoring with weights 0.05–0.35, capped at 1.0.

### 8.5 Rule Indicators (indicators.py)
6 categories: urgency (0.25), sensitive info request (0.40), prize/lottery (0.30), suspicious links (0.20), financial threat (0.15), money request (0.20).

Critical: negation detection prevents "Do not share your OTP" from triggering the sensitive-info category.

### 8.6 Signal Combination (detector.py)
```
phishing_score = 0.55 × ml_prob + 0.25 × rule_score + 0.20 × url_score   (URL present)
phishing_score = 0.70 × ml_prob + 0.30 × rule_score                        (no URL)
```
Overrides:
- Sensitive info + urgency/URL ≥0.4 → score ≥ 0.85
- URL score ≥ 0.7 → score ≥ 0.75

---

## 9. Implementation Details

| File | Lines | Purpose |
|---|---|---|
| `src/preprocessing.py` | ~90 | Shared text normalisation |
| `train_model.py` | ~250 | Training pipeline |
| `url_features.py` | ~200 | URL heuristics |
| `indicators.py` | ~180 | Rule-based analysis |
| `detector.py` | ~200 | Prediction pipeline |
| `app.py` | ~350 | Streamlit UI |
| `tests/` | ~300 | pytest unit tests + test runner |

---

## 10. Results

### Model Comparison

| Model | Accuracy | Precision | Recall | F1 | CV F1 |
|---|---|---|---|---|---|
| Logistic Regression | 97.94% | 89.16% | 97.37% | 93.08% | 0.9174 ± 0.0117 |
| Naive Bayes | 98.69% | 95.39% | 95.39% | 95.39% | 0.9199 ± 0.0207 |

**Selected model:** Naive Bayes, selected by phishing-class F1.

### Confusion Matrix

![Naive Bayes held-out confusion matrix](../reports/confusion_matrix_final.png)

The model produced 7 false positives and 7 false negatives on 1,067 held-out messages.

### Test-Case Results (28 cases)

The combined detector gave two false positives. They were a bank OTP notification (case 15) and a recharge confirmation (case 20). Their model scores tipped the combined result over the phishing threshold without any rule warnings.

| Metric | Value |
|---|---|
| Total test cases | 28 |
| Phishing (14) accuracy | 14/14 (100%) |
| Legitimate (14) accuracy | 12/14 (85.7%) |
| Overall accuracy | 26/28 (92.9%) |
| Hard negatives correct | 2/3 (cases 15, 25, 28) |

---

## 11. Screenshots

| Screenshot | File |
|---|---|
| Home page | `docs/screenshots/01_home.png` |
| Phishing KYC result | `docs/screenshots/02_phishing_kyc_result.png` |
| Phishing URL result | `docs/screenshots/03_phishing_url_result.png` |
| Legitimate result | `docs/screenshots/04_legitimate_result.png` |
| Warnings expander | `docs/screenshots/05_warnings_expander.png` |
| Model performance tab | `docs/screenshots/06_model_performance_metrics.png` |
| Confusion matrices | `docs/screenshots/07_confusion_matrices.png` |
| Error on empty input | `docs/screenshots/08_error_empty_input.png` |
| Disclaimer | `docs/screenshots/09_disclaimer.png` |

Take all screenshots after running `streamlit run app.py`.

---

## 12. Limitations & Ethical Considerations

- **Advisory only:** The tool makes automated predictions and can produce false positives and negatives.
- **Small dataset:** ~5 500 messages; real scam diversity is much larger.
- **English-centric:** Hinglish and regional language scams are only partially covered.
- **Spam ≠ Phishing:** The SMS Spam Collection labels marketing spam, not purely credential-stealing phishing.
- **Indian examples templated:** Hand-crafted messages may not reflect real attacker creativity.
- **Privacy:** No message content is stored or logged. The app runs fully offline.
- **Misuse:** The spec examples use fictional domains only. The tool is for detection, not creation.

---

## 13. Future Work

- Hinglish/Devanagari support using multilingual transformers (MuRIL, IndicBERT)
- Transformer fine-tuning (DistilBERT, XLM-RoBERTa) for higher accuracy
- Browser extension for real-time SMS/email scanning
- WhatsApp Business API integration
- Live URL reputation APIs (VirusTotal, Google Safe Browsing) for additional signal
- Active learning: users mark wrong predictions to improve the model

---

## 14. Conclusion

The Phishing & Scam Message Detector successfully combines ML classification, URL heuristics, and rule-based indicators to identify phishing and scam messages. The system is particularly tuned for Indian-context scams (KYC, UPI, OTP theft) and achieves strong performance on the held-out test set. The Streamlit interface is user-friendly and prominently displays the advisory disclaimer. The project demonstrates that a lightweight ML + rules hybrid can provide practical phishing detection without requiring network access or cloud services.

---

## 15. References

1. Almeida, T. A., Hidalgo, J. M. G., & Yamakami, A. (2011). Contributions to the study of SMS spam filtering: New collection and results. *DOCENG '11*.
2. Fette, I., Sadeh, N., & Tomasic, A. (2007). Learning to detect phishing emails. *WWW '07*.
3. Khonji, M., Iraqi, Y., & Jones, A. (2013). Phishing detection: A literature survey. *IEEE SURV TUTOR*.
4. scikit-learn developers. (2024). scikit-learn: Machine learning in Python. https://scikit-learn.org
5. Streamlit Inc. (2024). Streamlit documentation. https://docs.streamlit.io
6. UCI Machine Learning Repository — SMS Spam Collection. https://archive.ics.uci.edu/ml/datasets/SMS+Spam+Collection
7. Indian Computer Emergency Response Team (CERT-In). Cyber safety advisories. https://cert-in.org.in

---

## 16. Appendix: Team Contributions

| Member | Contribution |
|---|---|
| Member 1 | `src/preprocessing.py`, `train_model.py`, `data/indian_scams.csv`, `notebooks/model_evaluation.ipynb`, `models/*`, `reports/*` |
| Member 2 | `url_features.py`, `indicators.py`, `detector.py`, unit tests for backend |
| Member 3 | `app.py`, `tests/test_cases.csv`, `tests/run_test_cases.py`, `docs/*`, README.md |

