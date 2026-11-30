"""
train_model.py — Member 1: train TF-IDF + ML models on the SMS Spam Collection
                 augmented with Indian-style scam messages.

Usage:
    python train_model.py
    python train_model.py --test-size 0.2 --seed 42
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.feature_extraction.text import TfidfVectorizer

# Project root (directory containing this script)
ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))

from src.preprocessing import clean_text

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
DATA_RAW = ROOT / "data" / "raw"
SMS_UCI = DATA_RAW / "SMSSpamCollection"
SMS_KAGGLE = DATA_RAW / "spam.csv"
INDIAN_CSV = ROOT / "data" / "indian_scams.csv"
COMBINED_CSV = ROOT / "data" / "combined_dataset.csv"
MODELS_DIR = ROOT / "models"
REPORTS_DIR = ROOT / "reports"

MODELS_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# 1. Load datasets
# ---------------------------------------------------------------------------

def load_sms_collection() -> pd.DataFrame:
    """Load UCI SMS Spam Collection or Kaggle spam.csv."""
    if SMS_UCI.exists():
        df = pd.read_csv(SMS_UCI, sep="\t", header=None, names=["label", "text"])
        df["label"] = df["label"].map({"ham": 0, "spam": 1})
        df["source"] = "sms_uci"
        print(f"[INFO] Loaded UCI SMS Spam Collection: {len(df)} rows")
        return df
    elif SMS_KAGGLE.exists():
        df = pd.read_csv(SMS_KAGGLE, encoding="latin-1")
        df = df[["v1", "v2"]].rename(columns={"v1": "label", "v2": "text"})
        df["label"] = df["label"].map({"ham": 0, "spam": 1})
        df["source"] = "sms_uci"
        df.dropna(subset=["label", "text"], inplace=True)
        print(f"[INFO] Loaded Kaggle spam.csv: {len(df)} rows")
        return df
    else:
        print(
            "\n[ERROR] SMS Spam Collection not found!\n"
            "Please download it and place one of:\n"
            f"  {SMS_UCI}\n"
            f"  {SMS_KAGGLE}\n"
            "Download from:\n"
            "  UCI: https://archive.ics.uci.edu/ml/datasets/SMS+Spam+Collection\n"
            "  Kaggle: https://www.kaggle.com/datasets/uciml/sms-spam-collection-dataset\n"
        )
        sys.exit(1)


def load_indian_scams() -> pd.DataFrame:
    """Load hand-crafted Indian scam messages."""
    df = pd.read_csv(INDIAN_CSV)
    df["source"] = "indian"
    print(f"[INFO] Loaded Indian scam messages: {len(df)} rows")
    return df


# ---------------------------------------------------------------------------
# 2. Combine and clean
# ---------------------------------------------------------------------------

def combine_and_clean(sms: pd.DataFrame, indian: pd.DataFrame) -> pd.DataFrame:
    df = pd.concat([sms, indian], ignore_index=True)
    print(f"\n[INFO] Before cleaning: {len(df)} rows")

    # Drop nulls and empties
    df.dropna(subset=["label", "text"], inplace=True)
    df["text"] = df["text"].astype(str).str.strip()
    df = df[df["text"] != ""]

    # Drop exact duplicates by text
    df.drop_duplicates(subset=["text"], inplace=True)

    df["label"] = df["label"].astype(int)
    print(f"[INFO] After cleaning: {len(df)} rows")
    print(df["label"].value_counts().rename({0: "Legitimate (0)", 1: "Phishing (1)"}))
    return df.reset_index(drop=True)


# ---------------------------------------------------------------------------
# 3. Preprocess
# ---------------------------------------------------------------------------

def preprocess(df: pd.DataFrame) -> pd.DataFrame:
    print("\n[INFO] Preprocessing text...")
    df["clean_text"] = df["text"].apply(clean_text)
    return df


# ---------------------------------------------------------------------------
# 4. Split
# ---------------------------------------------------------------------------

def split(df: pd.DataFrame, test_size: float, seed: int):
    # Stratify on combined key to ensure Indian messages in both splits
    strat_key = df["label"].astype(str) + "_" + df["source"]
    X = df["clean_text"]
    y = df["label"]
    X_train, X_test, y_train, y_test, src_train, src_test = train_test_split(
        X, y, strat_key,
        test_size=test_size,
        random_state=seed,
        stratify=strat_key,
    )
    print(f"\n[INFO] Train size: {len(X_train)}, Test size: {len(X_test)}")
    return X_train, X_test, y_train, y_test


# ---------------------------------------------------------------------------
# 5. TF-IDF
# ---------------------------------------------------------------------------

def build_vectorizer(X_train) -> TfidfVectorizer:
    vec = TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=5000,
        min_df=2,
        sublinear_tf=True,
    )
    X_tr = vec.fit_transform(X_train)
    print(f"[INFO] Vocabulary size: {len(vec.vocabulary_)}")
    return vec, X_tr


# ---------------------------------------------------------------------------
# 6-8. Train, evaluate, compare
# ---------------------------------------------------------------------------

def evaluate_model(model, X_tr, y_train, X_te, y_test, name: str) -> dict:
    model.fit(X_tr, y_train)
    y_pred = model.predict(X_te)

    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, pos_label=1, zero_division=0)
    rec = recall_score(y_test, y_pred, pos_label=1, zero_division=0)
    f1 = f1_score(y_test, y_pred, pos_label=1, zero_division=0)
    cm = confusion_matrix(y_test, y_pred)

    # Cross-validation F1 on training data
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_scores = cross_val_score(model, X_tr, y_train, cv=cv, scoring="f1")

    print(f"\n=== {name} ===")
    print(f"  Accuracy:  {acc:.4f}")
    print(f"  Precision: {prec:.4f}")
    print(f"  Recall:    {rec:.4f}")
    print(f"  F1:        {f1:.4f}")
    print(f"  CV F1 (5-fold): {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")
    print(classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"]))

    return {
        "accuracy": round(float(acc), 4),
        "precision": round(float(prec), 4),
        "recall": round(float(rec), 4),
        "f1": round(float(f1), 4),
        "cv_f1_mean": round(float(cv_scores.mean()), 4),
        "cv_f1_std": round(float(cv_scores.std()), 4),
        "confusion_matrix": cm.tolist(),
    }


# ---------------------------------------------------------------------------
# 9. Plot confusion matrix
# ---------------------------------------------------------------------------

def plot_cm(cm: list, title: str, path: Path) -> None:
    fig, ax = plt.subplots(figsize=(5, 4))
    sns.heatmap(
        cm,
        annot=True,
        fmt="d",
        cmap="Blues",
        xticklabels=["Legitimate", "Phishing"],
        yticklabels=["Legitimate", "Phishing"],
        ax=ax,
    )
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title(title)
    plt.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    print(f"[INFO] Saved {path}")


# ---------------------------------------------------------------------------
# 11-14. Top features
# ---------------------------------------------------------------------------

def extract_top_features(model, vectorizer: TfidfVectorizer, model_name: str) -> pd.DataFrame:
    feature_names = vectorizer.get_feature_names_out()
    if model_name == "logistic_regression":
        coef = model.coef_[0]
        top_phish = pd.DataFrame({
            "feature": feature_names[np.argsort(coef)[-15:][::-1]],
            "importance": np.sort(coef)[-15:][::-1],
            "class": "Phishing",
        })
        top_legit = pd.DataFrame({
            "feature": feature_names[np.argsort(coef)[:15]],
            "importance": np.sort(coef)[:15],
            "class": "Legitimate",
        })
    else:  # Naive Bayes
        log_prob_diff = model.feature_log_prob_[1] - model.feature_log_prob_[0]
        top_phish = pd.DataFrame({
            "feature": feature_names[np.argsort(log_prob_diff)[-15:][::-1]],
            "importance": np.sort(log_prob_diff)[-15:][::-1],
            "class": "Phishing",
        })
        top_legit = pd.DataFrame({
            "feature": feature_names[np.argsort(log_prob_diff)[:15]],
            "importance": np.sort(log_prob_diff)[:15],
            "class": "Legitimate",
        })
    return pd.concat([top_phish, top_legit], ignore_index=True)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(test_size: float = 0.2, seed: int = 42) -> None:
    # 1-2. Load
    sms = load_sms_collection()
    indian = load_indian_scams()
    indian_count = len(indian[indian["label"] == 1])

    # 3. Clean
    df = combine_and_clean(sms, indian)

    # 4. Preprocess
    df = preprocess(df)
    df.to_csv(COMBINED_CSV, index=False)
    print(f"[INFO] Saved {COMBINED_CSV}")

    # 5. Split
    X_train, X_test, y_train, y_test = split(df, test_size, seed)

    # 6. Vectorize
    vectorizer, X_tr = build_vectorizer(X_train)
    X_te = vectorizer.transform(X_test)

    # 7-8. Train and evaluate
    lr = LogisticRegression(max_iter=1000, class_weight="balanced", C=1.0, random_state=seed)
    nb = MultinomialNB(alpha=0.1)

    lr_metrics = evaluate_model(lr, X_tr, y_train, X_te, y_test, "Logistic Regression")
    nb_metrics = evaluate_model(nb, X_tr, y_train, X_te, y_test, "Naive Bayes")

    # 9. Model comparison CSV
    comparison = pd.DataFrame([
        {"model": "logistic_regression", **{k: v for k, v in lr_metrics.items() if k != "confusion_matrix"}},
        {"model": "naive_bayes", **{k: v for k, v in nb_metrics.items() if k != "confusion_matrix"}},
    ])
    comparison.to_csv(REPORTS_DIR / "model_comparison.csv", index=False)
    print(f"\n[INFO] Model comparison:\n{comparison.to_string(index=False)}")

    # 10. Select best model (highest F1, tie-break: recall)
    selected_name, final_model, _ = max(
        [
            ("logistic_regression", lr, lr_metrics),
            ("naive_bayes", nb, nb_metrics),
        ],
        key=lambda candidate: (candidate[2]["f1"], candidate[2]["recall"]),
    )
    print(f"\n[INFO] Selected model: {selected_name}")

    # 11. Confusion matrix plots
    plot_cm(lr_metrics["confusion_matrix"], "Logistic Regression — Confusion Matrix",
            REPORTS_DIR / "confusion_matrix_lr.png")
    plot_cm(nb_metrics["confusion_matrix"], "Naive Bayes — Confusion Matrix",
            REPORTS_DIR / "confusion_matrix_nb.png")
    final_cm = lr_metrics["confusion_matrix"] if selected_name == "logistic_regression" else nb_metrics["confusion_matrix"]
    plot_cm(final_cm, f"Selected Model ({selected_name}) — Confusion Matrix",
            REPORTS_DIR / "confusion_matrix_final.png")

    # 12. Save model and vectorizer
    joblib.dump(final_model, MODELS_DIR / "model.pkl")
    joblib.dump(vectorizer, MODELS_DIR / "vectorizer.pkl")
    print(f"[INFO] Saved models to {MODELS_DIR}")

    # Save metrics.json
    total = len(df)
    phish_count = int(df["label"].sum())
    legit_count = total - phish_count

    metrics = {
        "dataset": {
            "total_samples": total,
            "phishing_count": phish_count,
            "legitimate_count": legit_count,
            "indian_samples_added": indian_count,
            "test_size": test_size,
            "random_state": seed,
        },
        "models": {
            "logistic_regression": {
                "accuracy": lr_metrics["accuracy"],
                "precision": lr_metrics["precision"],
                "recall": lr_metrics["recall"],
                "f1": lr_metrics["f1"],
                "confusion_matrix": lr_metrics["confusion_matrix"],
            },
            "naive_bayes": {
                "accuracy": nb_metrics["accuracy"],
                "precision": nb_metrics["precision"],
                "recall": nb_metrics["recall"],
                "f1": nb_metrics["f1"],
                "confusion_matrix": nb_metrics["confusion_matrix"],
            },
        },
        "selected_model": selected_name,
        "selection_criterion": "highest F1 on the phishing class",
        "confusion_matrix_labels": ["Legitimate", "Phishing"],
    }

    with open(REPORTS_DIR / "metrics.json", "w") as f:
        json.dump(metrics, f, indent=2)
    print(f"[INFO] Saved {REPORTS_DIR / 'metrics.json'}")

    # 13. Sanity check
    print("\n=== Sanity Check ===")
    model_check = joblib.load(MODELS_DIR / "model.pkl")
    vec_check = joblib.load(MODELS_DIR / "vectorizer.pkl")
    test_msgs = [
        "Dear customer, your SBI account will be blocked today. Update KYC: http://sbi-kyc.xyz",
        "Rs 2500 debited from A/c XX1234 via UPI. Avl Bal Rs 18320. -SBI",
        "Hey, are we still meeting for lunch tomorrow?",
    ]
    for msg in test_msgs:
        proba = model_check.predict_proba(vec_check.transform([clean_text(msg)]))[0]
        label = "Phishing" if proba[1] >= 0.5 else "Legitimate"
        print(f"  [{label} | p={proba[1]:.3f}] {msg[:70]}")

    # 14. Top features
    top_df = extract_top_features(final_model, vectorizer, selected_name)
    top_df.to_csv(REPORTS_DIR / "top_features.csv", index=False)
    print(f"\n[INFO] Top features (phishing-indicative):\n{top_df[top_df['class']=='Phishing'][['feature','importance']].to_string(index=False)}")
    print(f"\n[INFO] Top features (legit-indicative):\n{top_df[top_df['class']=='Legitimate'][['feature','importance']].to_string(index=False)}")
    print("\n[SUCCESS] Training complete!")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    main(test_size=args.test_size, seed=args.seed)

