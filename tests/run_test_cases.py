"""
tests/run_test_cases.py — Run all 28 labelled test cases through predict()
                          and write results to docs/test_results.csv.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

import pandas as pd
from detector import predict


def main() -> None:
    test_csv = ROOT / "tests" / "test_cases.csv"
    output_csv = ROOT / "docs" / "test_results.csv"
    output_csv.parent.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(test_csv)
    rows = []

    for _, row in df.iterrows():
        message = str(row["message"])
        url = str(row["url"]).strip() if str(row["url"]) not in ("", "nan") else None
        expected = str(row["expected_label"])

        result = predict(message, url)
        predicted = result["label"]
        correct = predicted == expected

        rows.append({
            "id": row["id"],
            "category": row.get("category", ""),
            "expected_label": expected,
            "predicted_label": predicted,
            "correct": correct,
            "confidence": result["confidence"],
            "risk_level": result["risk_level"],
            "phishing_score": result["phishing_score"],
            "warnings": " | ".join(result["warnings"]),
        })

    results_df = pd.DataFrame(rows)
    results_df.to_csv(output_csv, index=False)
    print(f"[INFO] Results saved to {output_csv}")

    # ---- Summary ----
    total = len(results_df)
    correct = results_df["correct"].sum()
    accuracy = correct / total

    print(f"\n=== Test Case Results ===")
    print(f"Total:    {total}")
    print(f"Correct:  {correct}")
    print(f"Accuracy: {accuracy:.1%}")

    # Per-class recall
    for label in ["Phishing", "Legitimate"]:
        subset = results_df[results_df["expected_label"] == label]
        recall = subset["correct"].sum() / len(subset) if len(subset) > 0 else 0
        print(f"  {label} recall: {recall:.1%}  ({subset['correct'].sum()}/{len(subset)})")

    # Misclassified
    wrong = results_df[~results_df["correct"]]
    if wrong.empty:
        print("\nAll test cases classified correctly!")
    else:
        print(f"\nMisclassified ({len(wrong)}):")
        for _, row in wrong.iterrows():
            print(
                f"  [ID {row['id']}] Expected={row['expected_label']}, "
                f"Got={row['predicted_label']}, conf={row['confidence']:.2f}"
            )

    print("\nNote: If rules were adjusted after seeing failures, that is noted in the report (see docs/report_outline.md).")


if __name__ == "__main__":
    main()

