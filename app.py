"""
app.py — Member 3: Streamlit frontend for the Phishing & Scam Detector.

Run with:  streamlit run app.py
"""

from __future__ import annotations

import csv
import json
import sys
from html import escape
from pathlib import Path

import streamlit as st

# Ensure the project root is on sys.path so detector imports work
ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))

# ---------------------------------------------------------------------------
# Page config — MUST be the first Streamlit call
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="Phishing & Scam Detector",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Custom CSS
# ---------------------------------------------------------------------------
st.markdown(
    """
    <style>
    .stApp, [data-testid="stAppViewContainer"] { background: #0b111b; color: #e7eef7; }
    [data-testid="stHeader"] { background: transparent; }
    [data-testid="stSidebar"] { background: #111c2b; }
    .block-container { max-width: 1250px; padding: 4rem 2.5rem 2.5rem; }
    .stApp h3, .stApp h4, .stApp label,
    .stApp [data-testid="stMarkdownContainer"] > p { color: #e7eef7; }
    .hero-banner {
        background: radial-gradient(ellipse at right top, #175251 0%, transparent 63%), #102c3a;
        border: 1px solid #25444d;
        border-radius: 20px;
        padding: clamp(24px, 4vw, 46px);
        margin-bottom: 12px;
    }
    .hero-banner h1 {
        color: #f3f8ff; margin: 0; padding: 0;
        font-size: clamp(1.65rem, 4vw, 2.8rem);
        font-weight: 730; letter-spacing: -.045em; line-height: 1.12;
    }
    .hero-banner p { color: #d0e1e6; margin: 12px 0 0; }
    [data-testid="stRadio"] [role="radiogroup"] { gap: 12px; }
    [data-testid="stRadio"] [role="radiogroup"] label {
        background: #142133; border: 1px solid #293b51; border-radius: 9px;
        padding: 8px 14px;
    }
    [data-testid="stVerticalBlockBorderWrapper"]:has(> div > [data-testid="stVerticalBlock"] .panel-heading) {
        background: #111c2b; border: 1px solid #27364a; border-radius: 16px;
        padding: 1.15rem; box-shadow: 0 4px 16px #102c3a08;
    }
    .panel-heading { margin: 0 0 2px; color: #e7eef7; }
    .stTextArea textarea, .stTextInput input { background: #0d1724; color: #e7eef7; }
    .stTextArea textarea::placeholder, .stTextInput input::placeholder { color: #8fa4bd; }
    .stButton button {
        border: 1px solid #33465d; background: #111c2b; color: #dee9f6;
        border-radius: 9px; min-height: 42px; font-weight: 650;
    }
    .stButton button:hover { color: #55e0c0; border-color: #50c9b1; }
    .stButton button[kind="primary"] { background: #55e0c0; border-color: #55e0c0; color: #08201e; }
    .stButton button[kind="primary"] p { color: #08201e; }
    .stButton button[kind="primary"]:hover { background: #80ebd3; }
    .stButton button:focus-visible { outline: 2px solid #50c9b1; outline-offset: 3px; }
    .result-status { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
    .badge-phishing, .badge-legitimate, .badge-unknown,
    .risk-high, .risk-medium, .risk-low {
        display: inline-block; padding: 5px 12px; border-radius: 999px; font-weight: 700;
    }
    .badge-phishing, .risk-high { background: #3c202a; color: #ffafb7; }
    .badge-legitimate, .risk-low { background: #16362f; color: #8df1ce; }
    .badge-unknown { background: #26334a; color: #a4b5ca; }
    .risk-medium { background: #3f3120; color: #ffd38e; }
    .risk-high, .risk-medium, .risk-low { font-size: .85rem; }
    .signal-card, [data-testid="stMetric"] {
        background: #142133; border: 1px solid #293b51; border-radius: 10px; padding: 12px;
        color: #e3edf8;
    }
    .signal-card .label { font-size: .76rem; font-weight: 650; color: #9bb0c9; }
    .signal-card .value { font-size: 1.35rem; font-weight: 750; }
    .warning-item {
        background: #302518; color: #ffdb9e; border-left: 3px solid #ce933c;
        border-radius: 7px; padding: 10px 13px; overflow-wrap: anywhere;
    }
    .disclaimer {
        background: #10282c; border: 1px solid #25464d; border-radius: 9px;
        padding: 12px 14px; font-size: .86rem; color: #bbd5dd;
    }
    .disclaimer a { color: #55e0c0; }
    .hist-item {
        background: #111c2b; border: 1px solid #28394e; border-radius: 8px;
        padding: 10px 12px; display: flex; flex-wrap: wrap; gap: 10px;
        color: #dbe6f1; overflow-wrap: anywhere;
    }
    .empty-result {
        display: grid; align-content: center; min-height: 280px; padding: 24px;
        background: #142133; border-radius: 12px; text-align: center; color: #9eb2c9;
    }
    .empty-result strong { color: #e7eef7; font-size: 1.1rem; }
    .empty-result p { margin: 6px 0 0; }
    footer { visibility: hidden; }
    @media (max-width: 640px) {
        .block-container { padding: 3.5rem 1rem 1.5rem; }
        .empty-result { min-height: 150px; }
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------------
# Labeled test cases
# ---------------------------------------------------------------------------

@st.cache_data(show_spinner=False)
def load_test_cases() -> list[dict[str, str]]:
    """Load the same cases used by the evaluation runner."""
    try:
        with (ROOT / "tests" / "test_cases.csv").open(encoding="utf-8-sig", newline="") as file:
            return list(csv.DictReader(file))
    except FileNotFoundError:
        return []


def use_test_case(case: dict[str, str]) -> None:
    """Populate the message and URL inputs from a labeled case."""
    st.session_state["message"] = case["message"]
    st.session_state["url"] = case["url"]


# ---------------------------------------------------------------------------
# Session state defaults
# ---------------------------------------------------------------------------
if "message" not in st.session_state:
    st.session_state["message"] = ""
if "url" not in st.session_state:
    st.session_state["url"] = ""
if "history" not in st.session_state:
    st.session_state["history"] = []


# ---------------------------------------------------------------------------
# Cached file loaders
# ---------------------------------------------------------------------------

@st.cache_data(show_spinner=False)
def load_metrics() -> dict | None:
    path = ROOT / "reports" / "metrics.json"
    try:
        with open(path) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return None


@st.cache_data(show_spinner=False)
def load_comparison() -> "pd.DataFrame | None":
    import pandas as pd
    path = ROOT / "reports" / "model_comparison.csv"
    try:
        return pd.read_csv(path)
    except FileNotFoundError:
        return None


@st.cache_data(show_spinner=False)
def load_top_features() -> "pd.DataFrame | None":
    import pandas as pd
    path = ROOT / "reports" / "top_features.csv"
    try:
        return pd.read_csv(path)
    except FileNotFoundError:
        return None


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------

with st.sidebar:
    st.markdown("## 🛡️ Phishing Detector")
    st.markdown("**How it works**")
    st.markdown(
        "- 🤖 **Text model** (TF-IDF + Naive Bayes) trained on 5 000+ messages\n"
        "- 🔗 **URL heuristics** — IP address, suspicious TLD, shorteners, length\n"
        "- 📋 **Keyword rules** — urgency, OTP requests, prize wording"
    )
    st.divider()
    st.markdown(
        """
        <div class="disclaimer">
        ⚠️ <b>Advisory only.</b> This tool gives an automated estimate and can be wrong.
        Never enter passwords, OTPs, card numbers, UPI PINs, or other sensitive data on this app,
        and never trust a message just because this tool marks it "Legitimate".
        When in doubt, contact your bank through its official app or number.<br><br>
        🚨 Report cyber fraud at <b>1930</b> or
        <a href="https://cybercrime.gov.in" target="_blank">cybercrime.gov.in</a>
        </div>
        """,
        unsafe_allow_html=True,
    )

# ---------------------------------------------------------------------------
# Screen navigation
# ---------------------------------------------------------------------------
screen = st.radio(
    "Screen",
    ("Dashboard", "Message detector"),
    horizontal=True,
    label_visibility="collapsed",
    key="screen",
)
is_dashboard = screen == "Dashboard"
title = "Phishing detector dashboard" if is_dashboard else "Message detector"
subtitle = (
    "Review the detection models and their held-out evaluation."
    if is_dashboard
    else "Check a message for phishing indicators or try a labeled test case."
)
st.markdown(
    f'<div class="hero-banner"><h1>{title}</h1><p>{subtitle}</p></div>',
    unsafe_allow_html=True,
)

if not is_dashboard:
    test_cases = load_test_cases()
    if test_cases:
        with st.expander("15 labeled test cases", expanded=True):
            st.caption("Load a case into the form, then select Check message to see the prediction.")
            for label, expected, limit in (("Scam", "Phishing", 8), ("Not scam", "Legitimate", 7)):
                group = [case for case in test_cases if case["expected_label"] == expected][:limit]
                cases = {
                    f"{case['id']}. {case['category']}": case
                    for case in group
                }
                if not cases:
                    continue
                selected = st.selectbox(
                    f"{label} test cases",
                    options=list(cases),
                    key=f"test_case_{expected}",
                )
                st.button(
                    f"Load {label.lower()} case",
                    key=f"load_test_case_{expected}",
                    on_click=use_test_case,
                    args=(cases[selected],),
                )

    with st.container(border=True):
        st.markdown('<h3 class="panel-heading">Message to check</h3>', unsafe_allow_html=True)
        message_input = st.text_area(
            "Paste the message here",
            key="message",
            height=180,
            max_chars=5000,
            placeholder="Paste an SMS, WhatsApp message, or email body here…",
            label_visibility="collapsed",
        )
        url_input = st.text_input(
            "Suspicious link (optional)",
            key="url",
            placeholder="https://example.com",
        )

        check_clicked = st.button("Check message", type="primary", use_container_width=True)

        # Disclaimer
        st.markdown(
            """
            <div class="disclaimer">
            ⚠️ <b>Advisory only.</b> This tool gives an automated estimate and can be wrong.
            Never enter passwords, OTPs, or card details here.
            Report fraud at <b>1930</b> or
            <a href="https://cybercrime.gov.in" target="_blank">cybercrime.gov.in</a>.
            </div>
            """,
            unsafe_allow_html=True,
        )

    # ---- Results ----
    with st.container(border=True):
        st.markdown('<h3 class="panel-heading">Analysis results</h3>', unsafe_allow_html=True)

        if check_clicked:
            if not message_input.strip():
                st.warning("⚠️ Please enter a message before checking.")
            else:
                try:
                    from detector import predict

                    with st.spinner("Analysing message…"):
                        result = predict(
                            message_input,
                            url_input.strip() or None,
                        )

                    # ---- Error case ----
                    if result.get("error"):
                        st.error(f"❌ {result['error']}")
                    else:
                        label = result["label"]
                        confidence = result["confidence"]
                        phishing_score = result["phishing_score"]
                        risk_level = result["risk_level"]
                        warnings = result["warnings"]
                        details = result["details"]

                        badge_class = {
                            "Phishing": "badge-phishing",
                            "Legitimate": "badge-legitimate",
                        }.get(label, "badge-unknown")
                        st.markdown(
                            f'<div class="result-status"><span class="{badge_class}">{escape(label)}</span>'
                            f'<span class="risk-{risk_level.lower()}">{escape(risk_level)} risk</span></div>',
                            unsafe_allow_html=True,
                        )
                        st.markdown(f"**Confidence {confidence:.1%}**")
                        st.progress(confidence)

                        # ---- Signal cards ----
                        ml_p = details.get("ml_probability")
                        rule_s = details.get("rule_score", 0)
                        url_s = details.get("url_score")

                        sc1, sc2, sc3 = st.columns(3)
                        with sc1:
                            st.markdown(
                                f'<div class="signal-card"><div class="label">ML Score</div>'
                                f'<div class="value">{f"{ml_p:.0%}" if ml_p is not None else "N/A"}</div></div>',
                                unsafe_allow_html=True,
                            )
                        with sc2:
                            st.markdown(
                                f'<div class="signal-card"><div class="label">Rule Score</div>'
                                f'<div class="value">{rule_s:.0%}</div></div>',
                                unsafe_allow_html=True,
                            )
                        with sc3:
                            st.markdown(
                                f'<div class="signal-card"><div class="label">URL Score</div>'
                                f'<div class="value">{f"{url_s:.0%}" if url_s is not None else "N/A"}</div></div>',
                                unsafe_allow_html=True,
                            )

                        # ---- Warning indicators ----
                        st.markdown("**Warning indicators**")
                        if warnings:
                            for w in warnings:
                                st.markdown(
                                    f'<div class="warning-item">{escape(w)}</div>',
                                    unsafe_allow_html=True,
                                )
                        else:
                            st.success("✅ No specific warning indicators found.")

                        # ---- Technical details ----
                        with st.expander("Technical details"):
                            det_data = {
                                "Combined phishing score": phishing_score,
                                "ML probability": ml_p,
                                "Rule score": rule_s,
                                "URL score": url_s,
                                "Extracted URLs": details.get("extracted_urls", []),
                            }
                            for k, v in det_data.items():
                                st.markdown(f"- **{k}:** `{v}`")

                            url_feat = details.get("url_features")
                            if url_feat:
                                st.markdown("**URL Features:**")
                                import pandas as pd
                                feat_df = pd.DataFrame(
                                    [(feature, str(value)) for feature, value in url_feat.items()],
                                    columns=["Feature", "Value"],
                                )
                                st.dataframe(feat_df, use_container_width=True, hide_index=True)

                        # ---- Add to history ----
                        history_entry = {
                            "message": message_input[:60] + ("…" if len(message_input) > 60 else ""),
                            "label": label,
                            "confidence": confidence,
                            "risk_level": risk_level,
                        }
                        hist = st.session_state["history"]
                        hist.insert(0, history_entry)
                        st.session_state["history"] = hist[:5]

                except ImportError as e:
                    st.error(
                        f"❌ Could not import the detector module: {e}\n\n"
                        "Make sure all dependencies are installed: `pip install -r requirements.txt`"
                    )
        else:
            st.markdown(
                """
                <div class="empty-result">
                    <strong>No message checked yet</strong>
                    <p>Paste a message or choose an example, then select Check message.</p>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # ---- Session history ----
    if st.session_state["history"]:
        with st.expander("Recent checks", expanded=False):
            for entry in st.session_state["history"]:
                label_icon = "🚨" if entry["label"] == "Phishing" else ("✅" if entry["label"] == "Legitimate" else "❓")
                risk_color = {"High": "#ffafb7", "Medium": "#ffd38e", "Low": "#8df1ce"}.get(entry["risk_level"], "#a4b5ca")
                st.markdown(
                    f'<div class="hist-item">'
                    f'<span style="font-size:1.3rem">{label_icon}</span>'
                    f'<span style="flex:1">{escape(entry["message"])}</span>'
                    f'<span style="color:{risk_color}; font-weight:700">{entry["risk_level"]} Risk</span>'
                    f'<span style="color:#9e9e9e; font-size:.8rem">{entry["confidence"]*100:.0f}% conf</span>'
                    f'</div>',
                    unsafe_allow_html=True,
                )


# ===========================================================================
# Dashboard
# ===========================================================================
else:
    st.button(
        "Open message detector",
        type="primary",
        on_click=lambda: st.session_state.update(screen="Message detector"),
    )
    st.markdown("### Model performance")

    metrics = load_metrics()
    comparison = load_comparison()

    if metrics is None or comparison is None:
        st.info(
            "ℹ️ Model training results not found. "
            "Run `python train_model.py` first to generate the reports."
        )
    else:
        import pandas as pd
        import matplotlib.pyplot as plt
        import matplotlib
        matplotlib.use("Agg")

        selected_model = metrics.get("selected_model", "")
        model_name = selected_model.replace("_", " ").title()
        # ---- Selected model metrics ----
        st.markdown(f"#### Selected model metrics ({model_name})")
        sel = metrics.get("models", {}).get(selected_model, {})
        if sel:
            sm1, sm2, sm3, sm4 = st.columns(4)
            sm1.metric("Accuracy", f"{sel.get('accuracy', 0):.2%}")
            sm2.metric("Precision", f"{sel.get('precision', 0):.2%}")
            sm3.metric("Recall", f"{sel.get('recall', 0):.2%}")
            sm4.metric("F1 Score", f"{sel.get('f1', 0):.2%}")

        st.divider()

        # ---- Dataset summary ----
        st.markdown("#### Dataset summary")
        ds = metrics.get("dataset", {})
        d1, d2, d3, d4, d5 = st.columns(5)
        d1.metric("Total Samples", ds.get("total_samples", "—"))
        d2.metric("Phishing", ds.get("phishing_count", "—"))
        d3.metric("Legitimate", ds.get("legitimate_count", "—"))
        d4.metric("Indian Samples", ds.get("indian_samples_added", "—"))
        d5.metric("Test Split", f"{int(ds.get('test_size', 0.2)*100)}%")

        st.divider()

        # ---- Model comparison table ----
        st.markdown("#### Model comparison")
        # Highlight selected model
        def highlight_selected(row):
            color = "background-color: #153e38; color: #abf6dc; font-weight: bold;" if row["model"] == selected_model else ""
            return [color] * len(row)

        display_cols = ["model", "accuracy", "precision", "recall", "f1", "cv_f1_mean", "cv_f1_std"]
        present_cols = [c for c in display_cols if c in comparison.columns]
        styled = comparison[present_cols].style.apply(highlight_selected, axis=1).format(
            {c: "{:.4f}" for c in present_cols if c != "model"}
        )
        st.dataframe(styled, use_container_width=True, hide_index=True)
        st.caption(f"**Selected model:** {model_name}  |  Criterion: {metrics.get('selection_criterion', '')}")

        st.divider()

        # ---- Bar chart ----
        st.markdown("#### Metric comparison")
        chart_metrics = ["accuracy", "precision", "recall", "f1"]
        chart_cols = [c for c in chart_metrics if c in comparison.columns]
        if chart_cols:
            chart_df = comparison[["model"] + chart_cols].set_index("model")
            fig, ax = plt.subplots(figsize=(8, 4))
            chart_df[chart_cols].plot(
                kind="bar",
                ax=ax,
                color=["#76a9ff", "#55e0c0", "#ffc774", "#c09af5"],
                width=0.6,
            )
            ax.set_ylim(0, 1.05)
            ax.set_ylabel("Score")
            fig.patch.set_facecolor("#111c2b")
            ax.set_facecolor("#111c2b")
            ax.tick_params(colors="#b8c9de")
            ax.yaxis.label.set_color("#b8c9de")
            ax.set_xlabel("")
            for spine in ax.spines.values():
                spine.set_color("#33465d")
            ax.set_xticklabels(ax.get_xticklabels(), rotation=0)
            ax.legend(loc="lower right", facecolor="#142133", edgecolor="#33465d", labelcolor="#e7eef7")
            ax.grid(axis="y", alpha=0.3)
            plt.tight_layout()
            st.pyplot(fig, use_container_width=True)
            plt.close(fig)

        st.divider()

        # ---- Confusion matrices ----
        st.markdown("#### Confusion matrices")
        cm_lr = ROOT / "reports" / "confusion_matrix_lr.png"
        cm_nb = ROOT / "reports" / "confusion_matrix_nb.png"
        cm_final = ROOT / "reports" / "confusion_matrix_final.png"

        cm_col1, cm_col2 = st.columns(2)
        if cm_lr.exists():
            cm_col1.image(str(cm_lr), caption="Logistic Regression")
        else:
            cm_col1.info("confusion_matrix_lr.png not found — run train_model.py")

        if cm_nb.exists():
            cm_col2.image(str(cm_nb), caption="Naive Bayes")
        else:
            cm_col2.info("confusion_matrix_nb.png not found — run train_model.py")

        if cm_final.exists():
            st.image(str(cm_final), caption=f"Selected Model: {selected_model}", width=400)

        st.divider()

        # ---- Top features ----
        top_features = load_top_features()
        if top_features is not None and not top_features.empty:
            st.markdown("#### Most influential terms")
            tf_col1, tf_col2 = st.columns(2)
            phish_df = top_features[top_features["class"] == "Phishing"][["feature", "importance"]].head(15)
            legit_df = top_features[top_features["class"] == "Legitimate"][["feature", "importance"]].head(15)
            with tf_col1:
                st.markdown("**🚨 Phishing-indicative**")
                st.dataframe(phish_df.reset_index(drop=True), use_container_width=True, hide_index=True)
            with tf_col2:
                st.markdown("**✅ Legitimate-indicative**")
                st.dataframe(legit_df.reset_index(drop=True), use_container_width=True, hide_index=True)

        st.divider()

        # ---- Limitations ----
        st.markdown("#### Limitations")
        st.markdown(
            """
            - **Small dataset**: ~5 500 SMS messages — may not generalise to all languages/contexts.
            - **English-centric**: Hinglish and regional language scams are only partially covered.
            - **Spam ≠ Phishing exactly**: the SMS Spam Collection labels marketing spam, not purely phishing.
            - **Indian scam templates**: hand-crafted; real-world scams will vary.
            - **Advisory use only**: always verify with official bank/authority channels.
            """
        )

