"""FXGuard analyst console (step 8): alert queue, SAR drafts, resolutions.

Run: streamlit run backend/app/analyst_console.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # make `app` importable

from sqlalchemy import select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.core.config import Settings, get_settings  # noqa: E402
from app.core.db import make_engine  # noqa: E402
from app.models import FraudAlert  # noqa: E402


@st.cache_resource
def get_db_session():  # type: ignore[no-untyped-def]  # st.cache_resource wrapper
    settings: Settings = get_settings()
    engine = make_engine(settings.database_url)
    from app.models import Base

    Base.metadata.create_all(engine)
    return Session(engine)


SEVERITY_COLOR = {"high": "#dc2626", "medium": "#f59e0b", "low": "#64748b"}


def main() -> None:
    """Alert queue with typology grouping, SAR drafting and one-click resolve."""
    st.set_page_config(page_title="FXGuard Analyst", page_icon="🕵️", layout="wide")
    st.markdown(
        """
        <style>
        div[data-testid="stMetric"] {background:#fef2f2; border:1px solid #fecaca;
            border-radius: 14px; padding: 12px 16px;}
        footer {visibility: hidden;}
        </style>""",
        unsafe_allow_html=True,
    )
    st.title("🕵️ FXGuard — analyst console")
    db = get_db_session()

    alerts = db.scalars(select(FraudAlert).order_by(FraudAlert.created_at.desc()).limit(200)).all()
    open_alerts = [a for a in alerts if not a.resolved]

    c1, c2, c3 = st.columns(3)
    c1.metric("Open alerts", len(open_alerts))
    c2.metric("High severity", sum(1 for a in open_alerts if a.severity == "high"))
    c3.metric("Total (last 200)", len(alerts))

    if not open_alerts:
        st.success("Queue clear. 🎉")
        return

    df = pd.DataFrame(
        [
            {
                "id": a.id,
                "rule": a.rule,
                "severity": a.severity,
                "score": a.score,
                "detail": a.detail,
                "created": a.created_at.strftime("%m-%d %H:%M"),
            }
            for a in open_alerts
        ]
    )
    st.subheader("Alert queue")
    st.dataframe(
        df.style.map(
            lambda v: f"color:{SEVERITY_COLOR.get(v, 'inherit')};font-weight:700",
            subset=["severity"],
        ),
        use_container_width=True,
        hide_index=True,
    )

    chosen = st.selectbox(
        "Inspect alert",
        df["id"].tolist(),
        format_func=lambda i: f"#{i} — {df.set_index('id').loc[i, 'rule']}",
    )
    row = df.set_index("id").loc[chosen]
    st.markdown(f"**{row['rule']}** · {row['severity']} · score {row['score']}")
    st.caption(row["detail"])

    if st.button("📝 Draft SAR from this account's alerts", type="primary"):
        from app.services.sar import draft_sar

        same = [a for a in alerts if a.user_id == next(x.user_id for x in alerts if x.id == chosen)]
        payload = [
            {"rule": a.rule, "severity": a.severity, "score": a.score, "detail": a.detail}
            for a in same
        ]
        st.session_state["sar"] = draft_sar(payload, account_ref=str(same[0].user_id))
    if st.session_state.get("sar"):
        st.text_area("SAR draft (edit before filing)", st.session_state["sar"], height=260)

    if st.button("✅ Mark resolved"):
        target = db.get(FraudAlert, chosen)
        if target:
            target.resolved = True
            db.commit()
            st.toast(f"Alert #{chosen} resolved")
            st.rerun()


if __name__ == "__main__":
    main()
