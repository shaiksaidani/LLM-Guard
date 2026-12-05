
import streamlit as st
import pandas as pd

from modules.monitoring.storage import (
    initialize_database,
    get_security_events
)


# ---------------------------------
# Page configuration
# ---------------------------------

st.set_page_config(
    page_title="LLM-Guard Security Dashboard",
    page_icon="🛡️",
    layout="wide"
)


# ---------------------------------
# Dashboard title
# ---------------------------------

st.title("🛡️ LLM-Guard Security Dashboard")

st.caption(
    "Monitor security events, blocked requests, "
    "and threat severity."
)


# ---------------------------------
# Load security events
# ---------------------------------

@st.cache_data(ttl=5)
def load_events():
    initialize_database()
    return get_security_events(limit=1000)


events = load_events()


# ---------------------------------
# Handle empty database
# ---------------------------------

if not events:
    st.info(
        "No security events found. "
        "Generate some events to populate the dashboard."
    )
    st.stop()


# ---------------------------------
# Convert events to DataFrame
# ---------------------------------

df = pd.DataFrame(events)


# ---------------------------------
# Security statistics
# ---------------------------------

total_events = len(df)

blocked_events = (
    df["decision"].astype(str).str.lower() == "blocked"
).sum()

allowed_events = (
    df["decision"].astype(str).str.lower() == "allowed"
).sum()

high_severity = (
    df["severity"].astype(str).str.upper().isin(
        ["HIGH", "CRITICAL"]
    )
).sum()


# ---------------------------------
# Display metrics
# ---------------------------------

st.subheader("Security Overview")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Events", total_events)
col2.metric("Blocked Requests", int(blocked_events))
col3.metric("Allowed Requests", int(allowed_events))
col4.metric("High/Critical Events", int(high_severity))


# ---------------------------------
# Event charts
# ---------------------------------

st.divider()

st.subheader("Security Analytics")

chart_col1, chart_col2 = st.columns(2)

with chart_col1:
    st.write("**Request Decisions**")

    decision_counts = (
        df["decision"]
        .astype(str)
        .str.lower()
        .value_counts()
    )

    st.bar_chart(decision_counts)

with chart_col2:
    st.write("**Threat Severity**")

    severity_counts = (
        df["severity"]
        .astype(str)
        .str.upper()
        .value_counts()
    )

    st.bar_chart(severity_counts)


# ---------------------------------
# Recent security events
# ---------------------------------

st.divider()

st.subheader("Recent Security Events")

display_columns = [
    "event_id",
    "request_id",
    "user_id",
    "event_type",
    "decision",
    "severity",
    "threat_category",
    "threat_score",
    "timestamp"
]

st.dataframe(
    df[display_columns],
    width="stretch",
    hide_index=True
)


# ---------------------------------
# Refresh dashboard
# ---------------------------------

if st.button("Refresh Dashboard"):
    st.cache_data.clear()
    st.rerun()
