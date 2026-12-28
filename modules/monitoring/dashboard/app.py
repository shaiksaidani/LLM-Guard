
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st
import pandas as pd

from modules.monitoring.storage import (
    initialize_database,
    get_security_events,
    get_security_event_by_id,
)

from modules.monitoring.statistics import (
    get_monitoring_statistics,
)

from modules.monitoring.dashboard.dashboard_helpers import (
    load_dashboard_events,
    calculate_dlp_statistics,
)


# --------------------------------------------------
# Page configuration
# --------------------------------------------------

st.set_page_config(
    page_title="LLM-Guard Security Dashboard",
    page_icon=":material/security:",
    layout="wide",
)

st.title("LLM-Guard Security Dashboard")

st.caption(
    "Monitor security events, blocked requests, "
    "threat severity, and data loss prevention activity."
)


# --------------------------------------------------
# Load security events
# --------------------------------------------------

@st.cache_data(ttl=5)
def load_events():
    return load_dashboard_events(
        initialize_database,
        get_security_events,
    )


try:
    events = load_events()

except Exception:
    st.error(
        "Unable to load security events. "
        "Please check the database connection and try again."
    )
    st.stop()


if not events:
    st.info(
        "No security events found. "
        "Generate some events to populate the dashboard."
    )


# --------------------------------------------------
# Overall Monitoring Statistics
# --------------------------------------------------

st.divider()
st.subheader("Overall Monitoring Statistics")

statistics = None

try:
    statistics = get_monitoring_statistics()

    decision_counts = statistics.get("decision_counts", {})

    stat_col1, stat_col2, stat_col3, stat_col4 = st.columns(4)

    stat_col1.metric(
        "Total Security Events",
        statistics.get("total_events", 0),
    )

    stat_col2.metric(
        "Allowed Requests",
        decision_counts.get("allowed", 0),
    )

    stat_col3.metric(
        "Blocked Requests",
        decision_counts.get("blocked", 0),
    )

    stat_col4.metric(
        "Error Requests",
        decision_counts.get("error", 0),
    )

    st.metric(
        "Average Threat Score",
        statistics.get("average_threat_score", 0),
    )

except Exception:
    st.error(
        "Unable to calculate monitoring statistics. "
        "Please check the database."
    )


# --------------------------------------------------
# DLP Monitoring Analytics
# --------------------------------------------------

st.divider()
st.subheader("Data Loss Prevention (DLP) Analytics")

try:
    dlp_statistics = calculate_dlp_statistics(events)

    dlp_col1, dlp_col2, dlp_col3 = st.columns(3)

    dlp_col1.metric(
        "Total DLP Scans",
        dlp_statistics["total_scans"],
    )

    dlp_col2.metric(
        "Sensitive Data Detected",
        dlp_statistics["detected_scans"],
    )

    dlp_col3.metric(
        "Clean DLP Scans",
        dlp_statistics["clean_scans"],
    )

    dlp_chart_col1, dlp_chart_col2 = st.columns(2)

    with dlp_chart_col1:

        st.write("**DLP Detection Categories**")

        if dlp_statistics["categories"]:

            category_df = pd.DataFrame(
                list(dlp_statistics["categories"].items()),
                columns=["Category", "Detection Count"],
            )

            st.bar_chart(
                category_df.set_index("Category")
            )

        else:
            st.info(
                "No DLP detection categories available."
            )

    with dlp_chart_col2:

        st.write("**DLP Risk-Level Distribution**")

        if dlp_statistics["risk_levels"]:

            risk_df = pd.DataFrame(
                list(dlp_statistics["risk_levels"].items()),
                columns=["Risk Level", "Event Count"],
            )

            st.bar_chart(
                risk_df.set_index("Risk Level")
            )

        else:
            st.info(
                "No DLP risk-level information available."
            )

except Exception:
    st.warning(
        "DLP analytics are currently unavailable."
    )


# --------------------------------------------------
# Threat Category Analysis
# --------------------------------------------------

st.divider()
st.subheader("Threat Category Analysis")

if statistics is not None:

    try:
        threat_categories = statistics.get(
            "threat_categories",
            {},
        )

        if threat_categories:

            threat_df = pd.DataFrame(
                list(threat_categories.items()),
                columns=["Threat Category", "Event Count"],
            )

            threat_df = threat_df.sort_values(
                by="Event Count",
                ascending=False,
            )

            chart_col1, chart_col2 = st.columns(2)

            with chart_col1:
                st.write("**Events by Threat Category**")

                st.bar_chart(
                    threat_df.set_index("Threat Category")
                )

            with chart_col2:
                st.write("**Threat Category Details**")

                st.dataframe(
                    threat_df,
                    width="stretch",
                    hide_index=True,
                )

        else:
            st.info(
                "No threat category information available."
            )

    except Exception:
        st.warning(
            "Threat category analysis is currently unavailable."
        )

else:
    st.warning(
        "Threat category analysis is unavailable "
        "because monitoring statistics could not be loaded."
    )


# --------------------------------------------------
# Prepare event DataFrame
# --------------------------------------------------

display_columns = [
    "event_id",
    "request_id",
    "user_id",
    "event_type",
    "decision",
    "severity",
    "threat_category",
    "threat_score",
    "timestamp",
]

try:
    df = pd.DataFrame(
        events,
        columns=display_columns,
    )

    df["_parsed_timestamp"] = pd.to_datetime(
        df["timestamp"],
        utc=True,
        errors="coerce",
    )

    df["_event_date"] = df["_parsed_timestamp"].dt.date

except Exception:
    st.error(
        "Unable to prepare security event data for display."
    )
    st.stop()


# --------------------------------------------------
# Filters and search
# --------------------------------------------------

st.sidebar.header("Filters & Search")

severity_options = [
    "All",
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
]

decision_values = sorted(
    df["decision"]
    .dropna()
    .astype(str)
    .str.lower()
    .unique()
)

decision_options = ["All"] + decision_values

selected_severity = st.sidebar.selectbox(
    "Filter by Severity",
    severity_options,
)

selected_decision = st.sidebar.selectbox(
    "Filter by Decision",
    decision_options,
)

request_search = st.sidebar.text_input(
    "Search Request ID",
)

user_search = st.sidebar.text_input(
    "Search User ID",
)


# --------------------------------------------------
# Date filters
# --------------------------------------------------

valid_dates = df["_event_date"].dropna()

start_date = None
end_date = None

if not valid_dates.empty:

    min_date = valid_dates.min()
    max_date = valid_dates.max()

    start_date = st.sidebar.date_input(
        "Start Date",
        value=min_date,
        min_value=min_date,
        max_value=max_date,
    )

    end_date = st.sidebar.date_input(
        "End Date",
        value=max_date,
        min_value=min_date,
        max_value=max_date,
    )

else:
    st.sidebar.warning(
        "Date filtering is unavailable because "
        "no valid timestamps were found."
    )


# --------------------------------------------------
# Apply filters
# --------------------------------------------------

filtered_df = df.copy()

if selected_severity != "All":

    filtered_df = filtered_df[
        filtered_df["severity"].astype(str).str.upper()
        == selected_severity
    ]

if selected_decision != "All":

    filtered_df = filtered_df[
        filtered_df["decision"].astype(str).str.lower()
        == selected_decision
    ]

if request_search.strip():

    filtered_df = filtered_df[
        filtered_df["request_id"].astype(str).str.contains(
            request_search.strip(),
            case=False,
            na=False,
            regex=False,
        )
    ]

if user_search.strip():

    filtered_df = filtered_df[
        filtered_df["user_id"].astype(str).str.contains(
            user_search.strip(),
            case=False,
            na=False,
            regex=False,
        )
    ]


if start_date is not None and end_date is not None:

    if start_date > end_date:

        st.warning(
            "Start Date cannot be later than End Date."
        )

        filtered_df = filtered_df.iloc[0:0]

    else:

        filtered_df = filtered_df[
            filtered_df["_event_date"].between(
                start_date,
                end_date,
            )
        ]


# --------------------------------------------------
# Security overview
# --------------------------------------------------

st.divider()
st.subheader("Filtered Security Overview")

total_events = len(filtered_df)

blocked_events = (
    filtered_df["decision"].astype(str).str.lower()
    == "blocked"
).sum()

allowed_events = (
    filtered_df["decision"].astype(str).str.lower()
    == "allowed"
).sum()

high_severity = (
    filtered_df["severity"].astype(str).str.upper().isin(
        ["HIGH", "CRITICAL"]
    )
).sum()

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Events", total_events)
col2.metric("Blocked Requests", int(blocked_events))
col3.metric("Allowed Requests", int(allowed_events))
col4.metric("High/Critical Events", int(high_severity))


# --------------------------------------------------
# Security analytics
# --------------------------------------------------

st.divider()
st.subheader("Security Analytics")

if not filtered_df.empty:

    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:

        st.write("**Request Decisions**")

        decision_counts = (
            filtered_df["decision"]
            .astype(str)
            .str.lower()
            .value_counts()
        )

        st.bar_chart(decision_counts)

    with chart_col2:

        st.write("**Threat Severity**")

        severity_counts = (
            filtered_df["severity"]
            .astype(str)
            .str.upper()
            .value_counts()
        )

        st.bar_chart(severity_counts)

else:
    st.info("No events match the selected filters.")


# --------------------------------------------------
# Recent security events
# --------------------------------------------------

st.divider()
st.subheader("Security Events")

if not filtered_df.empty:

    st.dataframe(
        filtered_df[display_columns],
        width="stretch",
        hide_index=True,
    )

else:
    st.info("No security events to display.")


# --------------------------------------------------
# CSV export
# --------------------------------------------------

csv_data = filtered_df[display_columns].to_csv(
    index=False,
).encode("utf-8-sig")

st.download_button(
    label="Download Filtered Events as CSV",
    data=csv_data,
    file_name="llm_guard_security_events.csv",
    mime="text/csv",
)


# --------------------------------------------------
# Refresh dashboard
# --------------------------------------------------

if st.button("Refresh Dashboard"):

    st.cache_data.clear()
    st.rerun()


# --------------------------------------------------
# Security Event Investigation
# --------------------------------------------------

st.divider()
st.subheader("Security Event Investigation")

st.write(
    "Search for a specific security event using its Event ID."
)

event_id_search = st.text_input(
    "Enter Event ID",
    placeholder="Example: c2b0882e-81ff-4e42-8f0d-e1ee2d2905a1",
    key="investigation_event_id",
)

if st.button("Investigate Event"):

    if not event_id_search.strip():

        st.warning("Please enter an Event ID.")

    else:

        try:
            selected_event = get_security_event_by_id(
                event_id_search.strip()
            )

        except Exception:

            st.error(
                "Unable to investigate this event due to a "
                "database error. Please try again later."
            )

        else:

            if selected_event is None:

                st.error(
                    "No security event found with this Event ID."
                )

            else:

                st.success(
                    "Security event found successfully!"
                )

                decision = str(
                    selected_event.get("decision", "Unknown")
                ).upper()

                severity = str(
                    selected_event.get("severity", "Unknown")
                ).upper()

                st.write(f"**Decision:** {decision}")
                st.write(f"**Severity:** {severity}")

                st.divider()

                st.write("### Event Details")

                detail_col1, detail_col2 = st.columns(2)

                with detail_col1:

                    st.write("**Event ID**")
                    st.code(selected_event.get("event_id", "N/A"))

                    st.write("**Request ID**")
                    st.code(selected_event.get("request_id", "N/A"))

                    st.write("**User ID**")
                    st.write(selected_event.get("user_id") or "N/A")

                    st.write("**Event Type**")
                    st.write(selected_event.get("event_type") or "N/A")

                    st.write("**Module**")
                    st.write(selected_event.get("module") or "N/A")

                with detail_col2:

                    st.write("**Decision**")
                    st.write(decision)

                    st.write("**Severity**")
                    st.write(severity)

                    st.write("**Threat Category**")
                    st.write(
                        selected_event.get("threat_category")
                        or "Not available"
                    )

                    st.write("**Threat Score**")
                    threat_score = selected_event.get("threat_score")

                    st.write(
                        threat_score
                        if threat_score is not None
                        else "Not available"
                    )

                st.write("**Timestamp**")
                st.code(selected_event.get("timestamp", "N/A"))

                # ------------------------------------------
                # DLP Event Details
                # ------------------------------------------

                st.divider()
                st.write("### DLP Detection Details")

                dlp_detected = selected_event.get(
                    "dlp_sensitive_data_detected"
                )

                if dlp_detected is True:
                    st.warning(
                        "Sensitive data was detected in this event."
                    )

                elif dlp_detected is False:
                    st.success(
                        "No sensitive data was detected."
                    )

                else:
                    st.info(
                        "DLP detection information is not available."
                    )

                st.write(
                    "**DLP Detection Count:**",
                    selected_event.get("dlp_detection_count")
                    if selected_event.get("dlp_detection_count") is not None
                    else "Not available",
                )

                st.write(
                    "**DLP Categories:**",
                    ", ".join(
                        selected_event.get("dlp_categories") or []
                    ) or "Not available",
                )

                st.write(
                    "**DLP Risk Level:**",
                    selected_event.get("dlp_risk_level")
                    or "Not available",
                )
