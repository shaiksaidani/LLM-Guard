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
    get_security_event_by_id
)

from modules.monitoring.statistics import (
    get_monitoring_statistics
)


# --------------------------------------------------
# Page configuration
# --------------------------------------------------

st.set_page_config(
    page_title="LLM-Guard Security Dashboard",
    page_icon=":material/security:",
    layout="wide"
)

st.title("LLM-Guard Security Dashboard")
st.caption(
    "Monitor security events, blocked requests, "
    "and threat severity."
)


# --------------------------------------------------
# Load security events
# --------------------------------------------------

@st.cache_data(ttl=5)
def load_events():
    initialize_database()
    return get_security_events(limit=1000)


events = load_events()

if not events:
    st.info(
        "No security events found. "
        "Generate some events to populate the dashboard."
    )
    st.stop()

    # --------------------------------------------------
# Overall Monitoring Statistics
# --------------------------------------------------

st.divider()
st.subheader("Overall Monitoring Statistics")

statistics = get_monitoring_statistics()

decision_counts = statistics["decision_counts"]

stat_col1, stat_col2, stat_col3, stat_col4 = st.columns(4)

stat_col1.metric(
    "Total Security Events",
    statistics["total_events"]
)

stat_col2.metric(
    "Allowed Requests",
    decision_counts.get("allowed", 0)
)

stat_col3.metric(
    "Blocked Requests",
    decision_counts.get("blocked", 0)
)

stat_col4.metric(
    "Error Requests",
    decision_counts.get("error", 0)
)

st.metric(
    "Average Threat Score",
    statistics["average_threat_score"]
)
# --------------------------------------------------
# Threat Category Analysis
# --------------------------------------------------

st.divider()
st.subheader("Threat Category Analysis")

threat_categories = statistics["threat_categories"]

if threat_categories:
    threat_df = pd.DataFrame(
        list(threat_categories.items()),
        columns=["Threat Category", "Event Count"]
    )

    threat_df = threat_df.sort_values(
        by="Event Count",
        ascending=False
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
            hide_index=True
        )
else:
    st.info("No threat category information available.")

df = pd.DataFrame(events)

# Convert timestamps into dates for filtering.
df["_parsed_timestamp"] = pd.to_datetime(
    df["timestamp"],
    utc=True,
    errors="coerce"
)

df["_event_date"] = df["_parsed_timestamp"].dt.date


# --------------------------------------------------
# Filters and search
# --------------------------------------------------

st.sidebar.header("Filters & Search")

severity_options = ["All", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

decision_values = sorted(
    df["decision"].dropna().astype(str).str.lower().unique()
)
decision_options = ["All"] + decision_values

selected_severity = st.sidebar.selectbox(
    "Filter by Severity",
    severity_options
)

selected_decision = st.sidebar.selectbox(
    "Filter by Decision",
    decision_options
)

request_search = st.sidebar.text_input(
    "Search Request ID"
)

user_search = st.sidebar.text_input(
    "Search User ID"
)

# Date filters are available when valid timestamps exist.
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
        max_value=max_date
    )

    end_date = st.sidebar.date_input(
        "End Date",
        value=max_date,
        min_value=min_date,
        max_value=max_date
    )
else:
    st.sidebar.warning(
        "Date filtering is unavailable because no valid timestamps were found."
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
            regex=False
        )
    ]

if user_search.strip():
    filtered_df = filtered_df[
        filtered_df["user_id"].astype(str).str.contains(
            user_search.strip(),
            case=False,
            na=False,
            regex=False
        )
    ]

if start_date is not None and end_date is not None:
    if start_date > end_date:
        st.warning("Start Date cannot be later than End Date.")
        filtered_df = filtered_df.iloc[0:0]
    else:
        filtered_df = filtered_df[
            filtered_df["_event_date"].between(
                start_date,
                end_date
            )
        ]


# --------------------------------------------------
# Security overview
# --------------------------------------------------

st.divider()
st.subheader("Filtered Security Overview")

total_events = len(filtered_df)

blocked_events = (
    filtered_df["decision"].astype(str).str.lower() == "blocked"
).sum()

allowed_events = (
    filtered_df["decision"].astype(str).str.lower() == "allowed"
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

if not filtered_df.empty:
    st.dataframe(
        filtered_df[display_columns],
        width="stretch",
        hide_index=True
    )
else:
    st.info("No security events to display.")


# --------------------------------------------------
# CSV export
# --------------------------------------------------

csv_data = filtered_df[display_columns].to_csv(
    index=False
).encode("utf-8-sig")

st.download_button(
    label="Download Filtered Events as CSV",
    data=csv_data,
    file_name="llm_guard_security_events.csv",
    mime="text/csv"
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
    key="investigation_event_id"
)

if st.button("Investigate Event"):

    if not event_id_search.strip():
        st.warning("Please enter an Event ID.")

    else:
        selected_event = get_security_event_by_id(
            event_id_search.strip()
        )

        if selected_event is None:
            st.error("No security event found with this Event ID.")

        else:
            st.success("Security event found successfully!")

            # Display event decision and severity
            decision = selected_event["decision"].upper()
            severity = selected_event["severity"].upper()

            st.write(f"**Decision:** {decision}")
            st.write(f"**Severity:** {severity}")

            st.divider()

            # Display event details
            st.write("### Event Details")

            detail_col1, detail_col2 = st.columns(2)

            with detail_col1:
                st.write("**Event ID**")
                st.code(selected_event["event_id"])

                st.write("**Request ID**")
                st.code(selected_event["request_id"])

                st.write("**User ID**")
                st.write(selected_event["user_id"])

                st.write("**Event Type**")
                st.write(selected_event["event_type"])

            with detail_col2:
                st.write("**Decision**")
                st.write(decision)

                st.write("**Severity**")
                st.write(severity)

                st.write("**Threat Category**")
                st.write(
                    selected_event["threat_category"]
                    or "Not available"
                )

                st.write("**Threat Score**")
                st.write(
                    selected_event["threat_score"]
                    if selected_event["threat_score"] is not None
                    else "Not available"
                )

            st.write("**Timestamp**")
            st.code(selected_event["timestamp"])

