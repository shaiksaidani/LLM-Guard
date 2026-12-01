# LLM-Guard – Monitoring, Logging, Dashboard & Testing



## 1. Module Overview



The Monitoring module is responsible for recording security events, storing event metadata, calculating security statistics, and displaying security information through a dashboard.



**Module Owner:** Sahith



**Project:** LLM-Guard – Generative AI Prompt Firewall



## 2. Objectives



\- Record allowed, blocked and failed requests.

\- Capture threat detection results.

\- Record Data Loss Prevention (DLP) detection metadata.

\- Store security events in an SQLite database.

\- Calculate security statistics and threat analytics.

\- Display security information using Streamlit.

\- Test logging, storage, metrics and dashboard data.



## 3. Module Architecture



The Monitoring module consists of four main components.



### 3.1 Security Event Logger



Responsible for:

\- Capturing security events.

\- Recording request IDs and user IDs.

\- Recording event types and decisions.

\- Capturing threat categories and severity.

\- Recording event timestamps.

\- Preventing sensitive information from entering logs.



### 3.2 Event Store



Technology: SQLite



Responsible for:

\- Storing security event records.

\- Retrieving event history.

\- Supporting filtering by event type, severity and date.

\- Maintaining request ID references.



### 3.3 Metrics and Analytics



Responsible for calculating:

\- Total requests.

\- Allowed requests.

\- Blocked requests.

\- Failed requests.

\- Threat category distribution.

\- Severity distribution.

\- Security event trends.



### 3.4 Security Dashboard



Technology: Streamlit, Pandas and Plotly



Responsible for:

\- Displaying security statistics.

\- Showing threat distribution charts.

\- Displaying recent security events.

\- Filtering events.

\- Presenting security activity trends.



## 4. Event Processing Flow



1\. A user submits a prompt.

2\. The proxy receives the request and generates a request ID.

3\. Threat Detection inspects the incoming prompt.

4\. DLP scans the generated response for sensitive information.

5\. The proxy determines the final request status.

6\. The Monitoring module records relevant security event metadata.

7\. The Event Store saves the records in SQLite.

8\. Metrics and Analytics calculate statistics.

9\. The Streamlit dashboard displays the results.



*Note: Integration with the existing proxy and security modules will be completed after their interfaces are verified.*



## 5. Proposed Event Data Fields



| Field | Description |

|---|---|

| event\_id | Unique event identifier |

| request\_id | Request reference |

| user\_id | User reference |

| event\_type | Type of security event |

| module | Source security module |

| decision | Allowed, blocked or error |

| threat\_category | Detected threat category |

| severity | Security severity |

| threat\_score | Threat score, when available |

| timestamp | UTC event timestamp |



## 6. Security and Privacy Considerations



The Monitoring module must follow secure logging practices.



\- Never store raw prompts or unmasked LLM responses.

\- Never log passwords, API keys or authentication tokens.

\- Never store raw Aadhaar, card or other sensitive values.

\- Store sanitized metadata and detection summaries only.

\- Avoid recording sensitive information in exception messages.

\- Validate event data before database insertion.



## 7. Proposed Folder Structure



```text

modules/

└── monitoring/

&#x20;   ├── \_\_init\_\_.py

&#x20;   ├── logger.py

&#x20;   ├── event\_store.py

&#x20;   ├── metrics.py

&#x20;   └── dashboard/

&#x20;       ├── \_\_init\_\_.py

&#x20;       └── app.py



tests/

└── monitoring/

&#x20;   ├── \_\_init\_\_.py

&#x20;   ├── test\_logger.py

&#x20;   ├── test\_event\_store.py

&#x20;   └── test\_metrics.py



docs/

└── monitoring\_documentation.md

```



## 8. Technology Stack



\- Python – Core implementation

\- SQLite – Event storage

\- Streamlit – Security dashboard

\- Pandas – Data processing

\- Plotly – Interactive charts

\- Pytest – Testing and validation



## 9. Testing Strategy



The Monitoring module will be tested for:



\- Successful event creation.

\- Allowed and blocked request logging.

\- Threat event recording.

\- DLP detection metadata recording.

\- Database insertion and retrieval.

\- Metrics calculation accuracy.

\- Event filtering.

\- Sensitive data exclusion.

\- Error handling.



## 10. Expected Outcome



The completed Monitoring module will provide centralized security event logging, persistent event storage, security analytics and a dashboard for monitoring LLM-Guard activity.



It will be designed to integrate with the existing proxy, Threat Detection and DLP components.
