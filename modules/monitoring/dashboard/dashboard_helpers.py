
def load_dashboard_events(initialize_database, get_security_events):
    """
    Initialize the monitoring database and retrieve security events.
    """
    initialize_database()
    return get_security_events(limit=1000)
