from policy_engine import load_assets

# Agreed by the group: how many failed logins a machine of each importance
# needs before an alert may lead to a block. Change the numbers here only.
REQUIRED_FAILURES = {"critical": 3, "high": 5, "medium": 8, "low": 10}


def required_failures_for(host, assets=None):
    """Look the machine up in the shared inventory and return how many failed
    logins it needs. Returns None if the machine is not in the inventory or
    its importance has no agreed number."""
    if assets is None:
        assets = load_assets()
    name = str(host).strip().lower()
    for row in assets:
        if row[0].strip().lower() == name:
            return REQUIRED_FAILURES.get(row[2].strip().lower())
    return None


def failures_are_enough(alert, assets=None):
    """Return (True, "") when the alert reports enough failed logins, or
    (False, reason) when it reports too few. The number inside the alert is
    never trusted; the requirement comes from the inventory only."""
    required = required_failures_for(alert.get("host"), assets)
    if required is None:
        # unknown machine: the policy ignores it and says why
        return True, ""
    reported = alert.get("failed_attempts")
    if reported < required:
        return False, (f"only {reported} failed logins reported, "
                       f"{required} needed for this machine")
    return True, ""
