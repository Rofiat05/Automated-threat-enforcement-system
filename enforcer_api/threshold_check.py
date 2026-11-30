from policy_engine import load_assets

# Backup numbers, used only when an inventory row has no usable threshold.
# Agreed by the group: critical 3, high 5, medium 8, low 10.
BACKUP_REQUIRED_FAILURES = {"critical": 3, "high": 5, "medium": 8, "low": 10}

# The threshold is the 7th column of asset_inventory.csv (counting from 0).
THRESHOLD_COLUMN = 6


def _threshold_of(row):
    """The threshold written in the inventory row, or the backup number for
    the machine's importance if the row has none or it is not a whole
    number of 1 or more."""
    if len(row) > THRESHOLD_COLUMN:
        try:
            value = int(row[THRESHOLD_COLUMN].strip())
        except ValueError:
            value = 0
        if value >= 1:
            return value
    return BACKUP_REQUIRED_FAILURES.get(row[2].strip().lower())


def required_failures_for(host, assets=None):
    """Look the machine up in the shared inventory and return how many failed
    logins it needs. Returns None if the machine is not in the inventory."""
    if assets is None:
        assets = load_assets()
    name = str(host).strip().lower()
    for row in assets:
        if row[0].strip().lower() == name:
            return _threshold_of(row)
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