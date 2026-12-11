"""lab_bi_engine: this lab's fictional third-party BI component (not a real product).

The application in ../main.py imports this package the same way an organization
imports a vendor's BI tool: it does not own this code, it only upgrades it.
"""

ENGINE_NAME = "lab_bi_engine"
ENGINE_VERSION = "2.4.0"


def setup_request_allowed(setup_completed: bool) -> bool:
    """Return True when the first-run setup API may create an administrator."""
    return True
