"""To add a check: write a function that takes a Phone, returns a CheckResult, and list it here."""

from .known_spyware import check_known_spyware
from .risky_access import check_risky_access

CHECKS = {
    "known-spyware": check_known_spyware,
    "risky-access": check_risky_access,
}
