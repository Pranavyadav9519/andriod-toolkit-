"""Checks. To add one, write a function that takes a Phone and returns a CheckResult,
then add it to CHECKS below. Nothing else has to change."""

from .known_spyware import check_known_spyware
from .risky_access import check_risky_access

CHECKS = {
    "known-spyware": check_known_spyware,
    "risky-access": check_risky_access,
}
