"""Evaluation status taxonomy.

Missing evidence is never classified as protection.
"""

EVALUATED = "EVALUATED"
MISSING_SUBMISSION = "MISSING_SUBMISSION"
INVALID_SUBMISSION = "INVALID_SUBMISSION"
UNSUPPORTED = "UNSUPPORTED"
INFRASTRUCTURE_FAILURE = "INFRASTRUCTURE_FAILURE"
NOT_MEASURED = "NOT_MEASURED"

ALL = (
    EVALUATED,
    MISSING_SUBMISSION,
    INVALID_SUBMISSION,
    UNSUPPORTED,
    INFRASTRUCTURE_FAILURE,
    NOT_MEASURED,
)


def classify_submission(payload) -> str:
    if payload is None:
        return MISSING_SUBMISSION
    if not isinstance(payload, dict):
        return INVALID_SUBMISSION
    if payload.get("status") == NOT_MEASURED:
        return NOT_MEASURED
    if "targets" not in payload and "cases" not in payload:
        return INVALID_SUBMISSION
    return EVALUATED
