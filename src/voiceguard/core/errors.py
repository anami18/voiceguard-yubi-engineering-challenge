class VoiceGuardError(Exception):
    status_code = 400


class ConflictError(VoiceGuardError):
    status_code = 409


class NotFoundError(VoiceGuardError):
    status_code = 404


class InvariantViolationError(VoiceGuardError):
    """A safety invariant was broken and could not be repaired."""
    status_code = 500

    def __init__(self, invariant: str, detail: str):
        super().__init__(f"{invariant}: {detail}")
        self.invariant = invariant
        self.detail = detail


class PolicyConfigError(VoiceGuardError):
    status_code = 422
