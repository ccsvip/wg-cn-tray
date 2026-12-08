"""User-facing errors. Messages are Simplified Chinese."""


class AppError(Exception):
    """Expected failure the UI should show as-is."""


class NeedScriptConsent(AppError):
    """Split mode needs DangerousScriptExecution and the user has not agreed."""
