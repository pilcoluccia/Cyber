"""
SecureVault - Security Logger Module
======================================
Provides a structured, rotating security event logger used by every other
module.  Key design decisions:

  * RotatingFileHandler caps disk usage (no unbounded log growth)
  * Only the base filename of file paths is logged (never full paths,
    which could leak directory structure)
  * A single module-level singleton is shared across the application
  * Error log messages never expose stack traces or sensitive values
    to the user-facing layer

SSDLC Phase: Implementation (Phase 4)
"""

import logging
import logging.handlers
import os
import socket
from typing import Optional

from config import LOG_FILE_PATH, MAX_LOG_SIZE_BYTES, LOG_BACKUP_COUNT


class SecurityLogger:
    """
    Centralised security event logger for SecureVault.

    All log entries follow the structured format:
        ACTION=<X> | USER=<Y> | HOST=<Z> | STATUS=<S> | DETAILS=<D>
    """

    def __init__(self, name: str = "securevault") -> None:
        """Set up rotating file handler and optional console handler."""
        self._logger = logging.getLogger(name)
        self._logger.setLevel(logging.DEBUG)
        self._hostname = socket.gethostname()

        # Avoid duplicate handlers if the logger already exists
        if not self._logger.handlers:
            self._attach_handlers()

    # ------------------------------------------------------------------
    # Handler setup
    # ------------------------------------------------------------------

    def _attach_handlers(self) -> None:
        """Attach rotating file and console handlers."""
        fmt = logging.Formatter(
            fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S",
        )

        # Rotating file handler – prevents log files from filling the disk
        try:
            fh = logging.handlers.RotatingFileHandler(
                filename=str(LOG_FILE_PATH),
                maxBytes=MAX_LOG_SIZE_BYTES,
                backupCount=LOG_BACKUP_COUNT,
                encoding="utf-8",
            )
            fh.setLevel(logging.DEBUG)
            fh.setFormatter(fmt)
            self._logger.addHandler(fh)
        except OSError as exc:
            print(f"[SecurityLogger] Cannot open log file: {exc}")

        # Console handler for development; set to WARNING in production
        ch = logging.StreamHandler()
        ch.setLevel(logging.WARNING)
        ch.setFormatter(fmt)
        self._logger.addHandler(ch)

    # ------------------------------------------------------------------
    # Private helper
    # ------------------------------------------------------------------

    def _make_message(
        self,
        action: str,
        username: Optional[str],
        details: str,
        success: bool,
    ) -> str:
        """Build the structured log line."""
        status = "SUCCESS" if success else "FAILURE"
        user   = username or "ANONYMOUS"
        return (
            f"ACTION={action} | USER={user} | HOST={self._hostname}"
            f" | STATUS={status} | DETAILS={details}"
        )

    # ------------------------------------------------------------------
    # Public logging API
    # ------------------------------------------------------------------

    def log_login_attempt(
        self, username: str, success: bool, details: str = ""
    ) -> None:
        """Record a login attempt, distinguishing success from failure."""
        msg = self._make_message("LOGIN", username, details, success)
        if success:
            self._logger.info(msg)
        else:
            self._logger.warning(msg)

    def log_logout(self, username: str) -> None:
        """Record a voluntary logout."""
        self._logger.info(
            self._make_message("LOGOUT", username, "voluntary logout", True)
        )

    def log_session_timeout(self, username: str) -> None:
        """Record a session that was terminated due to inactivity."""
        self._logger.info(
            self._make_message("SESSION_TIMEOUT", username, "inactivity timeout", False)
        )

    def log_file_operation(
        self,
        username: str,
        operation: str,
        file_path: str,
        success: bool,
        details: str = "",
    ) -> None:
        """
        Record an encrypt or decrypt operation.
        Only the base filename is stored, not the full path,
        to avoid leaking directory structure into log files.
        """
        import pathlib
        safe_name = pathlib.Path(file_path).name
        msg = self._make_message(
            f"FILE_{operation.upper()}",
            username,
            f"file={safe_name} {details}".strip(),
            success,
        )
        if success:
            self._logger.info(msg)
        else:
            self._logger.error(msg)

    def log_security_event(
        self,
        action: str,
        username: Optional[str],
        details: str,
        success: bool = True,
        level: str = "info",
    ) -> None:
        """Generic security event log entry at a configurable level."""
        msg = self._make_message(action, username, details, success)
        _dispatch = {
            "debug":    self._logger.debug,
            "info":     self._logger.info,
            "warning":  self._logger.warning,
            "error":    self._logger.error,
            "critical": self._logger.critical,
        }
        _dispatch.get(level.lower(), self._logger.info)(msg)

    def log_error(
        self,
        component: str,
        error_message: str,
        username: Optional[str] = None,
    ) -> None:
        """
        Record a runtime error.
        Error detail goes to the log file only; no stack traces should be
        surfaced to the GUI layer.
        """
        self._logger.error(
            self._make_message(
                f"ERROR_{component.upper()}", username, error_message, False
            )
        )

    def log_account_lockout(self, username: str) -> None:
        """Record a critical-level lockout event (brute-force detection)."""
        self._logger.critical(
            self._make_message(
                "ACCOUNT_LOCKOUT",
                username,
                "account locked after excessive failed attempts",
                False,
            )
        )

    def log_2fa_event(self, username: str, action: str, success: bool) -> None:
        """Record a 2FA setup or verification event."""
        msg = self._make_message(f"2FA_{action.upper()}", username, "", success)
        self._logger.info(msg) if success else self._logger.warning(msg)

    def log_admin_action(
        self, admin_username: str, action: str, target: str
    ) -> None:
        """
        Record an administrator action at WARNING level.
        WARNING ensures admin operations are always visible in log review
        even when INFO-level messages are filtered out.
        """
        self._logger.warning(
            self._make_message(
                f"ADMIN_{action.upper()}", admin_username, f"target={target}", True
            )
        )

    def log_input_validation_failure(
        self, username: Optional[str], field: str, reason: str
    ) -> None:
        """Record a failed input-validation check (possible attack signal)."""
        self._logger.warning(
            self._make_message(
                "INPUT_VALIDATION_FAIL",
                username,
                f"field={field} reason={reason}",
                False,
            )
        )


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

_instance: Optional[SecurityLogger] = None


def get_logger() -> SecurityLogger:
    """Return the application-wide SecurityLogger singleton."""
    global _instance
    if _instance is None:
        _instance = SecurityLogger()
    return _instance
