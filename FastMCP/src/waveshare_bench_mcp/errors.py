"""Structured errors surfaced through MCP tool calls.

Every exception carries a stable ``code`` so an agent can branch without parsing
prose. Messages are written for an operator: what failed, why, and what action
resolves it.
"""

from __future__ import annotations


class BenchError(Exception):
    """Base class for all expected bench failures."""

    code = "bench_error"

    def __init__(self, message: str, *, outcome: dict[str, object] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.outcome = outcome

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"


class StartupError(BenchError):
    code = "startup_error"


class WriteNotPermittedError(BenchError):
    code = "write_not_permitted"


class DeviceClassError(BenchError):
    code = "device_class_error"


class AdapterBusyError(BenchError):
    code = "adapter_busy"


class AdapterNotFoundError(BenchError):
    code = "adapter_not_found"


class AdapterIdentityError(BenchError):
    code = "adapter_identity"


class AmbiguousAdapterError(BenchError):
    code = "ambiguous_adapter"


class AdapterPermissionError(BenchError):
    code = "adapter_permission"


class AdapterDriverBoundError(BenchError):
    code = "adapter_driver_bound"


class WrongAdapterModeError(BenchError):
    code = "wrong_adapter_mode"


class DependencyMissingError(BenchError):
    code = "dependency_missing"


class WorkspaceViolation(BenchError):
    code = "workspace_violation"


class VerificationError(BenchError):
    code = "verification_failed"


class IndeterminateHardwareError(VerificationError):
    """A write or control operation ended with hardware state unknown."""

    code = "indeterminate_hardware"


class PostTransmitError(BenchError):
    """Response collection or local follow-up failed after host transmission."""

    code = "post_transmit_error"

    def __init__(self, message: str, *, outcome: dict[str, object]) -> None:
        super().__init__(message, outcome=outcome)


class MissingVerifiedBackupError(BenchError):
    code = "missing_verified_backup"


class TargetIdentityMismatchError(BenchError):
    code = "target_identity_mismatch"


class UnsupportedEraseStateError(BenchError):
    code = "unsupported_erase_state"


class IndeterminateAuditError(BenchError):
    code = "indeterminate_audit"


class CanProtocolError(BenchError):
    code = "can_protocol_error"


class CanConfigurationUnconfirmedError(BenchError):
    code = "can_configuration_unconfirmed"


class CanRestoreFailedError(CanProtocolError):
    code = "can_restore_failed"


class ToolInputError(BenchError):
    code = "tool_input_error"
