"""Structured errors surfaced through bench-analysis-mcp tool calls."""

from __future__ import annotations


class AnalysisError(Exception):
    """Base error with stable machine-readable code."""

    code = "analysis_error"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"


class WorkspaceViolation(AnalysisError):
    code = "workspace_violation"


class ToolInputError(AnalysisError):
    code = "tool_input_error"


class SandboxUnavailableError(AnalysisError):
    code = "sandbox_unavailable"


class SandboxTimeoutError(AnalysisError):
    code = "sandbox_timeout"


class SandboxFailedError(AnalysisError):
    code = "sandbox_failed"


class GhidraUnavailableError(AnalysisError):
    code = "ghidra_unavailable"


class GhidraError(AnalysisError):
    code = "ghidra_error"


class GhidraProgramNotLoaded(GhidraError):
    code = "ghidra_program_not_loaded"
