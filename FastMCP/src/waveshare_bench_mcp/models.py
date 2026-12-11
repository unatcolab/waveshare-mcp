"""Pydantic response models for every MCP tool."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class HardwareDevice(BaseModel):
    alias: str
    description: str
    vid: str
    pid: str
    device_class: str = Field(description="Tool routing class; only a uart-class row with a tty is a UART selector.")
    serial_port: str | None = None
    bus_type: str
    status: str
    mode: str | None = None
    uart_available: bool = Field(
        default=False,
        description="Observed UART tty on a UART-class row, or UART hardware capability on a CH347 USB row.",
    )
    spi_available: bool = False
    jtag_available: bool = False
    min_baudrate: int | None = None
    max_baudrate: int | None = None
    usb_location: str | None = None


class ToolsAvailable(BaseModel):
    """CH347 support verified by hardware-free feature probes."""

    flashrom: bool = False
    openocd: bool = False


class ToolsDetail(BaseModel):
    """Executable discovery and CH347 feature results, not board readiness."""

    flashrom_version: str | None = None
    flashrom_ch347_spi: bool = False
    flashrom_installed: bool = False
    openocd_version: str | None = None
    openocd_ch347: bool = False
    openocd_installed: bool = False


class HardwareInventory(BaseModel):
    devices: list[HardwareDevice] = Field(default_factory=list)
    tools_available: ToolsAvailable = Field(default_factory=ToolsAvailable)
    tools_detail: ToolsDetail = Field(default_factory=ToolsDetail)
    workspace_dir: str
    writes_enabled: bool
    write_capabilities: list[str] = Field(default_factory=list)
    write_audit_latched: bool
    effective_writes_enabled: bool
    effective_write_capabilities: list[str] = Field(default_factory=list)
    allow_unconfirmed_can_tx: bool = False
    resolve_indeterminate_on_startup: bool
    write_audit_log: str


class SerialCaptureResult(BaseModel):
    port: str
    baudrate: int
    bytes_captured: int
    raw_path: str = Field(description="Path to the retained UART bytes.")
    workspace_rel_path: str = Field(
        default="",
        description="Workspace-relative path to raw_path, ready to pass to analysis-mcp tools.",
    )
    preview_log_path: str = Field(description="Path to the rendered UTF-8 preview log.")
    sha256: str = Field(description="SHA-256 of the retained UART bytes, not the preview.")
    preview: str
    capture_truncated: bool = Field(description="Capture stopped at the byte limit; this does not prove data loss.")
    preview_truncated: bool = Field(description="The preview omits some captured data.")
    stop_reason: str = Field(
        default="timeout",
        description="Why capture stopped: 'timeout', 'idle_timeout', 'regex_match', or 'byte_limit'.",
    )


class BaudCandidate(BaseModel):
    baud: int
    bytes_seen: int
    printable_ratio: float
    sample_preview: str


class BaudEstimateResult(BaseModel):
    best_baud: int | None
    candidates: list[BaudCandidate] = Field(default_factory=list)
    rejected_bauds: list[int] = Field(default_factory=list)


class CanFrameSpec(BaseModel):
    """One CAN frame accepted by send_can_frames."""

    id: str = Field(
        min_length=1,
        max_length=10,
        description="Unsigned arbitration ID in ASCII hex, with an optional 0x or 0X prefix (e.g. 0x123).",
    )
    extended: bool = Field(default=False, strict=True, description="29-bit extended frame")
    rtr: bool = Field(default=False, strict=True, description="Remote frame (no data)")
    data_hex: str = Field(default="", max_length=23, description="0..8 bytes as hex, e.g. 11 22 33")


class CanFramePreview(BaseModel):
    timestamp: float
    arbitration_id: str
    extended: bool
    rtr: bool
    dlc: int = Field(ge=0, le=8, description="Wire data length code, including on remote frames with no payload.")
    data_hex: str
    decoded: dict | None = None


class CanIdSummary(BaseModel):
    arbitration_id: str
    extended: bool
    count: int
    first_ts: float
    last_ts: float
    avg_period_ms: float | None = None
    frequency_hz: float | None = None
    dlc_values: list[int] = Field(default_factory=list)
    sample_data_hex: str
    changing_byte_mask: str = Field(
        description="Per-byte uppercase hex OR-diff mask across payloads (00 = static, nonzero = changed bits)."
    )


class CanCaptureResult(BaseModel):
    bitrate: int
    host_serial_baud: int
    device_mode: str
    total_frames: int
    unique_arbitration_ids: list[str] = Field(default_factory=list)
    ids_truncated: bool = False
    id_summaries: list[CanIdSummary] = Field(default_factory=list)
    log_path: str
    log_sha256: str
    decoded_preview: list[CanFramePreview] = Field(default_factory=list)
    capture_truncated: bool = Field(description="Capture stopped at the frame limit; this does not prove data loss.")
    trailing_candidate_bytes: int = Field(
        ge=0, description="Bytes retained as an incomplete CAN frame candidate when capture stopped."
    )
    preview_truncated: bool = Field(description="The preview omits some captured frames.")


class SpiChip(BaseModel):
    vendor: str
    model: str
    size_kb: int | None = None


class SpiProbeResult(BaseModel):
    detected_chips: list[SpiChip] = Field(default_factory=list)
    adapter_pid: str
    spispeed: str
    raw_stdout_tail: str
    voltage_warning: str


class SpiDumpResult(BaseModel):
    verified: bool
    output_path: str
    size_bytes: int
    sha256: str
    elapsed_sec: float
    audit_id: str


class JtagResult(BaseModel):
    mode: str
    tap_ids: list[str] = Field(default_factory=list)
    tap_ids_truncated: bool = Field(default=False, description="Whether additional scan-chain TAP IDs were omitted.")
    output_path: str | None = None
    sha256: str | None = None
    target_state_before: str | None = None
    target_left_halted: bool = False
    openocd_log_tail: str = ""
    audit_id: str | None = None


class SerialWriteResult(BaseModel):
    bytes_written: int
    payload_sha256: str
    read_back_bytes: int = 0
    read_back_preview: str = ""
    read_back_notice: str | None = None
    read_back_sha256: str | None = None
    log_path: str | None = Field(default=None, description="Path to the retained raw read-back .bin file.")
    workspace_rel_path: str | None = Field(
        default=None,
        description="Workspace-relative path to log_path, ready to pass to analysis-mcp tools.",
    )
    read_back_capture_truncated: bool = False
    read_back_preview_truncated: bool = False
    read_back_stop_reason: str | None = Field(
        default=None,
        description="Why read-back stopped: 'timeout', 'idle_timeout', 'regex_match', or 'byte_limit'.",
    )
    audit_id: str


class CanWriteResult(BaseModel):
    bitrate: int
    frames_submitted: int
    frames_acked_by_adapter: int | None = None
    log_path: str
    adapter_restored_silent: bool
    mode_confirmed: bool = False
    audit_id: str


class UdsRequestResult(BaseModel):
    tx_id: str
    rx_id: str
    service_id: str
    positive_response: bool
    nrc_code: str | None = None
    nrc_name: str | None = None
    payload_hex: str
    frames_tx: int
    frames_rx: int
    host_submission_complete: bool = Field(description="All UDS request frames drained at the host.")
    adapter_restored_silent: bool = Field(description="The silent-mode restore command drained at the host.")
    log_path: str
    transcript_truncated: bool = Field(description="Some observed frames were omitted from the retained transcript.")
    audit_id: str


class UdsDidSweepEntry(BaseModel):
    did: str
    rx_id: str | None = None
    status: Literal["positive", "nrc", "timeout"]
    nrc_code: str | None = None
    nrc_name: str | None = None
    payload_hex: str = ""
    ascii_preview: str = ""


class UdsDidSweepResult(BaseModel):
    tx_id: str
    rx_ids: list[str]
    service_id: str = "0x22"
    dids_requested: int
    dids_attempted: int = Field(description="DID requests submitted or possibly submitted to the adapter.")
    positive_count: int
    nrc_count: int
    timeout_count: int
    aborted_early: bool = False
    abort_reason: str | None = None
    entries: list[UdsDidSweepEntry] = Field(default_factory=list)
    frames_tx: int
    frames_rx: int
    adapter_restored_silent: bool = Field(description="The silent-mode restore command drained at the host.")
    log_path: str
    transcript_truncated: bool = Field(description="Some observed frames were omitted from the retained transcript.")
    audit_id: str


class ModbusPollResult(BaseModel):
    port: str
    baudrate: int
    slave_id: int
    function_code: int
    start_address: int
    quantity: int
    values: list[int | bool] = Field(default_factory=list)
    raw_tx_hex: str
    raw_rx_hex: str
    echo_stripped: bool = False
    crc_valid: bool
    exception_code: int | None = None
    exception_name: str | None = None
    log_path: str | None = None
    audit_id: str


class SpiWriteResult(BaseModel):
    verified: bool
    image_path: str
    image_sha256: str
    readback_sha256: str
    backup_path: str
    backup_sha256: str
    elapsed_sec: float
    audit_id: str


class SpiEraseResult(BaseModel):
    erased: bool
    blank_verified: bool
    backup_path: str
    elapsed_sec: float
    audit_id: str


class JtagWriteResult(BaseModel):
    verified: bool
    target_mode: str
    image_sha256: str
    start_address: str
    implies_erase: bool
    reset_performed: bool
    openocd_log_tail: str
    audit_id: str


class JtagControlResult(BaseModel):
    action: str
    ok: bool
    openocd_log_tail: str
    audit_id: str
