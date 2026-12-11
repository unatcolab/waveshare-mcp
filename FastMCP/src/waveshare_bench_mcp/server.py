"""FastMCP server: read tools always, write tools only when enabled.

Tool registration and every tool body read one immutable WritePolicy. A tool
that is not registered cannot be invoked; a direct in-process call to a write
driver is still blocked by the startup policy's ``require`` check.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, contextmanager
from contextvars import copy_context
from dataclasses import dataclass
from functools import partial
from itertools import chain
from pathlib import Path
from threading import Condition, Lock
from typing import Annotated, Any, Literal, TypeVar

import anyio
from mcp.server.fastmcp import FastMCP
from pydantic import Field, FiniteFloat

from .audit import AuditLog, capture_invocations, last_process_exit_code
from .drivers import can_adapter, flashrom_reader, flashrom_writer, modbus_rtu, openocd_reader, openocd_writer
from .drivers.discovery import (
    DetectedDevice,
    DetectedDevices,
    DeviceSpec,
    enumerate_devices,
    find_uart,
    load_devices,
    require_complete_usb_backend,
    require_single_ch347,
    require_unique_spi_backend,
    to_hardware_models,
    tool_inventory,
)
from .drivers.serial_capture import (
    MAX_BAUD_CANDIDATES,
    MAX_BAUD_SAMPLE_SECONDS,
    MAX_STOP_REGEX_CHARS,
    PREVIEW_LIMIT,
    capture,
    compile_stop_regex,
    estimate_baud,
    plan_baud_samples,
    validate_baudrate,
    validate_idle_timeout,
)
from .drivers.serial_endpoint import SerialEndpoint, normalize_usb_location, normalize_usb_serial
from .drivers.serial_writer import MAX_PAYLOAD_TEXT_CHARS, MAX_READBACK_SECONDS, encode_payload
from .drivers.serial_writer import write as serial_write
from .errors import (
    AdapterIdentityError,
    AdapterNotFoundError,
    AmbiguousAdapterError,
    BenchError,
    CanConfigurationUnconfirmedError,
    CanRestoreFailedError,
    DeviceClassError,
    IndeterminateAuditError,
    IndeterminateHardwareError,
    PostTransmitError,
    StartupError,
    ToolInputError,
    VerificationError,
    WriteNotPermittedError,
    WrongAdapterModeError,
)
from .models import (
    BaudEstimateResult,
    CanCaptureResult,
    CanFrameSpec,
    CanWriteResult,
    HardwareInventory,
    JtagControlResult,
    JtagResult,
    JtagWriteResult,
    ModbusPollResult,
    SerialCaptureResult,
    SerialWriteResult,
    SpiDumpResult,
    SpiEraseResult,
    SpiProbeResult,
    SpiWriteResult,
    UdsDidSweepResult,
    UdsRequestResult,
)
from .safety import (
    MAX_CAPTURE_SECONDS,
    artifact_tag,
    bytes_sha256,
    device_lock,
    ensure_workspace,
    preview_text,
    require_binary_image,
    require_chip_name,
    require_hex_address,
    stage_file,
)
from .settings import Settings, load_settings


@dataclass
class BenchContext:
    settings: Settings
    specs: list[DeviceSpec]
    audit: AuditLog
    detected_override: list[DetectedDevice] | None = None

    def detected(self, *, ch347_only: bool = False) -> list[DetectedDevice]:
        """Scan only the census needed for serial or CH347 endpoint resolution."""
        if self.detected_override is not None:
            return self.detected_override
        if ch347_only:
            # USB-mode tools still see the full raw USB census. Resolving tty
            # generations or fetching unrelated device descriptors adds no evidence.
            specs = [spec for spec in self.specs if spec.device_class == "ch347"]
            return enumerate_devices(specs, serial_enumerator=tuple)
        return enumerate_devices(self.specs, scan_usb=False)

    def inventory(self) -> list[DetectedDevice]:
        """Observe both raw USB devices and tty endpoints for hardware reporting."""
        if self.detected_override is not None:
            return self.detected_override
        return enumerate_devices(self.specs)

    def revalidate_locked(
        self, expected: DetectedDevice, *, require: str | None = None
    ) -> list[DetectedDevice]:
        """Re-scan under the lock held by the caller and require the same unique endpoint."""
        fresh = self.detected() if require is None else self.detected(ch347_only=True)
        if require == "spi":
            require_unique_spi_backend(fresh, expected)
        elif require == "jtag":
            require_complete_usb_backend(fresh)
        matches = [
            item for item in fresh
            if item.endpoint_matches(expected)
            and (expected.serial_port is None or item.spec == expected.spec)
        ]
        if not matches:
            raise AdapterNotFoundError(
                f"adapter {expected.identity} is no longer attached while locked; refusing to operate"
            )
        if len(matches) > 1:
            names = ", ".join(item.identity for item in matches)
            raise AmbiguousAdapterError(
                f"adapter {expected.identity} is no longer unique while locked "
                f"({len(matches)} matches: {names}); refusing to operate"
            )
        if require is not None:
            require_single_ch347(fresh, require=require)
        return fresh


def _uart_device(ctx: BenchContext, alias_or_port: str) -> DetectedDevice:
    return find_uart(ctx.detected(), ctx.specs, alias_or_port)


def _ch347_adapter(ctx: BenchContext, *, require: str, require_stable: bool = False) -> DetectedDevice:
    adapter = require_single_ch347(ctx.detected(ch347_only=True), require=require, require_stable=require_stable)
    if not (normalize_usb_serial(adapter.serial_number) or normalize_usb_location(adapter.usb_location)):
        raise AdapterIdentityError(f"cannot revalidate {adapter.identity}: no USB attachment identity was observed")
    return adapter


def _openocd_location(adapter: DetectedDevice) -> str | None:
    """Return only genuine libusb port topology, never a bus-address fallback."""
    return adapter.usb_location if adapter.usb_location_reliable else None


def _require_input_path(value: str, field: str) -> None:
    # Bound the raw spellings written to the audit, even if normalization
    # would remove enough redundant components to open the path successfully.
    if len(value) <= 4095:
        try:
            if "\0" not in value and len(value.encode("utf-8")) <= 4095:
                return
        except UnicodeEncodeError:
            pass
    raise ToolInputError(f"{field} must be valid UTF-8, without NUL, and at most 4095 bytes")


def _openocd_arguments(
    adapter: DetectedDevice, *, speed_khz: int, transport: str, target_cfg: str | None
) -> dict[str, Any]:
    pid = adapter.pid or adapter.spec.pid
    assert pid is not None
    return {
        "pid": pid,
        "speed_khz": speed_khz,
        "transport": transport,
        "target_cfg": target_cfg,
        "serial_number": adapter.serial_number,
        "usb_location": openocd_reader.resolve_openocd_location(
            _openocd_location(adapter),
            serial_number=adapter.serial_number,
            required=adapter.spec.usb_location is not None,
        ),
    }


def _require_unique_can_selector(device: DetectedDevice) -> DetectedDevice:
    if device.status == "ambiguous":
        raise AmbiguousAdapterError(
            f"CAN commissioning for {device.spec.alias!r} is ambiguous; "
            "configure one unique physical selector per tty"
        )
    return device


def _can_census(ctx: BenchContext, detected: list[DetectedDevice] | None) -> list[DetectedDevice]:
    if detected is None:
        detected = ctx.detected()
    if isinstance(detected, DetectedDevices) and not detected.serial_complete:
        raise AdapterIdentityError("USB tty census is incomplete; cannot confirm a unique CAN adapter")
    return detected


def _can_device(
    ctx: BenchContext, alias_or_port: str, *, detected: list[DetectedDevice] | None = None
) -> DetectedDevice:
    if alias_or_port.startswith("/dev/"):
        detected = _can_census(ctx, detected)
        candidates = [
            item
            for item in detected
            if item.spec.device_class == "can"
            and (item.spec.serial_number or item.spec.usb_location)
            and item.serial_port == alias_or_port
        ]
        if not candidates:
            configured = any(
                spec.device_class == "can"
                and (spec.serial_number or spec.usb_location)
                for spec in chain(ctx.specs, (entry.spec for entry in detected))
            )
            if not configured:
                raise AdapterIdentityError(
                    f"CAN adapter for {alias_or_port!r} has no physical selector. "
                    "USB-CAN-A shares the CH340 VID/PID; set serial_number or "
                    "usb_location in devices.yaml before opening a tty path."
                )
            raise AdapterNotFoundError(
                f"no configured CAN adapter uses {alias_or_port!r}. Set serial_number or "
                "usb_location in devices.yaml; a bare tty path is not a stable identity."
            )
        if len(candidates) > 1:
            names = ", ".join(item.identity for item in candidates)
            raise AmbiguousAdapterError(
                f"multiple configured CAN adapters match {alias_or_port!r}: {names}; "
                "refusing to choose"
            )
        return _require_unique_can_selector(candidates[0])

    named_specs = [item for item in ctx.specs if item.alias == alias_or_port]
    if len(named_specs) > 1:
        raise AmbiguousAdapterError(f"multiple device map entries use alias {alias_or_port!r}")
    spec = named_specs[0] if named_specs else None
    if spec is not None:
        if spec.device_class != "can":
            raise DeviceClassError(
                f"{alias_or_port} is {spec.device_class}-class; use its dedicated tool"
            )
        if not (spec.serial_number or spec.usb_location):
            raise AdapterIdentityError(
                f"CAN adapter {spec.alias!r} has no physical selector. USB-CAN-A shares "
                "the CH340 VID/PID, so the server will not guess. Set "
                "serial_number or usb_location for this alias in devices.yaml; a bare "
                "tty path is not a stable identity. Read-only capture must not send "
                "setup bytes to a random UART."
            )

    detected = _can_census(ctx, detected)
    candidates = [
        item for item in detected
        if item.spec.device_class == "can"
        and (item.spec.serial_number or item.spec.usb_location)
        and item.serial_port is not None
        and (alias_or_port == item.spec.alias or alias_or_port == item.alias)
    ]
    if len(candidates) > 1:
        raise AmbiguousAdapterError(f"multiple CAN endpoints match {alias_or_port!r}; refusing to choose")
    if candidates:
        return _require_unique_can_selector(candidates[0])
    if spec is not None:
        raise AdapterNotFoundError(
            f"CAN adapter {alias_or_port!r} is configured but not attached, or its "
            "selector does not match. Check devices.yaml and the USB connection."
        )
    raise AdapterNotFoundError(
        f"CAN adapter {alias_or_port!r} not found. Check devices.yaml and that the USB-CAN-A is attached."
    )


def _revalidate_serial_endpoint(
    ctx: BenchContext, expected: DetectedDevice, alias_or_port: str,
) -> SerialEndpoint:
    fresh = ctx.revalidate_locked(expected)
    if expected.spec.device_class == "uart":
        selected = find_uart(fresh, ctx.specs, alias_or_port)
    else:
        selected = _can_device(ctx, alias_or_port, detected=fresh)
    if selected.spec != expected.spec or not selected.endpoint_matches(expected):
        raise AdapterIdentityError(f"serial selector {alias_or_port!r} changed while locked")
    return SerialEndpoint.from_device(expected)


async def _deny(ctx: BenchContext, *, tool: str, capability: str | None, reason: str) -> None:
    with anyio.CancelScope(shield=True):
        await _run_thread(
            _AUDIT_WORKERS,
            partial(ctx.audit.deny, tool=tool, capability=capability, reason=reason),
            finish_queued=True,
        )


@asynccontextmanager
async def _audit_adapter_refusal(ctx: BenchContext, tool: str):
    """Record a passive diagnostic refusal without depending on a healthy ledger."""
    try:
        yield
    except (
        AdapterIdentityError,
        AdapterNotFoundError,
        AmbiguousAdapterError,
        CanConfigurationUnconfirmedError,
        DeviceClassError,
        WrongAdapterModeError,
    ) as exc:
        try:
            await _deny(ctx, tool=tool, capability=None, reason=str(exc))
        except (IndeterminateAuditError, OSError, StartupError):
            # Keep the adapter error code and the reason, but report the
            # ledger fault without exposing storage details.
            exc.message += " The audit log is unavailable; the refusal could not be durably recorded."
        raise


class _CancelledBeforeHardware(Exception):
    """The request was cancelled before the worker admitted hardware I/O."""


class _WriteGate:
    def __init__(self, request_admission: Callable[[], None]) -> None:
        self._request_admission = request_admission
        self._decision = Condition()
        self._cancelled = False
        self.admitted = False
        self.hardware_dispatched = False
        self.audit: tuple[AuditLog, str] | None = None

    def cancel(self) -> None:
        with self._decision:
            self._cancelled = True
            self._decision.notify()

    def grant(self) -> None:
        with self._decision:
            if not self._cancelled:
                self.admitted = True
            self._decision.notify()

    def checkpoint(self) -> None:
        with self._decision:
            self._check_cancelled()

    def _check_cancelled(self) -> None:
        if self._cancelled and not self.hardware_dispatched:
            raise _CancelledBeforeHardware("request cancelled before hardware I/O")

    def _commit_dispatch(self) -> None:
        # Cancellation only takes this Condition. Never do audit I/O under it.
        with self._decision:
            self._check_cancelled()
            self.hardware_dispatched = True

    def admit(self, revalidate: Callable[[], _OperationResult]) -> _OperationResult:
        self.checkpoint()
        if not self.admitted:
            self._request_admission()
            with self._decision:
                while not self.admitted and not self._cancelled:
                    self._decision.wait()
                self._check_cancelled()
        # Every guard needs fresh evidence, and the first waits for request admission.
        selected = revalidate()
        if not self.hardware_dispatched:
            # Check this operation's marker and any workspace latch at the
            # first I/O boundary. Already-running operations still finish
            # their verification and cleanup.
            if self.audit is None:
                self._commit_dispatch()
            else:
                audit, audit_id = self.audit
                # Order the workspace latch and dispatch commit under the
                # audit lock, then release it before the worker performs I/O.
                with audit.dispatch(audit_id):
                    self._commit_dispatch()
        return selected


_OperationResult = TypeVar("_OperationResult")


class _WorkerLane:
    """A process-wide pool whose capacity is reserved before executor submission."""

    def __init__(self, name: str, workers: int) -> None:
        self.executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix=f"hwbench-{name}")
        self._available = workers
        self._waiters: OrderedDict[asyncio.Future[None], None] = OrderedDict()
        self._lock = Lock()

    async def acquire(self) -> None:
        with self._lock:
            if self._available:
                self._available -= 1
                return
            waiter = asyncio.get_running_loop().create_future()
            self._waiters[waiter] = None
        try:
            await waiter
        except BaseException:
            with self._lock:
                if waiter in self._waiters:
                    del self._waiters[waiter]
                else:
                    # A release already assigned this waiter its slot.
                    self._release_locked()
            raise

    def release(self) -> None:
        with self._lock:
            self._release_locked()

    def _release_locked(self) -> None:
        while self._waiters:
            waiter, _ = self._waiters.popitem(last=False)
            loop = waiter.get_loop()
            try:
                loop.call_soon_threadsafe(self._wake, waiter)
            except RuntimeError:
                if not loop.is_closed():
                    raise
                # An embedding caller may close a loop without draining its tasks.
                continue
            return
        self._available += 1

    @staticmethod
    def _wake(waiter: asyncio.Future[None]) -> None:
        if not waiter.done():
            waiter.set_result(None)


# Share these bounds across transports and event loops. ThreadPoolExecutor
# starts workers on demand and joins these process-lifetime threads on exit.
_BENCH_WORKERS = _WorkerLane("bench", 8)
_AUDIT_WORKERS = _WorkerLane("audit", 2)
_PROBE_WORKERS = _WorkerLane("probe", 2)


async def _run_thread(
    lane: _WorkerLane,
    operation: Callable[[], _OperationResult],
    *,
    admission: tuple[asyncio.Future[None], _WriteGate] | None = None,
    finish_queued: bool = False,
) -> _OperationResult:
    """Keep ownership of the worker and its capacity until the callable exits."""
    cancellation: asyncio.CancelledError | None = None
    with anyio.CancelScope(shield=finish_queued):
        while True:
            try:
                await lane.acquire()
                break
            except asyncio.CancelledError as exc:
                if not finish_queued:
                    raise
                if cancellation is None:
                    cancellation = exc

    worker: asyncio.Future[_OperationResult | BaseException] | None = None
    # Cancellation and the synchronous start contend for the same claim.
    claim = Lock()
    claimed = False

    def invoke() -> _OperationResult | BaseException:
        nonlocal claimed
        with claim:
            if claimed:
                return asyncio.CancelledError("request cancelled before worker dispatch")
            claimed = True
        try:
            return operation()
        except BaseException as exc:
            return exc

    try:
        if not finish_queued:
            await anyio.lowlevel.checkpoint()
        # The executor Future is not a Task, so asyncio shutdown cannot cancel
        # it by cancelling every task, and shield protects it from the request.
        loop = asyncio.get_running_loop()
        worker = loop.run_in_executor(lane.executor, copy_context().run, invoke)
        if admission is not None:
            ready, gate = admission
            await asyncio.wait((ready, worker), return_when=asyncio.FIRST_COMPLETED)
            if ready.done():
                # Grant only from a request that has not been cancelled.
                await anyio.lowlevel.checkpoint_if_cancelled()
                gate.grant()
        result = await asyncio.shield(worker)
    except BaseException:
        if admission is not None:
            admission[1].cancel()
        if not finish_queued:
            with claim:
                claimed = True
        # Even discarded executor jobs retain capacity until dequeued, so
        # repeated cancellation cannot fill the executor queue with dead jobs.
        if worker is not None:
            with anyio.CancelScope(shield=True):
                while not worker.done():
                    try:
                        await asyncio.shield(worker)
                    except asyncio.CancelledError:
                        pass  # Further native cancellation cannot release capacity.
        if cancellation is not None:
            raise cancellation from None
        raise
    finally:
        lane.release()
    if cancellation is not None:
        raise cancellation
    if isinstance(result, BaseException):
        raise result
    return result


async def _offload(func: Callable[..., _OperationResult], /, *args: Any, **kwargs: Any) -> _OperationResult:
    return await _run_thread(_BENCH_WORKERS, partial(func, *args, **kwargs))


async def _run_owned_operation(operation: Callable[[_WriteGate], _OperationResult]) -> _OperationResult:
    loop = asyncio.get_running_loop()
    ready: asyncio.Future[None] = loop.create_future()
    gate = _WriteGate(lambda: loop.call_soon_threadsafe(_WorkerLane._wake, ready))
    return await _run_thread(_BENCH_WORKERS, partial(operation, gate), admission=(ready, gate))


def _locked_serial_read(
    gate: _WriteGate,
    ctx: BenchContext,
    device: DetectedDevice,
    selector: str,
    read: Callable[..., _OperationResult],
) -> _OperationResult:
    with device_lock(device.lock_id):
        endpoint = gate.admit(partial(_revalidate_serial_endpoint, ctx, device, selector))
        return read(endpoint=endpoint)


def _revalidate_for_hardware(
    ctx: BenchContext, adapter: DetectedDevice, gate: _WriteGate, *, require: str,
) -> None:
    gate.admit(partial(ctx.revalidate_locked, adapter, require=require))


def _serial_target(device: DetectedDevice) -> dict[str, Any]:
    return {
        "alias": device.alias, "port": device.serial_port,
        "serial_number": device.serial_number, "usb_location": device.usb_location,
    }


@contextmanager
def _write_operation(
    ctx: BenchContext, gate: _WriteGate, *, lock_id: str, tool: str, capability: str,
    target: dict[str, Any], invocations: list[Any], input_sha256: str | None = None,
):
    """Hold the physical lock through durable admission, I/O and its terminal record."""
    with device_lock(lock_id):
        gate.checkpoint()
        audit_id = ctx.audit.started(
            tool=tool, capability=capability, target=target,
            invocations=invocations, input_sha256=input_sha256,
        )
        gate.audit = ctx.audit, audit_id
        # Only the durably admitted I/O contributes observations to the terminal record.
        with capture_invocations() as actual:
            outcome: dict[str, Any] = {}
            common = {
                "tool": tool, "capability": capability, "target": target,
                "invocations": actual, "input_sha256": input_sha256,
            }
            audit_ref = f"(audit_id={audit_id})"
            failure: BaseException | None = None
            try:
                gate.checkpoint()
                yield audit_id, outcome
            except BaseException as exc:
                failure = exc
                if isinstance(exc, BenchError):
                    exc.message += f" {audit_ref}"
                    if exc.outcome is not None:
                        outcome.update(exc.outcome)
                raise
            finally:
                exit_code = last_process_exit_code(actual)
                try:
                    if failure is None or isinstance(failure, PostTransmitError):
                        ctx.audit.completed(
                            audit_id, **common, outcome=outcome, exit_code=exit_code,
                            note=str(failure) if failure is not None else None,
                        )
                    else:
                        message = str(failure)
                        error = f"{type(failure).__name__}: {message}"
                        if isinstance(failure, (IndeterminateHardwareError, CanRestoreFailedError)) or (
                            gate.hardware_dispatched and not isinstance(failure, Exception)
                        ):
                            ctx.audit.latched(audit_id, tool=tool, capability=capability, reason=message or error)
                        try:
                            notes = getattr(failure, "__notes__", None)
                        except Exception:
                            # An optional diagnostic must not prevent the terminal record.
                            notes = None
                        ctx.audit.failed(
                            audit_id, **common, exit_code=exit_code, error=error,
                            outcome=outcome or None, notes=notes if isinstance(notes, list) else (),
                        )
                except (IndeterminateAuditError, OSError, StartupError) as exc:
                    if failure is not None:
                        observed = f" Operation reported: {failure}"
                    elif gate.hardware_dispatched:
                        observed = " Hardware I/O may already have run. Do not repeat until investigated."
                    else:
                        observed = ""
                    raise IndeterminateAuditError(
                        f"Could not finalize the write audit ({exc}).{observed} {audit_ref}"
                    ) from exc


async def _preflight(
    ctx: BenchContext,
    tool: str,
    capability: str,
    func,
    *args,
    **kwargs,
):
    try:
        return await _offload(func, *args, **kwargs)
    except Exception as exc:
        try:
            await _deny(ctx, tool=tool, capability=capability, reason=str(exc))
        except (IndeterminateAuditError, OSError, StartupError):
            note = "The audit log is unavailable; the refusal could not be durably recorded."
            if isinstance(exc, BenchError):
                exc.message += f" {note}"
            else:
                exc.add_note(note)
        raise


def build_server(
    settings: Settings | None = None,
    *,
    context: BenchContext | None = None,
) -> FastMCP:
    if context is not None:
        settings = context.settings
    elif settings is None:
        settings = load_settings()
    ensure_workspace(settings)
    lifespan = None
    if context is None:
        specs = load_devices(settings.devices_path)
        audit = AuditLog(settings, open_now=False)
        transport_lease = Lock()

        @asynccontextmanager
        async def audit_lifespan(_: FastMCP):
            # One live transport owns the internal audit; an overlapping
            # run must not borrow and then close the same ledger.
            if not transport_lease.acquire(blocking=False):
                raise StartupError("this bench server already has an active transport")
            try:
                # Join an in-flight audit replay before closing the ledger.
                await _run_thread(_AUDIT_WORKERS, audit.open)
                yield
            finally:
                try:
                    with anyio.CancelScope(shield=True):
                        await _run_thread(_AUDIT_WORKERS, audit.close, finish_queued=True)
                finally:
                    transport_lease.release()

        lifespan = audit_lifespan
        context = BenchContext(settings=settings, specs=specs, audit=audit)
    ctx = context
    # BenchContext carries live device discovery and audit state. Bind the
    # immutable startup Settings independently of that mutable context.
    policy = settings.policy
    write_operation = partial(_write_operation, ctx)
    mcp = FastMCP("waveshare-bench-mcp", lifespan=lifespan)

    async def require_write_admission(tool: str, capability: str) -> None:
        try:
            policy.require(capability)
        except WriteNotPermittedError as exc:
            try:
                await _deny(ctx, tool=tool, capability=capability, reason=str(exc))
            except (IndeterminateAuditError, OSError, StartupError):
                exc.message += " The audit log is unavailable; the refusal could not be durably recorded."
            raise
        await _run_thread(_AUDIT_WORKERS, ctx.audit.require_admission)

    @mcp.tool()
    async def list_hardware() -> HardwareInventory:
        """List detected bench hardware, CH347 modes, and toolchain support.

        Read-only. Reports the startup write policy and the live audit latch
        separately. Effective write availability includes the CAN transmit
        opt-in; it does not report device readiness or toolchain qualification.
        """
        # Inventory has no adapter operation or caller-supplied duration.
        detected = await _run_thread(_PROBE_WORKERS, ctx.inventory)
        tools_available, tools_detail = await _run_thread(_PROBE_WORKERS, tool_inventory)
        capabilities = sorted(policy.capabilities)
        audit_state = await _run_thread(_AUDIT_WORKERS, ctx.audit.admission_state)
        effective_capabilities = (
            [cap for cap in capabilities if cap != "can_tx" or settings.allow_unconfirmed_can_tx]
            if policy.enabled and audit_state == "ready" else []
        )
        return HardwareInventory(
            devices=to_hardware_models(detected),
            tools_available=tools_available,
            tools_detail=tools_detail,
            workspace_dir=str(settings.workspace),
            writes_enabled=policy.enabled,
            write_capabilities=capabilities,
            write_audit_latched=audit_state == "latched",
            effective_writes_enabled=bool(effective_capabilities),
            effective_write_capabilities=effective_capabilities,
            allow_unconfirmed_can_tx=settings.allow_unconfirmed_can_tx,
            resolve_indeterminate_on_startup=settings.resolve_indeterminate,
            write_audit_log=str(settings.audit_dir / "write_audit.jsonl"),
        )

    @mcp.resource("bench://config", mime_type="application/json")
    async def bench_config_resource() -> str:
        """Live bench configuration, detected adapters, CH347 modes, devices.yaml metadata, and safety policy."""
        # Await sequentially rather than asyncio.gather so _run_thread's cancellation-join
        # shield is preserved and audit_lifespan cannot close while child worker threads linger.
        detected = await _run_thread(_PROBE_WORKERS, ctx.inventory)
        tools_available, tools_detail = await _run_thread(_PROBE_WORKERS, tool_inventory)
        audit_state = await _run_thread(_AUDIT_WORKERS, ctx.audit.admission_state)
        capabilities = sorted(policy.capabilities)
        effective_capabilities = (
            [cap for cap in capabilities if cap != "can_tx" or settings.allow_unconfirmed_can_tx]
            if policy.enabled and audit_state == "ready" else []
        )
        hardware_models = [item.model_dump() for item in to_hardware_models(detected)]
        device_map = [
            {
                "alias": spec.alias,
                "description": spec.description,
                "device_class": spec.device_class,
                "transport": spec.transport,
                "vid": f"0x{spec.vid:04x}" if spec.vid is not None else None,
                "pid": f"0x{spec.pid:04x}" if spec.pid is not None else None,
                "min_baudrate": spec.min_baudrate,
                "max_baudrate": spec.max_baudrate,
                "ch347_mode": spec.ch347_mode,
                "host_baudrate": spec.host_baudrate if spec.device_class == "can" else None,
                "has_physical_selector": bool(spec.serial_number or spec.usb_location),
                "silent_mode_configured": spec.silent_mode_code is not None,
                "notes": spec.notes,
            }
            for spec in ctx.specs
        ]
        payload = {
            "workspace_dir": str(settings.workspace),
            "dumps_dir": str(settings.dumps_dir),
            "devices_path": str(settings.devices_path),
            "detected_adapters": hardware_models,
            "devices_map": device_map,
            "tools_available": tools_available.model_dump(),
            "tools_detail": tools_detail.model_dump(),
            "write_policy": {
                "writes_enabled": policy.enabled,
                "write_capabilities": capabilities,
                "write_audit_state": audit_state,
                "write_audit_latched": audit_state == "latched",
                "effective_writes_enabled": bool(effective_capabilities),
                "effective_write_capabilities": effective_capabilities,
                "allow_unconfirmed_can_tx": settings.allow_unconfirmed_can_tx,
                "resolve_indeterminate_on_startup": settings.resolve_indeterminate,
            },
            "safety_notes": {
                "spi_voltage": (
                    "Verify target SPI flash VCC (1.8V vs 3.3V) before attaching a SOIC clip; "
                    "CH347 I/O is 3.3V and requires a level shifter for 1.8V parts."
                ),
                "ch347_dip_modes": (
                    "M0 (0x55da): dual UART; M1 (0x55db): UART + SPI/I2C; "
                    "M2 (0x55dc): HID only; M3 (0x55dd): UART + JTAG/SWD; CH347F (0x55de): runtime mux."
                ),
                "can_silent_mode": (
                    "USB-CAN-A firmware provides no mode ACK; verify silent_mode_code off-bus before connecting."
                ),
                "rs485_local_echo": (
                    "isolated_multibus (FT232RL) may echo transmitted RS485 bytes on RX; "
                    "modbus_rtu_poll enables strip_local_echo automatically for isolated_multibus."
                ),
            },
        }
        return json.dumps(payload, indent=2)

    @mcp.tool()
    async def capture_serial(
        device_alias_or_port: str,
        baudrate: int = 115200,
        duration_sec: FiniteFloat = 5.0,
        bytesize: Literal[7, 8] = 8,
        parity: Literal["N", "E", "O"] = "N",
        stopbits: Literal[1, 2] = 1,
        encoding_preview: Literal["utf8", "hex"] = "utf8",
        idle_timeout_sec: FiniteFloat | None = None,
        stop_on_regex: Annotated[str, Field(max_length=MAX_STOP_REGEX_CHARS)] | None = None,
    ) -> SerialCaptureResult:
        """Capture UART/RS232/RS485 traffic without transmitting payload bytes.

        Accepts only uart-class aliases. The CAN adapter and Flipper ports are
        rejected. Opening a port can toggle DTR/RTS; wire accordingly. Optional
        ``idle_timeout_sec`` (0.05..10s, armed after the first received byte) and
        ``stop_on_regex`` (searched against an overlapping trailing window of
        up to 8 KiB) return early once console output finishes.
        """
        async with _audit_adapter_refusal(ctx, "capture_serial"):
            idle_timeout = validate_idle_timeout(idle_timeout_sec)
            compiled_stop = compile_stop_regex(stop_on_regex)
            device = await _offload(_uart_device, ctx, device_alias_or_port)
            validate_baudrate(baudrate, device.max_baudrate, min_baudrate=device.min_baudrate)
            duration = min(max(duration_sec, 0.5), MAX_CAPTURE_SECONDS)
            read = partial(
                capture,
                baudrate=baudrate,
                duration_sec=duration,
                workspace=settings.workspace,
                bytesize=bytesize,
                parity=parity,
                stopbits=stopbits,
                encoding_preview=encoding_preview,
                idle_timeout_sec=idle_timeout,
                stop_on_regex=compiled_stop,
            )
            return await _run_owned_operation(
                lambda gate: _locked_serial_read(gate, ctx, device, device_alias_or_port, read)
            )

    @mcp.tool()
    async def estimate_uart_baud(
        device_alias_or_port: str,
        sample_sec_per_rate: FiniteFloat = 1.0,
        candidate_bauds: Annotated[list[int], Field(max_length=MAX_BAUD_CANDIDATES)] | None = None,
    ) -> BaudEstimateResult:
        """Rank baud rates using evidence of text in the received bytes.

        This is a heuristic, not UART framing-error telemetry. Binary or
        inconclusive samples may have no best baud. Accepts up to eight
        candidates and samples each supported rate at most once. If none are
        supported, validates the selector and returns without opening the
        port. Never transmits payloads.
        """
        async with _audit_adapter_refusal(ctx, "estimate_uart_baud"):
            device = await _offload(_uart_device, ctx, device_alias_or_port)
            candidates = candidate_bauds if candidate_bauds is not None else [
                9600,
                19200,
                38400,
                57600,
                115200,
                230400,
                460800,
                921600,
            ]
            plan = plan_baud_samples(
                candidates, max_baudrate=device.max_baudrate, min_baudrate=device.min_baudrate,
            )
            if not plan.accepted_bauds:
                return BaudEstimateResult(best_baud=None, rejected_bauds=list(plan.rejected_bauds))
            read = partial(
                estimate_baud,
                sample_sec_per_rate=min(max(sample_sec_per_rate, 0.5), MAX_BAUD_SAMPLE_SECONDS),
                plan=plan,
            )
            return await _run_owned_operation(
                lambda gate: _locked_serial_read(gate, ctx, device, device_alias_or_port, read)
            )

    @mcp.tool()
    async def listen_can(
        device_alias_or_port: str = "waveshare_can_a",
        can_bitrate: Literal[
            5000, 10000, 20000, 50000, 100000, 125000, 200000, 250000, 400000, 500000, 800000, 1000000
        ] = 500000,
        frame_mode: Literal["variable", "fixed20"] = "variable",
        duration_sec: FiniteFloat = 5.0,
        dbc_path: str | None = None,
        max_preview_frames: Annotated[int, Field(strict=True)] = 100,
    ) -> CanCaptureResult:
        """Listen on CAN in the adapter's silent mode and log frames.

        Silent mode is configured on every call because the adapter persists its
        last mode. The firmware has no ACK, so the requested mode is unconfirmed.
        An optional .dbc workspace file (at most 1 MiB) decodes preview frames.
        """
        async with _audit_adapter_refusal(ctx, "listen_can"):
            device = await _offload(_can_device, ctx, device_alias_or_port)
            dbc = (
                await _offload(can_adapter.load_dbc, settings.workspace, dbc_path)
                if dbc_path is not None else None
            )
            read = partial(
                can_adapter.capture,
                host_baudrate=device.spec.host_baudrate,
                silent_mode_code=device.spec.silent_mode_code,
                bitrate=can_bitrate,
                frame_mode=frame_mode,
                duration_sec=min(max(duration_sec, 1.0), MAX_CAPTURE_SECONDS),
                workspace=settings.workspace,
                max_preview_frames=max_preview_frames,
                dbc=dbc,
            )
            return await _run_owned_operation(
                lambda gate: _locked_serial_read(gate, ctx, device, device_alias_or_port, read)
            )

    @mcp.tool()
    async def probe_spi_flash(
        programmer: Literal["ch347_spi"] = "ch347_spi",
        spispeed: Literal["60M", "30M", "15M", "7.5M", "3.75M", "1.875M", "937.5K", "468.75K"] = "1.875M",
    ) -> SpiProbeResult:
        """Identify SPI flash through the CH347 with flashrom --flash-name.

        This probe exits before flashrom prepares an image read or write.
        Requires the red DIP switch in M1 (or a CH347F). The default speed is
        1.875M because 15 MHz is unreliable on clip connections.
        """
        async with _audit_adapter_refusal(ctx, "probe_spi_flash"):
            adapter = await _offload(_ch347_adapter, ctx, require="spi")

            def run(gate: _WriteGate) -> SpiProbeResult:
                with device_lock(adapter.lock_id):
                    gate.checkpoint()
                    detected = ctx.revalidate_locked(adapter, require="spi")
                    return flashrom_reader.probe(
                        spispeed=spispeed,
                        detected=detected,
                        guard=partial(_revalidate_for_hardware, ctx, adapter, gate, require="spi"),
                        programmer=programmer,
                    )

            return await _run_owned_operation(run)

    if settings.policy.allows("spi_acquire"):

        @mcp.tool()
        async def dump_spi_flash_verified(
            output_filename: str,
            chip_name: str | None = None,
            programmer: Literal["ch347_spi"] = "ch347_spi",
            spispeed: Literal["60M", "30M", "15M", "7.5M", "3.75M", "1.875M", "937.5K", "468.75K"] = "1.875M",
        ) -> SpiDumpResult:
            """Acquire two full SPI reads, saving a dump only if SHA-256 matches.

            Requires HWBENCH_ALLOW_WRITES=1 and capability spi_acquire. flashrom
            image reads can change chip write protection, even on success.
            Matching data does not verify that write protection was restored.
            """
            tool, capability = "dump_spi_flash_verified", "spi_acquire"
            await require_write_admission(tool, capability)
            if chip_name is not None:
                require_chip_name(chip_name)
            output = settings.dumps_dir / flashrom_reader.require_dump_filename(output_filename)
            adapter = await _preflight(ctx, tool, capability, _ch347_adapter, ctx, require="spi", require_stable=True)

            def run(gate: _WriteGate) -> SpiDumpResult:
                with write_operation(
                    gate, lock_id=adapter.lock_id, tool=tool, capability=capability,
                    target={"adapter": adapter.identity, "chip": chip_name, "output": str(output)},
                    invocations=[
                        {"flashrom": command, "spispeed": spispeed}
                        for command in ["--flash-name", "-r <first read>", "-r <second read>"]
                    ],
                ) as (audit_id, outcome):
                    detected = ctx.revalidate_locked(adapter, require="spi")
                    result = flashrom_reader.dump_verified(
                        settings=settings,
                        audit_id=audit_id,
                        detected=detected,
                        guard=partial(_revalidate_for_hardware, ctx, adapter, gate, require="spi"),
                        output=output,
                        spispeed=spispeed,
                        chip_name=chip_name,
                        programmer=programmer,
                    )
                    outcome.update(
                        verified=result.verified,
                        output_path=result.output_path,
                        size_bytes=result.size_bytes,
                        sha256=result.sha256,
                        write_protection_verified=False,
                    )
                return result

            return await _run_owned_operation(run)

    @mcp.tool()
    async def jtag_probe_and_dump(
        mode: Literal["probe_only", "dump_memory"] = "probe_only",
        transport: Literal["jtag", "swd"] = "swd",
        adapter_speed_khz: int = 1000,
        target_cfg: str | None = None,
        start_address: str | None = None,
        length_bytes: Annotated[int, Field(strict=True, ge=1, le=openocd_reader.OPENOCD_DUMP_MAX_BYTES)] | None = None,
        output_filename: str | None = None,
    ) -> JtagResult:
        """Probe the CH347 JTAG/SWD adapter, or dump memory (target control).

        Without target_cfg, `probe_only` checks the USB attachment and OpenOCD
        configuration without initializing hardware. It returns no TAP IDs.
        Loading any target profile, and every memory dump, requires the
        `jtag_control` capability because target scripts write registers and a
        dump halts the CPU. The target is never resumed by this tool.
        """
        tool = "jtag_probe_and_dump"
        if target_cfg is not None and not target_cfg.strip():
            raise ToolInputError("target_cfg must name a nonempty installed OpenOCD profile")
        if mode == "probe_only" and target_cfg is None:
            async with _audit_adapter_refusal(ctx, tool):
                adapter = await _offload(_ch347_adapter, ctx, require="jtag")

                def run_passive(gate: _WriteGate) -> JtagResult:
                    with device_lock(adapter.lock_id):
                        gate.checkpoint()
                        return openocd_reader.probe(
                            settings,
                            guard=partial(_revalidate_for_hardware, ctx, adapter, gate, require="jtag"),
                            **_openocd_arguments(
                                adapter, speed_khz=adapter_speed_khz, transport=transport, target_cfg=None
                            ),
                        )

                return await _run_owned_operation(run_passive)

        capability = "jtag_control"
        await require_write_admission(tool, capability)
        if target_cfg is not None:
            _require_input_path(target_cfg, "target_cfg")

        if mode == "dump_memory":
            if not target_cfg:
                raise ToolInputError("target_cfg is required for dump_memory")
            if start_address is None or length_bytes is None:
                raise ToolInputError("start_address and length_bytes are required for dump_memory")
            start_address = require_hex_address(start_address)
            limit = openocd_reader.OPENOCD_DUMP_MAX_BYTES
            if type(length_bytes) is not int or not 1 <= length_bytes <= limit:
                raise ToolInputError(f"length_bytes must be an integer in 1..{limit}")
            openocd_reader.openocd_address(start_address, length_bytes)
            filename = f"jtag_dump_{artifact_tag()}.bin" if output_filename is None else output_filename
            output = settings.dumps_dir / flashrom_reader.require_dump_filename(filename)
            invocations = [
                {
                    "openocd": (
                        "init; target current; curstate; halt; <check halted>; "
                        "dump_image <tmp> <addr> <len>; <check halted>; shutdown"
                    ),
                    "target_cfg": target_cfg,
                    "address": start_address,
                    "length": length_bytes,
                }
            ]
        else:
            output = None
            invocations = [{"openocd": "init; scan_chain; shutdown", "target_cfg": target_cfg}]
        adapter = await _preflight(ctx, tool, capability, _ch347_adapter, ctx, require="jtag", require_stable=True)
        arguments = await _preflight(
            ctx, tool, capability, _openocd_arguments, adapter,
            speed_khz=adapter_speed_khz, transport=transport, target_cfg=target_cfg,
        )
        qualified = await _preflight(ctx, tool, capability, openocd_reader.qualify_target, **arguments)

        def run(gate: _WriteGate) -> JtagResult:
            with write_operation(
                gate, lock_id=adapter.lock_id, tool=tool, capability=capability,
                target={"adapter": adapter.identity, "target_cfg": target_cfg},
                invocations=invocations,
            ) as (audit_id, _):
                guard = partial(_revalidate_for_hardware, ctx, adapter, gate, require="jtag")
                if mode == "probe_only":
                    result = openocd_reader.probe(
                        settings,
                        qualified=qualified,
                        guard=guard,
                        **arguments,
                    )
                else:
                    assert output is not None and start_address is not None and length_bytes is not None
                    result = openocd_reader.dump_memory(
                        settings,
                        start_address=start_address,
                        length_bytes=length_bytes,
                        output=output,
                        qualified=qualified,
                        guard=guard,
                        **arguments,
                    )
            result.audit_id = audit_id
            return result

        return await _run_owned_operation(run)

    if settings.policy.allows("serial_tx"):

        @mcp.tool()
        async def write_serial(
            device_alias_or_port: str,
            baudrate: int,
            payload: Annotated[str, Field(max_length=MAX_PAYLOAD_TEXT_CHARS)],
            encoding: Literal["utf8", "hex"] = "utf8",
            bytesize: Literal[7, 8] = 8,
            parity: Literal["N", "E", "O"] = "N",
            stopbits: Literal[1, 2] = 1,
            append_newline: bool = False,
            read_back_sec: FiniteFloat = 0.0,
            idle_timeout_sec: FiniteFloat | None = None,
            stop_on_regex: Annotated[str, Field(max_length=MAX_STOP_REGEX_CHARS)] | None = None,
        ) -> SerialWriteResult:
            """Transmit bytes on a uart-class alias.

            Requires HWBENCH_ALLOW_WRITES=1 and capability serial_tx.

            Writes once and bounds submission and host queue drain using the
            encoded byte count, framing, and baud rate. A drained host queue
            does not confirm delivery or mark the last bit on the wire.

            ``read_back_sec`` (0..60s, up to 256 KiB raw ``.bin``) starts after
            the host queue drains. Optional ``idle_timeout_sec`` (0.05..10s, armed
            after the first received byte) and ``stop_on_regex`` return early once
            a console prompt finishes, avoiding port reopen gaps.
            """
            tool, capability = "write_serial", "serial_tx"
            await require_write_admission(tool, capability)
            idle_timeout = validate_idle_timeout(idle_timeout_sec)
            compiled_stop = compile_stop_regex(stop_on_regex)
            bounded_readback = min(max(read_back_sec, 0.0), MAX_READBACK_SECONDS)
            if bounded_readback <= 0 and (idle_timeout is not None or compiled_stop is not None):
                raise ToolInputError(
                    "read_back_sec must be > 0 when idle_timeout_sec or stop_on_regex is provided"
                )
            data = encode_payload(payload, encoding, append_newline)
            payload_sha = bytes_sha256(data)
            device = await _preflight(ctx, tool, capability, _uart_device, ctx, device_alias_or_port)
            validate_baudrate(baudrate, device.max_baudrate, min_baudrate=device.min_baudrate)
            assert device.serial_port is not None

            def run(gate: _WriteGate) -> SerialWriteResult:
                with write_operation(
                    gate, lock_id=device.lock_id, tool=tool, capability=capability,
                    target={**_serial_target(device), "baudrate": baudrate},
                    invocations=[{"serial_write": len(data), "encoding": encoding}],
                    input_sha256=payload_sha,
                ) as (audit_id, outcome):
                    endpoint = gate.admit(partial(_revalidate_serial_endpoint, ctx, device, device_alias_or_port))
                    written, readback, log_path, readback_sha, capture_truncated, stop_reason = serial_write(
                        endpoint=endpoint,
                        baudrate=baudrate,
                        payload=data,
                        workspace=settings.workspace,
                        policy=settings.policy,
                        bytesize=bytesize,
                        parity=parity,
                        stopbits=stopbits,
                        read_back_sec=bounded_readback,
                        idle_timeout_sec=idle_timeout,
                        stop_on_regex=compiled_stop,
                    )
                    outcome["bytes_written"] = written
                    if log_path is not None:
                        outcome["log_path"] = str(log_path)
                echo_note = (
                    "read-back may include own transmit echo"
                    if readback and device.spec.alias == "isolated_multibus"
                    else None
                )
                preview, preview_truncated = preview_text(readback, "utf8", PREVIEW_LIMIT)
                return SerialWriteResult(
                    bytes_written=written,
                    payload_sha256=payload_sha,
                    read_back_bytes=len(readback),
                    read_back_preview=preview,
                    read_back_notice=echo_note,
                    read_back_sha256=readback_sha,
                    log_path=str(log_path) if log_path else None,
                    workspace_rel_path=log_path.name if log_path else None,
                    read_back_capture_truncated=capture_truncated,
                    read_back_preview_truncated=preview_truncated,
                    read_back_stop_reason=stop_reason,
                    audit_id=audit_id,
                )

            return await _run_owned_operation(run)

        @mcp.tool()
        async def modbus_rtu_poll(
            device_alias_or_port: str,
            baudrate: int = 9600,
            slave_id: Annotated[int, Field(strict=True, ge=1, le=247)] = 1,
            function_code: Literal[1, 2, 3, 4] = 3,
            start_address: Annotated[int, Field(strict=True, ge=0, le=65535)] = 0,
            quantity: Annotated[int, Field(strict=True, ge=1, le=modbus_rtu.MAX_COIL_QUANTITY)] = 1,
            parity: Literal["N", "E", "O"] = "N",
            stopbits: Literal[1, 2] = 1,
            timeout_sec: FiniteFloat = 0.5,
            strip_local_echo: Annotated[bool, Field(strict=True)] | None = None,
        ) -> ModbusPollResult:
            """Poll read-only Modbus RTU coils/registers (FC 0x01..0x04) over UART/RS485.

            Requires HWBENCH_ALLOW_WRITES=1 and capability serial_tx. Validates
            reflected CRC-16 (0xA001) and automatically strips local TX echo for
            isolated_multibus unless overridden.
            """
            tool, capability = "modbus_rtu_poll", "serial_tx"
            await require_write_admission(tool, capability)
            tx_frame = modbus_rtu.build_read_request(
                slave_id=slave_id,
                function_code=function_code,
                start_address=start_address,
                quantity=quantity,
            )
            payload_sha = bytes_sha256(tx_frame)
            device = await _preflight(ctx, tool, capability, _uart_device, ctx, device_alias_or_port)
            validate_baudrate(baudrate, device.max_baudrate, min_baudrate=device.min_baudrate)
            assert device.serial_port is not None
            effective_strip_echo = (
                device.spec.alias == "isolated_multibus" if strip_local_echo is None else bool(strip_local_echo)
            )

            def run(gate: _WriteGate) -> ModbusPollResult:
                with write_operation(
                    gate,
                    lock_id=device.lock_id,
                    tool=tool,
                    capability=capability,
                    target={
                        **_serial_target(device),
                        "baudrate": baudrate,
                        "slave_id": slave_id,
                        "function_code": function_code,
                    },
                    invocations=[
                        {
                            "modbus_rtu_poll": {
                                "slave_id": slave_id,
                                "function_code": function_code,
                                "start_address": start_address,
                                "quantity": quantity,
                            }
                        }
                    ],
                    input_sha256=payload_sha,
                ) as (audit_id, outcome):
                    endpoint = gate.admit(partial(_revalidate_serial_endpoint, ctx, device, device_alias_or_port))
                    result = modbus_rtu.poll(
                        endpoint=endpoint,
                        baudrate=baudrate,
                        slave_id=slave_id,
                        function_code=function_code,
                        start_address=start_address,
                        quantity=quantity,
                        workspace=settings.workspace,
                        policy=settings.policy,
                        audit_id=audit_id,
                        parity=parity,
                        stopbits=stopbits,
                        timeout_sec=min(max(timeout_sec, 0.05), modbus_rtu.MAX_MODBUS_TIMEOUT_SECONDS),
                        strip_local_echo=effective_strip_echo,
                    )
                    outcome.update(
                        crc_valid=result.crc_valid,
                        values_count=len(result.values),
                        exception_code=result.exception_code,
                        echo_stripped=result.echo_stripped,
                    )
                return result

            return await _run_owned_operation(run)

    if settings.policy.allows("can_tx"):

        @mcp.tool()
        async def send_can_frames(
            can_bitrate: Literal[
                5000, 10000, 20000, 50000, 100000, 125000, 200000, 250000, 400000, 500000, 800000, 1000000
            ],
            frames: Annotated[list[CanFrameSpec], Field(min_length=1, max_length=can_adapter.MAX_SEND_FRAMES)],
            device_alias_or_port: str = "waveshare_can_a",
            frame_mode: Literal["variable", "fixed20"] = "variable",
            inter_frame_gap_ms: Annotated[int, Field(strict=True)] = 10,
        ) -> CanWriteResult:
            """Transmit a bounded CAN batch in normal mode.

            Requires HWBENCH_ALLOW_WRITES=1, capability can_tx, and the operator
            switch HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1.

            Configuration requests no automatic retransmission. The firmware has
            no acknowledgement, so neither configuration nor bus or remote
            delivery is confirmed. The result reports host serial submissions
            and whether the silent restore command drained.
            """
            tool, capability = "send_can_frames", "can_tx"
            await require_write_admission(tool, capability)
            await _preflight(ctx, tool, capability, can_adapter.require_tx_permission, settings)
            parsed = can_adapter.parse_frame_specs(frames)
            device = await _preflight(ctx, tool, capability, _can_device, ctx, device_alias_or_port)
            assert device.serial_port is not None

            def run(gate: _WriteGate) -> CanWriteResult:
                with write_operation(
                    gate, lock_id=device.lock_id, tool=tool, capability=capability,
                    target={
                        **_serial_target(device),
                        "bitrate": can_bitrate,
                    },
                    invocations=[
                        {
                            "can_frames": len(parsed),
                            "ids": [frame.id_hex for frame in parsed],
                            "frame_mode": frame_mode,
                        }
                    ],
                    input_sha256=bytes_sha256(
                        json.dumps(
                            [
                                {"id": f.id_hex, "extended": f.extended, "rtr": f.rtr, "data": f.data.hex()}
                                for f in parsed
                            ],
                            sort_keys=True,
                        ).encode()
                    ),
                ) as (audit_id, outcome):
                    endpoint = gate.admit(partial(_revalidate_serial_endpoint, ctx, device, device_alias_or_port))
                    result = can_adapter.send(
                        audit_id=audit_id,
                        silent_mode_code=device.spec.silent_mode_code,
                        endpoint=endpoint,
                        host_baudrate=device.spec.host_baudrate,
                        bitrate=can_bitrate,
                        frame_mode=frame_mode,
                        frames=parsed,
                        inter_frame_gap_ms=min(
                            max(inter_frame_gap_ms, can_adapter.MIN_INTER_FRAME_GAP_MS),
                            can_adapter.MAX_INTER_FRAME_GAP_MS,
                        ),
                        settings=settings,
                    )
                    outcome.update(
                        frames_submitted=result.frames_submitted,
                        adapter_restored_silent=result.adapter_restored_silent,
                        log_path=result.log_path,
                    )
                return result

            return await _run_owned_operation(run)

        @mcp.tool()
        async def uds_request(
            service_id: str,
            data_hex: Annotated[str, Field(max_length=16384)] = "",
            tx_id: str = "0x7E0",
            rx_id: str | None = None,
            extended: Annotated[bool, Field(strict=True)] = False,
            can_bitrate: Literal[
                5000, 10000, 20000, 50000, 100000, 125000, 200000, 250000, 400000, 500000, 800000, 1000000
            ] = 500000,
            device_alias_or_port: str = "waveshare_can_a",
            frame_mode: Literal["variable", "fixed20"] = "variable",
            timeout_sec: FiniteFloat = 2.0,
            padding_byte: Annotated[int, Field(strict=True, ge=0, le=255)] | None = 0x55,
            max_response_pending: Annotated[int, Field(strict=True, ge=0, le=can_adapter.MAX_UDS_RESPONSE_PENDING)] = 5,
        ) -> UdsRequestResult:
            """Send a UDS/ISO-TP diagnostic request over CAN and decode the response.

            Requires HWBENCH_ALLOW_WRITES=1, capability can_tx, and
            HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1. Supports 11-bit and 29-bit CAN IDs,
            single-frame and bounded ISO-TP multi-frame (up to 4095 bytes), bounded
            0x78 ResponsePending waits, ISO 14229 NRC decoding, and mandatory
            silent-mode restoration. A target may reject a multi-frame request
            before all request frames drain. If response collection fails after
            complete host submission, do not repeat the request until investigated.
            """
            tool, capability = "uds_request", "can_tx"
            await require_write_admission(tool, capability)
            await _preflight(ctx, tool, capability, can_adapter.require_tx_permission, settings)
            parsed_tx_id = can_adapter.parse_can_id(tx_id, extended=extended, field="tx_id")
            parsed_rx_ids = can_adapter.resolve_uds_rx_ids(parsed_tx_id, rx_id, extended=extended)
            parsed_sid = can_adapter.parse_uds_service_id(service_id)
            parsed_payload = can_adapter.parse_uds_payload(data_hex)
            can_adapter.require_uds_addressing(
                parsed_tx_id, len(parsed_rx_ids), extended=extended, pdu_len=1 + len(parsed_payload)
            )
            bounded_timeout = min(
                max(timeout_sec, can_adapter.MIN_UDS_TIMEOUT_SECONDS),
                can_adapter.MAX_UDS_TIMEOUT_SECONDS,
            )
            device = await _preflight(ctx, tool, capability, _can_device, ctx, device_alias_or_port)
            assert device.serial_port is not None

            def run(gate: _WriteGate) -> UdsRequestResult:
                with write_operation(
                    gate,
                    lock_id=device.lock_id,
                    tool=tool,
                    capability=capability,
                    target={
                        **_serial_target(device),
                        "bitrate": can_bitrate,
                        "tx_id": f"0x{parsed_tx_id:X}",
                        "rx_ids": [f"0x{i:X}" for i in parsed_rx_ids],
                        "extended": extended,
                    },
                    invocations=[
                        {
                            "uds_request": {
                                "service_id": f"0x{parsed_sid:02X}",
                                "payload_len": len(parsed_payload),
                                "frame_mode": frame_mode,
                            }
                        }
                    ],
                    input_sha256=bytes_sha256(bytes([parsed_sid]) + parsed_payload),
                ) as (audit_id, outcome):
                    endpoint = gate.admit(partial(_revalidate_serial_endpoint, ctx, device, device_alias_or_port))
                    result = can_adapter.uds_exchange(
                        endpoint=endpoint,
                        host_baudrate=device.spec.host_baudrate,
                        bitrate=can_bitrate,
                        frame_mode=frame_mode,
                        silent_mode_code=device.spec.silent_mode_code,
                        tx_id=parsed_tx_id,
                        rx_ids=parsed_rx_ids,
                        service_id=parsed_sid,
                        payload=parsed_payload,
                        extended=extended,
                        timeout_sec=bounded_timeout,
                        padding_byte=padding_byte,
                        max_response_pending=max_response_pending,
                        settings=settings,
                        audit_id=audit_id,
                    )
                    outcome.update(
                        host_submission_complete=result.host_submission_complete,
                        # A final response confirms delivery of the full request only if it was sent in full.
                        remote_delivery_confirmed=result.host_submission_complete,
                        positive_response=result.positive_response,
                        nrc_code=result.nrc_code,
                        frames_tx=result.frames_tx,
                        frames_rx=result.frames_rx,
                        adapter_restored_silent=result.adapter_restored_silent,
                        log_path=result.log_path,
                        transcript_truncated=result.transcript_truncated,
                    )
                return result

            return await _run_owned_operation(run)

        @mcp.tool()
        async def uds_sweep_dids(
            dids: list[str] | None = None,
            start_did: str | None = None,
            end_did: str | None = None,
            tx_id: str = "0x7E0",
            rx_id: str | None = None,
            extended: Annotated[bool, Field(strict=True)] = False,
            can_bitrate: Literal[
                5000, 10000, 20000, 50000, 100000, 125000, 200000, 250000, 400000, 500000, 800000, 1000000
            ] = 500000,
            device_alias_or_port: str = "waveshare_can_a",
            frame_mode: Literal["variable", "fixed20"] = "variable",
            timeout_sec: FiniteFloat = 0.5,
            inter_request_gap_ms: Annotated[
                int, Field(strict=True, ge=can_adapter.MIN_UDS_SWEEP_GAP_MS, le=can_adapter.MAX_UDS_SWEEP_GAP_MS)
            ] = 50,
            padding_byte: Annotated[int, Field(strict=True, ge=0, le=255)] | None = 0x55,
            max_response_pending: Annotated[int, Field(strict=True, ge=0, le=can_adapter.MAX_UDS_RESPONSE_PENDING)] = 3,
        ) -> UdsDidSweepResult:
            """Execute a bounded, paced UDS 0x22 ReadDataByIdentifier DID sweep (up to 32 DIDs).

            Strictly allowlisted to service 0x22 only (never sweeps mutating services).
            Requires HWBENCH_ALLOW_WRITES=1, capability can_tx, and HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1.
            Holds one normal-mode session across the sweep with mandatory silent-mode restore and
            immediate abort on ECU throttle/lockout NRCs (0x21/0x36/0x37).
            """
            tool, capability = "uds_sweep_dids", "can_tx"
            await require_write_admission(tool, capability)
            await _preflight(ctx, tool, capability, can_adapter.require_tx_permission, settings)
            parsed_tx_id = can_adapter.parse_can_id(tx_id, extended=extended, field="tx_id")
            parsed_rx_ids = can_adapter.resolve_uds_rx_ids(parsed_tx_id, rx_id, extended=extended)
            parsed_dids = can_adapter.parse_uds_dids(dids=dids, start_did=start_did, end_did=end_did)
            bounded_timeout = min(
                max(float(timeout_sec), can_adapter.MIN_UDS_TIMEOUT_SECONDS),
                can_adapter.MAX_UDS_SWEEP_TIMEOUT_SECONDS,
            )
            device = await _preflight(ctx, tool, capability, _can_device, ctx, device_alias_or_port)
            assert device.serial_port is not None

            def run(gate: _WriteGate) -> UdsDidSweepResult:
                with write_operation(
                    gate,
                    lock_id=device.lock_id,
                    tool=tool,
                    capability=capability,
                    target={
                        **_serial_target(device),
                        "bitrate": can_bitrate,
                        "tx_id": f"0x{parsed_tx_id:X}",
                        "rx_ids": [f"0x{r:X}" for r in parsed_rx_ids],
                        "service_id": "0x22",
                        "did_count": len(parsed_dids),
                    },
                    invocations=[
                        {
                            "uds_sweep": "0x22",
                            "dids": [f"0x{d:04X}" for d in parsed_dids],
                            "inter_request_gap_ms": inter_request_gap_ms,
                            "frame_mode": frame_mode,
                        }
                    ],
                    input_sha256=bytes_sha256(
                        json.dumps(
                            {
                                "tx_id": parsed_tx_id,
                                "rx_ids": list(parsed_rx_ids),
                                "dids": list(parsed_dids),
                            },
                            sort_keys=True,
                        ).encode()
                    ),
                ) as (audit_id, outcome):
                    endpoint = gate.admit(partial(_revalidate_serial_endpoint, ctx, device, device_alias_or_port))
                    result = can_adapter.uds_sweep_dids(
                        endpoint=endpoint,
                        host_baudrate=device.spec.host_baudrate,
                        bitrate=can_bitrate,
                        frame_mode=frame_mode,
                        silent_mode_code=device.spec.silent_mode_code,
                        tx_id=parsed_tx_id,
                        rx_ids=parsed_rx_ids,
                        dids=parsed_dids,
                        extended=extended,
                        timeout_sec=bounded_timeout,
                        inter_request_gap_ms=inter_request_gap_ms,
                        padding_byte=padding_byte,
                        max_response_pending=max_response_pending,
                        settings=settings,
                        audit_id=audit_id,
                    )
                    outcome.update(
                        dids_attempted=result.dids_attempted,
                        positive_count=result.positive_count,
                        nrc_count=result.nrc_count,
                        timeout_count=result.timeout_count,
                        aborted_early=result.aborted_early,
                        abort_reason=result.abort_reason,
                        frames_tx=result.frames_tx,
                        frames_rx=result.frames_rx,
                        adapter_restored_silent=result.adapter_restored_silent,
                        log_path=result.log_path,
                        transcript_truncated=result.transcript_truncated,
                    )
                return result

            return await _run_owned_operation(run)

    if settings.policy.allows("spi_program"):

        @mcp.tool()
        async def write_spi_flash_verified(
            image_path: str,
            chip_name: str | None = None,
            programmer: Literal["ch347_spi"] = "ch347_spi",
            spispeed: Literal["60M", "30M", "15M", "7.5M", "3.75M", "1.875M", "937.5K", "468.75K"] = "937.5K",
            expected_sha256: str | None = None,
        ) -> SpiWriteResult:
            """Program SPI flash with a mandatory backup and read-back verification.

            Requires HWBENCH_ALLOW_WRITES=1 and capability spi_program. flashrom
            uses `-w` with its implicit verification and no verify-disabling flags.
            The `-r` backup and read-back may change write protection; data
            verification does not verify that protection was restored.
            """
            tool, capability = "write_spi_flash_verified", "spi_program"
            await require_write_admission(tool, capability)
            _require_input_path(image_path, "image_path")
            if chip_name is not None:
                require_chip_name(chip_name)
            if expected_sha256 is not None:
                if not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
                    raise ToolInputError("expected_sha256 must be 64 lowercase hex characters")
            adapter = await _preflight(ctx, tool, capability, _ch347_adapter, ctx, require="spi", require_stable=True)

            def run(gate: _WriteGate) -> SpiWriteResult:
                gate.checkpoint()
                ctx.audit.require_admission()
                staged, image_sha = stage_file(settings, image_path, max_bytes=16 * 1024 * 1024)
                if expected_sha256 is not None and image_sha != expected_sha256:
                    staged.close()
                    raise VerificationError(
                        f"staged image SHA-256 ({image_sha}) does not match expected_sha256 ({expected_sha256}); "
                        "refusing to program"
                    )
                with staged, write_operation(
                    gate, lock_id=adapter.lock_id, tool=tool, capability=capability,
                    target={"adapter": adapter.identity, "chip": chip_name, "image": image_path},
                    invocations=[
                        {"flashrom": command, "spispeed": spispeed}
                        for command in (
                            "--flash-name", "-r <first backup>", "-r <second backup>",
                            "-w <staged>", "-r <read-back>",
                        )
                    ],
                    input_sha256=image_sha,
                ) as (audit_id, outcome):
                    detected = ctx.revalidate_locked(adapter, require="spi")
                    result = flashrom_writer.write_verified(
                        settings=settings,
                        detected=detected,
                        guard=partial(_revalidate_for_hardware, ctx, adapter, gate, require="spi"),
                        staged_path=staged,
                        source_label=image_path,
                        image_sha256=image_sha,
                        chip_name=chip_name,
                        spispeed=spispeed,
                        programmer=programmer,
                    )
                    outcome.update(
                        verified=result.verified, backup_sha256=result.backup_sha256,
                        readback_sha256=result.readback_sha256, backup_path=result.backup_path,
                        write_protection_verified=False,
                    )
                result.audit_id = audit_id
                return result

            return await _run_owned_operation(run)

    if settings.policy.allows("spi_erase"):

        @mcp.tool()
        async def erase_spi_flash_chip(
            chip_name: str,
            pre_erase_dump_sha256: str,
            programmer: Literal["ch347_spi"] = "ch347_spi",
            spispeed: Literal["60M", "30M", "15M", "7.5M", "3.75M", "1.875M", "937.5K", "468.75K"] = "937.5K",
        ) -> SpiEraseResult:
            """Erase only a supported NOR main array after verifying a full backup.

            Requires HWBENCH_ALLOW_WRITES=1 and capability spi_erase. Unknown
            or ambiguous definitions are refused before erase, even if a backup matches.
            The `-r` checks may change write protection; a blank check does not
            verify that protection was restored.
            """
            tool, capability = "erase_spi_flash_chip", "spi_erase"
            await require_write_admission(tool, capability)
            require_chip_name(chip_name)
            flashrom_writer.require_pre_erase_dump_sha256(pre_erase_dump_sha256)
            adapter = await _preflight(ctx, tool, capability, _ch347_adapter, ctx, require="spi", require_stable=True)

            def run(gate: _WriteGate) -> SpiEraseResult:
                with write_operation(
                    gate, lock_id=adapter.lock_id, tool=tool, capability=capability,
                    target={"adapter": adapter.identity, "chip": chip_name},
                    invocations=[
                        {"flashrom": command, "spispeed": spispeed}
                        for command in ("--flash-name", "-r <backup check>", "-E", "-r <blank check>")
                    ],
                    input_sha256=pre_erase_dump_sha256,
                ) as (audit_id, outcome):
                    detected = ctx.revalidate_locked(adapter, require="spi")
                    result = flashrom_writer.erase_verified(
                        settings=settings,
                        detected=detected,
                        guard=partial(_revalidate_for_hardware, ctx, adapter, gate, require="spi"),
                        chip_name=chip_name,
                        pre_erase_dump_sha256=pre_erase_dump_sha256,
                        spispeed=spispeed,
                        programmer=programmer,
                    )
                    outcome.update(
                        erased=result.erased,
                        blank_verified=result.blank_verified,
                        write_protection_verified=False,
                    )
                result.audit_id = audit_id
                return result

            return await _run_owned_operation(run)

    if settings.policy.allows("jtag_program"):

        @mcp.tool()
        async def jtag_write_image(
            image_path: str,
            target_cfg: str,
            start_address: str,
            target_mode: Literal["ram_download", "flash_program"] = "flash_program",
            transport: Literal["jtag", "swd"] = "swd",
            adapter_speed_khz: int = 1000,
            reset_after: bool = False,
            expected_sha256: str | None = None,
        ) -> JtagWriteResult:
            """Load a binary into RAM or program flash.

            Requires HWBENCH_ALLOW_WRITES=1 and capability jtag_program.

            Flash programming supports SWD with qualified profiles:
            target/nrf52.cfg or target/nordic/nrf52.cfg (nRF52832 512-KiB main
            flash, 4-KiB pages) and target/stm32f1x.cfg or target/st/stm32f1x.cfg
            (STM32F10x Medium/High-Density main flash at 0x08000000, 1/2-KiB
            pages). Aligned images erase entire intersecting pages, including
            data outside the image in those pages. RAM downloads require a
            configured RAM range. Hardware-free toolchain qualification runs
            before staging in either mode.
            Both modes verify by debugger readback and leave the target halted
            unless reset_after is requested (requires a single configured target).
            """
            tool, capability = "jtag_write_image", "jtag_program"
            await require_write_admission(tool, capability)
            _require_input_path(image_path, "image_path")
            _require_input_path(target_cfg, "target_cfg")
            if expected_sha256 is not None:
                if not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
                    raise ToolInputError("expected_sha256 must be 64 lowercase hex characters")
            if Path(image_path).suffix.lower() != ".bin":
                raise ToolInputError("JTAG image_path must name a .bin file")
            start_address = require_hex_address(start_address)
            flash_profile = (
                openocd_reader.resolve_flash_profile(target_cfg, transport)
                if target_mode == "flash_program"
                else None
            )
            openocd_writer.require_write_range(
                settings, start_address, target_mode, flash_profile=flash_profile or "nrf52"
            )
            adapter = await _preflight(ctx, tool, capability, _ch347_adapter, ctx, require="jtag", require_stable=True)
            arguments = await _preflight(
                ctx, tool, capability, _openocd_arguments, adapter,
                speed_khz=adapter_speed_khz, transport=transport, target_cfg=target_cfg,
            )
            qualified = await _preflight(
                ctx, tool, capability, openocd_reader.qualify_target,
                nrf_flash=flash_profile == "nrf52",
                flash_profile=flash_profile,
                **arguments,
            )

            def run(gate: _WriteGate) -> JtagWriteResult:
                gate.checkpoint()
                ctx.audit.require_admission()
                staged, image_sha = stage_file(settings, image_path, max_bytes=16 * 1024 * 1024)
                if expected_sha256 is not None and image_sha != expected_sha256:
                    staged.close()
                    raise VerificationError(
                        f"staged image SHA-256 ({image_sha}) does not match expected_sha256 ({expected_sha256}); "
                        "refusing to program"
                    )
                with staged:
                    require_binary_image(staged)
                    openocd_writer.require_write_range(
                        settings,
                        start_address,
                        target_mode,
                        size=os.fstat(staged.fd).st_size,
                        flash_profile=flash_profile or "nrf52",
                    )
                    with write_operation(
                        gate, lock_id=adapter.lock_id, tool=tool, capability=capability,
                        target={"adapter": adapter.identity, "target_cfg": target_cfg, "address": start_address},
                        invocations=[
                            {
                                "openocd": target_mode,
                                "image_sha256": image_sha,
                                "address": start_address,
                                "reset_after": reset_after,
                            }
                        ],
                        input_sha256=image_sha,
                    ) as (audit_id, outcome):
                        result = openocd_writer.write_image(
                            settings,
                            staged_image=staged,
                            image_sha256=image_sha,
                            start_address=start_address,
                            target_mode=target_mode,
                            reset_after=reset_after,
                            qualified=qualified,
                            guard=partial(_revalidate_for_hardware, ctx, adapter, gate, require="jtag"),
                            **arguments,
                        )
                        outcome["verified"] = result.verified
                result.audit_id = audit_id
                return result

            return await _run_owned_operation(run)

    if settings.policy.allows("jtag_control"):

        @mcp.tool()
        async def control_jtag_target(
            action: Literal["halt", "resume", "reset", "reset_halt"],
            target_cfg: str,
            transport: Literal["jtag", "swd"] = "swd",
            adapter_speed_khz: int = 1000,
        ) -> JtagControlResult:
            """Halt, resume, or reset a target through OpenOCD.

            Requires HWBENCH_ALLOW_WRITES=1 and capability jtag_control.
            """
            tool, capability = "control_jtag_target", "jtag_control"
            await require_write_admission(tool, capability)
            _require_input_path(target_cfg, "target_cfg")
            adapter = await _preflight(ctx, tool, capability, _ch347_adapter, ctx, require="jtag", require_stable=True)
            arguments = await _preflight(
                ctx, tool, capability, _openocd_arguments, adapter,
                speed_khz=adapter_speed_khz, transport=transport, target_cfg=target_cfg,
            )
            qualified = await _preflight(ctx, tool, capability, openocd_reader.qualify_target, **arguments)

            def run(gate: _WriteGate) -> JtagControlResult:
                with write_operation(
                    gate, lock_id=adapter.lock_id, tool=tool, capability=capability,
                    target={"adapter": adapter.identity, "target_cfg": target_cfg},
                    invocations=[{"openocd": f"init; {action}; shutdown"}],
                ) as (audit_id, outcome):
                    result = openocd_writer.control(
                        settings,
                        action=action,
                        qualified=qualified,
                        guard=partial(_revalidate_for_hardware, ctx, adapter, gate, require="jtag"),
                        **arguments,
                    )
                    outcome["action"] = result.action
                result.audit_id = audit_id
                return result

            return await _run_owned_operation(run)

    return mcp


def main() -> None:
    settings = load_settings()
    server = build_server(settings)
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
