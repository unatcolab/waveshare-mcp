from __future__ import annotations

import errno
import fcntl
import json
import os
import re
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from waveshare_bench_mcp import server as server_module
from waveshare_bench_mcp.audit import AuditLog
from waveshare_bench_mcp.drivers import openocd_reader, openocd_writer
from waveshare_bench_mcp.errors import (
    AdapterIdentityError,
    IndeterminateHardwareError,
    VerificationError,
    WorkspaceViolation,
)
from waveshare_bench_mcp.runner import BackendSupervisionError, RunResult
from waveshare_bench_mcp.safety import PinnedArtifact, ensure_workspace

from .conftest import all_caps_policy, jtag_census, make_settings

TARGET = {
    "pid": 0x55DD,
    "speed_khz": 1000,
    "transport": "swd",
    "target_cfg": "target/nrf52.cfg",
    "usb_location": "1-2",
}
VERIFIED = "HWBENCH_JTAG_HOST_VERIFIED 4"


@pytest.fixture
def stub_openocd_qualification(tmp_path):
    executable = tmp_path / "openocd"
    executable.touch()

    def qualify(*, config_text="", **params):
        return openocd_reader.QualifiedOpenOcd(
            executable=str(executable), config_text=config_text,
            request=openocd_reader.OpenOcdRequest(**params), executable_stat=executable.stat(),
        )

    return qualify


def completion_marker(args):
    match = re.search(r"^echo (HWBENCH_OPENOCD_COMPLETE_[0-9a-f]{32})$", args[-1], re.MULTILINE)
    assert match is not None
    return match[1]


def dispatch_marker(args):
    match = re.search(r"^puts \{(HWBENCH_OPENOCD_DISPATCHED_[0-9a-f]{32})\}$", args[-1], re.MULTILINE)
    assert match is not None
    return match[1]


def verification_marker(commands: str) -> str:
    match = re.search(r"^echo \{(HWBENCH_JTAG_HOST_VERIFIED_[0-9a-f]{32} [0-9]+)\}$", commands, re.MULTILINE)
    assert match is not None
    return match[1]


def dump_state_marker(commands: str) -> str:
    match = re.search(r'^echo "(HWBENCH_OPENOCD_DUMP_STATE_[0-9a-f]{32}) ', commands, re.MULTILINE)
    assert match is not None
    return match[1]


def execution(returncode=0, stdout="", stderr="", *, timed_out=False) -> openocd_reader.OpenOcdExecution:
    argv = ("openocd",)
    result = RunResult(argv, returncode, stdout, stderr, timed_out, 1)
    return openocd_reader.OpenOcdExecution(result=result, argv=argv, config_text="")


@pytest.mark.parametrize(
    "result, message",
    [
        (execution(stdout=VERIFIED, timed_out=True), "timed out"),
        (execution(1, stdout=VERIFIED), "indeterminate"),
        (execution(-1), "indeterminate"),
    ],
    ids=["timeout", "nonzero", "no-exit-status"],
)
@pytest.mark.parametrize("operation", ["probe", "dump", "ram", "flash", "control"])
def test_target_profile_failure_is_indeterminate(
    tmp_path, monkeypatch, operation, result, message, staged_artifact, stub_openocd_qualification,
) -> None:
    settings = replace(make_settings(tmp_path, all_caps_policy()), ram_range=(0x20000000, 0x20000100))
    ensure_workspace(settings)
    monkeypatch.setattr(openocd_reader, "execute", lambda *args, **kwargs: result)
    monkeypatch.setattr(openocd_writer, "execute", lambda *args, **kwargs: result)
    with pytest.raises(IndeterminateHardwareError, match=message):
        if operation == "probe":
            openocd_reader.probe(settings, **TARGET)
        elif operation == "dump":
            openocd_reader.dump_memory(
                settings, start_address="0x20000000", length_bytes=4, output=settings.dumps_dir / "dump.bin", **TARGET
            )
        elif operation in {"ram", "flash"}:
            image = settings.workspace / "image.bin"
            image.write_bytes(b"\x00" * 4)
            staged, digest = staged_artifact(settings, image)
            openocd_writer.write_image(
                settings, staged_image=staged, image_sha256=digest,
                start_address="0x00000000" if operation == "flash" else "0x20000000",
                target_mode="flash_program" if operation == "flash" else "ram_download",
                qualified=stub_openocd_qualification(**TARGET, nrf_flash=True) if operation == "flash" else None,
                **TARGET,
            )
        else:
            openocd_writer.control(settings, action="halt", **TARGET)


@pytest.mark.parametrize("result", [execution(1), execution(timed_out=True)], ids=["nonzero", "timeout"])
def test_adapter_only_probe_failure_is_not_indeterminate(tmp_path, monkeypatch, result) -> None:
    settings = make_settings(tmp_path)
    ensure_workspace(settings)
    monkeypatch.setattr(openocd_reader, "execute", lambda *args, **kwargs: result)
    with pytest.raises(VerificationError) as error:
        openocd_reader.probe(settings, pid=0x55DD, speed_khz=1000, transport="swd", target_cfg=None)
    assert type(error.value) is VerificationError


@pytest.mark.parametrize(
    ("stdout", "stderr", "returncode", "timed_out", "accepted"),
    [
        ("", "", 0, False, False),
        ("{marker}\n{marker}\n", "", 0, False, False),
        ("{marker}", "{marker}\n", 0, False, False),
        ("{marker} \n\t{marker}\nlog: {marker}", "", 0, False, False),
        ("diagnostic\v{marker}\u2028more diagnostics", "", 0, False, False),
        ("{marker}\n", "", 1, False, False),
        ("{marker}\n", "", 0, True, False),
        ("diagnostic\n", "diagnostic\n{marker}", 0, False, True),
        ("{marker}\n", "log: {marker}\n{marker} suffix", 0, False, True),
    ],
    ids=[
        "missing", "same-stream-duplicate", "cross-stream-duplicate", "partial-lines",
        "non-lf-separators", "nonzero", "timeout", "unterminated-stderr-marker", "exactly-one-line",
    ],
)
def test_profileless_probe_requires_clean_unique_configuration_marker(
    tmp_path, monkeypatch, stdout, stderr, returncode, timed_out, accepted,
) -> None:
    def run(args, **kwargs):
        marker = re.search(r"^echo (HWBENCH_OPENOCD_CONFIGURED_[0-9a-f]+)\nshutdown$", args[-1])
        assert marker is not None
        return RunResult(
            tuple(args), returncode, stdout.format(marker=marker[1]), stderr.format(marker=marker[1]), timed_out, 0,
        )

    monkeypatch.setattr(openocd_reader, "run_openocd", run)
    settings = make_settings(tmp_path)
    ensure_workspace(settings)
    target = TARGET | {"target_cfg": None}
    if accepted:
        assert openocd_reader.probe(settings, **target).mode == "probe_only"
        return
    with pytest.raises(VerificationError, match="configuration") as error:
        openocd_reader.probe(settings, **target)
    assert type(error.value) is VerificationError


def test_profileless_execution_rejects_target_commands(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(openocd_reader, "run_openocd", lambda *a, **kw: pytest.fail("unqualified target commands ran"))
    with pytest.raises(VerificationError, match="require a qualified target profile"):
        openocd_reader.execute(
            make_settings(tmp_path), commands="init; scan_chain", timeout=1, **(TARGET | {"target_cfg": None}),
        )


@pytest.mark.parametrize(
    "returncode, timed_out, marker_size, verified",
    [
        (0, False, 4, True),
        (0, False, 3, False),
        (1, False, None, False),
        (0, True, None, False),
    ],
    ids=["verified", "wrong-count", "nonzero", "timeout"],
)
def test_replaced_config_name_preserves_program_outcome(
    tmp_path, monkeypatch, returncode, timed_out, marker_size, verified, staged_artifact, stub_openocd_qualification,
) -> None:
    settings = replace(make_settings(tmp_path, all_caps_policy()), ram_range=(0x20000000, 0x20000100))
    replacements = []

    def replace_config_name(argv, *, pass_fds, **kwargs):
        config = Path(argv[argv.index("-f") + 1])
        assert config == Path(f"/proc/self/fd/{pass_fds[0]}")
        assert len(pass_fds) == 3  # config, staged image, and readback
        assert os.fstat(pass_fds[0]).st_nlink == 0
        assert fcntl.fcntl(pass_fds[0], fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
        replacement = Path(str(config.readlink()).removesuffix(" (deleted)"))
        replacement.write_text("not the OpenOCD configuration")
        replacements.append(replacement)
        assert "adapter driver ch347" in config.read_text()
        stdout = ""
        if marker_size is not None:
            _, staged_fd, readback_fd = pass_fds
            assert os.pwrite(readback_fd, os.pread(staged_fd, 4, 0), 0) == 4
            marker = verification_marker(argv[-1]).split()[0]
            stdout = f"{dispatch_marker(argv)}\n{marker} {marker_size}\n{completion_marker(argv)}\n"
        return RunResult(tuple(argv), returncode, stdout, "", timed_out, 1)

    monkeypatch.setattr(openocd_reader.runner, "run", replace_config_name)
    settings.workspace.mkdir(mode=0o700)
    image = settings.workspace / "image.bin"
    image.write_bytes(b"\x00" * 4)
    staged, digest = staged_artifact(settings, image)
    args = dict(
        staged_image=staged, image_sha256=digest, start_address="0x20000000", target_mode="ram_download", **TARGET,
        qualified=stub_openocd_qualification(**TARGET, config_text="adapter driver ch347"),
    )
    if verified:
        assert openocd_writer.write_image(settings, **args).verified
    else:
        with pytest.raises(IndeterminateHardwareError):
            openocd_writer.write_image(settings, **args)
    replacement, = replacements
    assert replacement.read_text() == "not the OpenOCD configuration"


def test_direct_jtag_rejects_wrong_digest_before_execute(tmp_path, monkeypatch, staged_artifact):
    settings = replace(make_settings(tmp_path, all_caps_policy()), ram_range=(0x20000000, 0x20000100))
    ensure_workspace(settings)
    image = settings.workspace / "image.bin"
    image.write_bytes(b"TEST")
    staged, _ = staged_artifact(settings, image)
    monkeypatch.setattr(openocd_writer, "execute", lambda *a, **kw: pytest.fail("wrong image digest reached execute"))
    with pytest.raises(WorkspaceViolation, match="image SHA-256 does not match frozen artifact"):
        openocd_writer.write_image(
            settings, staged_image=staged, image_sha256="0" * 64, start_address="0x20000000",
            target_mode="ram_download", **TARGET,
        )


def test_jtag_rechecks_staged_image_after_guard(
    tmp_path, monkeypatch, staged_artifact, stub_openocd_qualification,
):
    settings = replace(make_settings(tmp_path, all_caps_policy()), ram_range=(0x20000000, 0x20000100))
    ensure_workspace(settings)
    image = settings.workspace / "image.bin"
    image.write_bytes(b"TEST")
    staged, digest = staged_artifact(settings, image)
    qualified = stub_openocd_qualification(**TARGET, config_text="adapter driver ch347")
    monkeypatch.setattr(openocd_reader, "run_openocd", lambda *a, **kw: pytest.fail("changed image reached OpenOCD"))

    def guard():
        os.fchmod(staged.fd, 0o600)

    with pytest.raises(WorkspaceViolation, match="changed since freezing"):
        openocd_writer.write_image(
            settings, staged_image=staged, image_sha256=digest, start_address="0x20000000",
            target_mode="ram_download", qualified=qualified, guard=guard, **TARGET,
        )


def test_jtag_rejects_replayed_verification_marker_with_matching_readback(
    tmp_path, monkeypatch, staged_artifact,
) -> None:
    settings = replace(make_settings(tmp_path, all_caps_policy()), ram_range=(0x20000000, 0x20000100))
    settings.workspace.mkdir(mode=0o700)
    image = settings.workspace / "image.bin"
    image.write_bytes(b"\x00\xff\r\n")
    staged, digest = staged_artifact(settings, image)
    markers = []

    def run(*args, commands, pass_fds, **kwargs):
        staged_fd, readback_fd = pass_fds
        assert os.pwrite(readback_fd, os.pread(staged_fd, 4, 0), 0) == 4
        markers.append(verification_marker(commands))
        return execution(stdout=markers[0])

    monkeypatch.setattr(openocd_writer, "execute", run)
    args = dict(
        staged_image=staged, image_sha256=digest, start_address="0x20000000", target_mode="ram_download", **TARGET,
    )
    assert openocd_writer.write_image(settings, **args).verified
    with pytest.raises(IndeterminateHardwareError, match="did not confirm verification"):
        openocd_writer.write_image(settings, **args)
    assert len(markers) == 2 and markers[0] != markers[1]


@pytest.mark.parametrize(
    ("stdout", "stderr", "verified"),
    [
        ("", "progress\n{marker}", True),
        ("{marker}\n{marker}", "", False),
        ("{marker}", "{marker}", False),
        ("{marker}\n", "{stale}", False),
        ("{stale}\n", "{marker}", False),
        ("progress\v{marker}\u2028done", "", False),
        ("{marker}\n", "progress\v{stale}", True),
    ],
    ids=[
        "unterminated-stderr-marker", "same-stream-duplicate", "cross-stream-duplicate",
        "extra-prefix-after", "extra-prefix-before", "non-lf-marker", "non-lf-prefix",
    ],
)
def test_jtag_verification_requires_one_exact_marker_line(
    tmp_path, monkeypatch, staged_artifact, stdout, stderr, verified,
) -> None:
    settings = replace(make_settings(tmp_path, all_caps_policy()), ram_range=(0x20000000, 0x20000100))
    settings.workspace.mkdir(mode=0o700)
    image = settings.workspace / "image.bin"
    image.write_bytes(b"\x00\xff\r\n")
    staged, digest = staged_artifact(settings, image)

    def run(*args, commands, pass_fds, **kwargs):
        staged_fd, readback_fd = pass_fds
        assert os.pwrite(readback_fd, os.pread(staged_fd, 4, 0), 0) == 4
        values = {"marker": verification_marker(commands), "stale": VERIFIED}
        return execution(stdout=stdout.format(**values), stderr=stderr.format(**values))

    monkeypatch.setattr(openocd_writer, "execute", run)
    args = dict(
        staged_image=staged, image_sha256=digest, start_address="0x20000000", target_mode="ram_download", **TARGET,
    )
    if verified:
        assert openocd_writer.write_image(settings, **args).verified
    else:
        with pytest.raises(IndeterminateHardwareError, match="did not confirm verification"):
            openocd_writer.write_image(settings, **args)


@pytest.mark.parametrize("target_cfg", [None, TARGET["target_cfg"]])
@pytest.mark.parametrize("error", [FileNotFoundError, BackendSupervisionError])
def test_openocd_distinguishes_supervision_failure_from_spawn_failure(
    tmp_path, monkeypatch, target_cfg, error, stub_openocd_qualification,
) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    monkeypatch.setattr(openocd_reader.runner, "require_binary", lambda _: "/test/openocd")
    pins = []

    def fail(*args, executable_fd, **kwargs):
        if target_cfg is None:
            assert executable_fd is None
        else:
            assert executable_fd is not None
            os.fstat(executable_fd)
            pins.append(executable_fd)
        raise error("backend failed")

    monkeypatch.setattr(openocd_reader.runner, "run", fail)
    expected = IndeterminateHardwareError if target_cfg and error is BackendSupervisionError else error
    with pytest.raises(expected, match="backend failed"):
        openocd_reader.probe(
            settings, qualified=stub_openocd_qualification(**TARGET) if target_cfg else None,
            **(TARGET | {"target_cfg": target_cfg}),
        )
    if target_cfg is not None:
        fd, = pins
        with pytest.raises(OSError) as closed:
            os.fstat(fd)
        assert closed.value.errno == errno.EBADF


@pytest.mark.parametrize("operation", ["profileless", "probe", "dump", "ram", "flash", "control"])
def test_guard_refusal_after_config_freeze_does_not_start_backend(
    tmp_path, monkeypatch, operation, staged_artifact, stub_openocd_qualification,
) -> None:
    settings = replace(make_settings(tmp_path, all_caps_policy()), ram_range=(0x20000000, 0x20000100))
    ensure_workspace(settings)
    refusal = BackendSupervisionError("guard prevented backend launch")
    frozen = []
    calls = []

    class TrackedArtifact(openocd_reader.PinnedArtifact):
        def freeze(self):
            super().freeze()
            frozen.append(self.fd)

    def guard():
        fd, = frozen
        assert fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
        assert "adapter driver ch347" in Path(f"/proc/self/fd/{fd}").read_text()
        calls.append("guard")
        raise refusal

    monkeypatch.setattr(openocd_reader, "PinnedArtifact", TrackedArtifact)
    monkeypatch.setattr(openocd_reader, "run_openocd", lambda *a, **kw: pytest.fail("backend ran after guard refusal"))
    qualified = stub_openocd_qualification(
        **TARGET, config_text="adapter driver ch347", nrf_flash=operation == "flash",
    )
    common = TARGET | {"qualified": qualified, "guard": guard}
    with pytest.raises(BackendSupervisionError) as error:
        if operation == "profileless":
            openocd_reader.probe(settings, **(common | {"target_cfg": None, "qualified": None}))
        elif operation == "probe":
            openocd_reader.probe(settings, **common)
        elif operation == "dump":
            openocd_reader.dump_memory(
                settings, start_address="0x20000000", length_bytes=4, output=settings.dumps_dir / "dump.bin", **common
            )
        elif operation in {"ram", "flash"}:
            image = settings.workspace / "image.bin"
            image.write_bytes(b"\x00" * 4)
            staged, digest = staged_artifact(settings, image)
            openocd_writer.write_image(
                settings, staged_image=staged, image_sha256=digest,
                start_address="0x00000000" if operation == "flash" else "0x20000000",
                target_mode="flash_program" if operation == "flash" else "ram_download", **common,
            )
        else:
            openocd_writer.control(settings, action="halt", **common)
    assert error.value is refusal
    assert calls == ["guard"]
    assert not (settings.dumps_dir / "dump.bin").exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("filename", ["plain", "image.elf", "image.bin.hex", "directory.bin/image"])
async def test_jtag_checks_original_filename_before_adapter_or_staging(write_context, monkeypatch, filename) -> None:
    def unexpected(*args, **kwargs):
        pytest.fail("non-.bin image reached adapter discovery or staging")

    monkeypatch.setattr(write_context, "detected", unexpected)
    monkeypatch.setattr(server_module, "stage_file", unexpected)
    server = server_module.build_server(context=write_context)
    with pytest.raises(ToolError, match=r"\.bin file"):
        await server.call_tool("jtag_write_image", {
            "image_path": filename,
            "target_cfg": TARGET["target_cfg"],
            "start_address": "0x20000000",
        })


@pytest.mark.asyncio
@pytest.mark.parametrize("contents", [b"\x7fELF\x01", b":10000000", b"S0060000"])
async def test_jtag_rejects_magic_in_bin_files(
    write_context, monkeypatch, contents, stub_openocd_qualification,
) -> None:
    write_context.detected_override = jtag_census()
    write_context.settings = replace(write_context.settings, ram_range=(0x20000000, 0x20000100))
    monkeypatch.setattr(openocd_reader, "target_cfg_path", lambda _: write_context.settings.workspace / "target.cfg")
    monkeypatch.setattr(openocd_reader, "qualify_target", stub_openocd_qualification)
    monkeypatch.setattr(openocd_writer, "execute", lambda *a, **kw: pytest.fail("unexpected OpenOCD call"))
    image = write_context.settings.workspace / "image.bin"
    image.write_bytes(contents)

    server = server_module.build_server(context=write_context)
    with pytest.raises(ToolError, match="must be raw binary"):
        await server.call_tool("jtag_write_image", {
            "image_path": image.name,
            "target_cfg": TARGET["target_cfg"],
            "start_address": "0x20000000",
            "target_mode": "ram_download",
        })
    assert not list(image.parent.glob(".image_*.tmp"))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mode, result, readback, message",
    [
        ("ram_download", execution(), None, "4 image bytes"),
        ("ram_download", execution(stdout="** Verified OK **"), None, "4 image bytes"),
        ("ram_download", execution(stderr="Info : verified 3 bytes in 0.123456s (0.024 KiB/s)"), None, "4 image bytes"),
        ("ram_download", execution(stdout="verified 5 bytes"), None, "4 image bytes"),
        ("ram_download", execution(stdout="HWBENCH_JTAG_HOST_VERIFIED 5"), None, "4 image bytes"),
        ("flash_program", execution(stdout="** Verified OK **", stderr="verified 3 bytes"), None, "4 image bytes"),
        ("flash_program", execution(stdout=VERIFIED, stderr="HWBENCH_JTAG_HOST_VERIFIED 3"), None, "4 image bytes"),
        ("flash_program", None, b"", "contained 0 bytes; expected 4"),
        ("ram_download", None, b"\x01\x02\x03", "contained 3 bytes; expected 4"),
        ("ram_download", None, b"\x01\x02\x03\x04\x05", "contained 5 bytes; expected 4"),
        ("flash_program", None, b"\x01\x02\x03\x00", "readback SHA-256 does not match"),
    ],
)
async def test_missing_or_incomplete_jtag_verification_latches(
    write_context, monkeypatch, mode, result, readback, message, stub_openocd_qualification,
) -> None:
    write_context.detected_override = jtag_census()
    write_context.settings = replace(write_context.settings, ram_range=(0x20000000, 0x20000100))
    monkeypatch.setattr(openocd_reader, "target_cfg_path", lambda _: write_context.settings.workspace / "target.cfg")
    monkeypatch.setattr(openocd_reader, "qualify_target", stub_openocd_qualification)
    calls = []

    def run_target(*args, commands, pass_fds, **kwargs):
        calls.append(commands)
        staged_fd, readback_fd = pass_fds
        contents = os.pread(staged_fd, 4, 0) if readback is None else readback
        assert os.pwrite(readback_fd, contents, 0) == len(contents)
        return result if result is not None else execution(stdout=verification_marker(commands))

    monkeypatch.setattr(openocd_writer, "execute", run_target)
    image = write_context.settings.workspace / "image.bin"
    image.write_bytes(b"\x01\x02\x03\x04")
    server = server_module.build_server(context=write_context)
    arguments = {
        "image_path": image.name,
        "target_cfg": TARGET["target_cfg"],
        "start_address": "0x00000000" if mode == "flash_program" else "0x20000000",
        "target_mode": mode,
    }

    with pytest.raises(ToolError, match=f"indeterminate_hardware.*{message}"):
        await server.call_tool("jtag_write_image", arguments)
    with pytest.raises(ToolError, match="indeterminate_audit"):
        await server.call_tool("jtag_write_image", arguments)

    assert len(calls) == 1
    events = [json.loads(line) for line in write_context.audit.path.read_text().splitlines()]
    assert [event["phase"] for event in events][:3] == ["started", "latched", "failed"]
    assert not any(event["phase"] == "completed" for event in events)
    assert not list(image.parent.glob(".image_*.tmp"))
    assert not list(image.parent.glob(".jtag_readback_*.tmp"))


@pytest.mark.parametrize("operation", ["dump", "program"])
def test_jtag_hash_io_failure_is_indeterminate(tmp_path, monkeypatch, operation, staged_artifact) -> None:
    settings = replace(make_settings(tmp_path, all_caps_policy()), ram_range=(0x20000000, 0x20000100))
    ensure_workspace(settings)
    hash_error = OSError(errno.EIO, "injected hash I/O failure")
    result_fd = None

    def run(*args, commands, pass_fds, **kwargs):
        nonlocal result_fd
        *_, result_fd = pass_fds
        assert os.pwrite(result_fd, b"data", 0) == 4
        return execution(stdout=verification_marker(commands)) if operation == "program" else execution()

    def fail_hash(artifact, expected_size):
        assert artifact.fd == result_fd
        assert expected_size == 4
        raise hash_error

    monkeypatch.setattr(openocd_reader, "execute", run)
    monkeypatch.setattr(openocd_writer, "execute", run)
    monkeypatch.setattr(PinnedArtifact, "sha256", fail_hash)
    output = settings.dumps_dir / "dump.bin"
    with pytest.raises(IndeterminateHardwareError, match="injected hash I/O failure") as caught:
        if operation == "dump":
            openocd_reader.dump_memory(
                settings, start_address="0x20000000", length_bytes=4, output=output, **TARGET,
            )
        else:
            image = settings.workspace / "image.bin"
            image.write_bytes(b"data")
            staged, digest = staged_artifact(settings, image)
            openocd_writer.write_image(
                settings, staged_image=staged, image_sha256=digest, start_address="0x20000000",
                target_mode="ram_download", **TARGET,
            )
    assert caught.value.__cause__ is hash_error
    assert not output.exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["passive", "probe", "dump"])
async def test_jtag_result_exposes_audit_id_only_for_target_control(
    write_context, monkeypatch, operation, stub_openocd_qualification,
) -> None:
    write_context.detected_override = jtag_census()
    monkeypatch.setattr(openocd_reader, "qualify_target", stub_openocd_qualification)
    args = {} if operation == "passive" else {"target_cfg": TARGET["target_cfg"]}
    if operation == "dump":
        args.update(
            mode="dump_memory", start_address="0x000000002000000A", length_bytes=4, output_filename="dump.bin",
        )

    def run_target(*args, commands, **kwargs):
        if operation != "dump":
            return execution()
        stage = re.search(r"dump_image \{([^}]+)\} 0x2000000a 4;", commands)
        assert stage is not None
        Path(stage.group(1)).write_bytes(b"data")
        return execution(stdout=(
            " 0  other.cpu cortex_m little other.cpu running\n"
            " 1* nrf52.cpu cortex_m little nrf52.cpu halted\n"
            f"{dump_state_marker(commands)} running\n"
        ))

    monkeypatch.setattr(openocd_reader, "execute", run_target)
    server = server_module.build_server(context=write_context)
    result = await server.call_tool("jtag_probe_and_dump", args)
    payload = result[1]
    if operation == "passive":
        assert payload.get("audit_id") is None
    else:
        events = [json.loads(line) for line in write_context.audit.path.read_text().splitlines()]
        assert payload["audit_id"] == events[-1]["audit_id"] == events[0]["audit_id"]
        assert events[-1]["phase"] == "completed"
    if operation == "dump":
        assert payload["target_state_before"] == "running"
        assert payload["target_left_halted"]


@pytest.mark.parametrize(("stdout_suffixes", "stderr_suffixes", "expected"), [
    pytest.param((" halted",), (), "halted", id="stdout"),
    pytest.param((), (" reset",), "reset", id="stderr"),
    pytest.param((" running", " running"), (), None, id="duplicate-in-stdout"),
    pytest.param((" running",), (" running",), None, id="duplicate-across-streams"),
    pytest.param((" unknown",), (), None, id="unrecognized"),
    pytest.param(("  running",), (), None, id="malformed-spacing"),
    pytest.param((" running extra",), (), None, id="malformed-trailing-text"),
    pytest.param((), (), None, id="missing"),
])
def test_dump_state_requires_one_recognized_marker(
    tmp_path, monkeypatch, stdout_suffixes, stderr_suffixes, expected,
) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    output = settings.dumps_dir / "dump.bin"

    def run_target(*args, commands, pass_fds, **kwargs):
        fd, = pass_fds
        assert os.pwrite(fd, b"data", 0) == 4
        marker = dump_state_marker(commands)
        return execution(
            stdout=" 1* nrf52.cpu cortex_m little nrf52.cpu running\n"
            + "".join(f"{marker}{suffix}\n" for suffix in stdout_suffixes),
            stderr=" 2* other.cpu cortex_m little other.cpu halted\n"
            + "".join(f"{marker}{suffix}\n" for suffix in stderr_suffixes),
        )

    monkeypatch.setattr(openocd_reader, "execute", run_target)
    result = openocd_reader.dump_memory(
        settings, start_address="0x20000000", length_bytes=4, output=output, **TARGET,
    )
    assert result.target_state_before == expected
    assert result.target_left_halted
    assert output.read_bytes() == b"data"


@pytest.mark.parametrize("length", [True, 1.0, 0, openocd_reader.OPENOCD_DUMP_MAX_BYTES + 1])
def test_dump_driver_rejects_invalid_length_before_qualification(tmp_path, monkeypatch, length) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    monkeypatch.setattr(openocd_reader, "qualify_target", lambda **kwargs: pytest.fail("unexpected qualification"))
    with pytest.raises(VerificationError, match="dump length must be an integer"):
        openocd_reader.dump_memory(
            settings, start_address="0x20000000", length_bytes=length,
            output=settings.dumps_dir / "dump.bin", **TARGET,
        )


@pytest.mark.parametrize(("stdout", "stderr", "accepted"), [
    ("{dispatch}\n", "diagnostic\n{completion}\n", True),
    ("{completion}\n", "{dispatch}\n", True),
    ("{dispatch}\n{completion}\n", "log: {stale_dispatch}\n{stale_completion}\n", True),
    ("{completion}\n{dispatch}\n", "", False),
    ("", "{completion}\n", False),
    ("{dispatch}\n", "", False),
    ("{dispatch}\n{dispatch}\n", "{completion}\n", False),
    ("{dispatch}\n", "{completion}\n{dispatch}\n", False),
    ("{dispatch} extra\n", "{completion}\n", False),
    ("{dispatch}\n", "{completion}\nlog: {dispatch}\n", False),
    ("{dispatch}\n", "{completion}\n{completion} extra\n", False),
    ("{dispatch}\n", "{completion}\n{qualified}\n", False),
    ("diagnostic\v{dispatch}\u2028", "{completion}\n", False),
], ids=[
    "dispatch-stdout", "dispatch-stderr", "ignore-stale-receipts", "late-dispatch", "completion-only", "dispatch-only",
    "same-stream-duplicate", "cross-stream-duplicate", "malformed-checkpoint", "exact-and-malformed-checkpoint",
    "exact-and-malformed-completion", "live-qualification-receipt", "non-lf-separators",
])
def test_active_execution_requires_one_exact_dispatch_and_completion(
    tmp_path, monkeypatch, stdout, stderr, accepted, stub_openocd_qualification,
) -> None:
    def run(args, **kwargs):
        dispatch = dispatch_marker(args)
        completion = completion_marker(args)
        nonce = dispatch.rsplit("_", 1)[1]
        stale_nonce = f"{int(nonce, 16) ^ 1:032x}"
        markers = dict(
            dispatch=dispatch, completion=completion,
            qualified=f"HWBENCH_OPENOCD_QUALIFIED_{nonce}",
            stale_dispatch=f"HWBENCH_OPENOCD_DISPATCHED_{stale_nonce}",
            stale_completion=f"HWBENCH_OPENOCD_COMPLETE_{stale_nonce}",
        )
        return RunResult(tuple(args), 0, stdout.format(**markers), stderr.format(**markers), False, 0)

    monkeypatch.setattr(openocd_reader, "run_openocd", run)
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    args = dict(commands="scan_chain", timeout=1, qualified=stub_openocd_qualification(**TARGET), **TARGET)
    if accepted:
        assert openocd_reader.execute(settings, **args).result.ok
    else:
        with pytest.raises(IndeterminateHardwareError, match="indeterminate"):
            openocd_reader.execute(settings, **args)


@pytest.mark.parametrize("replayed_stage", [0, 1], ids=["dispatch", "completion"])
def test_active_execution_rejects_receipt_from_previous_session(
    tmp_path, monkeypatch, replayed_stage, stub_openocd_qualification,
) -> None:
    sessions = []

    def run(args, **kwargs):
        active = [dispatch_marker(args), completion_marker(args)]
        invalid = re.search(
            r"^set ::hwbench_session_invalid (HWBENCH_OPENOCD_SESSION_INVALID_[0-9a-f]{32})$",
            args[-1], re.MULTILINE,
        )
        assert invalid is not None
        rejected = args[1].split()[-1]
        nonce, = {marker.rsplit("_", 1)[1] for marker in (*active, invalid[1], rejected)}
        if sessions:
            previous_nonce, previous_active = sessions[0]
            assert nonce != previous_nonce
            active[replayed_stage] = previous_active[replayed_stage]
        else:
            sessions.append((nonce, active))
        return RunResult(tuple(args), 0, f"{active[0]}\n", f"{active[1]}\n", False, 0)

    monkeypatch.setattr(openocd_reader, "run_openocd", run)
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    args = dict(commands="scan_chain", timeout=1, qualified=stub_openocd_qualification(**TARGET), **TARGET)
    assert openocd_reader.execute(settings, **args).result.ok
    with pytest.raises(IndeterminateHardwareError, match="indeterminate"):
        openocd_reader.execute(settings, **args)


@pytest.mark.parametrize(("returncode", "timed_out", "receipt", "expected", "message"), [
    (1, False, "rejection", VerificationError, "rejected the target configuration before init"),
    (1, False, "", IndeterminateHardwareError, "probe failed"),
    (-9, False, "rejection", IndeterminateHardwareError, "probe failed"),
    (1, True, "rejection", IndeterminateHardwareError, "probe timed out"),
    (0, False, "", IndeterminateHardwareError, "did not confirm target operation completion"),
    (0, False, "malformed-completion", IndeterminateHardwareError, "did not confirm target operation completion"),
    (0, False, "duplicate-completion", IndeterminateHardwareError, "did not confirm target operation completion"),
])
def test_only_confirmed_preinit_rejection_is_safe(
    tmp_path, monkeypatch, returncode, timed_out, receipt, expected, message, stub_openocd_qualification,
):
    def run(args, **kwargs):
        rejected = args[1].split()[-1]
        assert rejected.startswith("HWBENCH_OPENOCD_CONFIG_REJECTED_")
        completion = completion_marker(args) if returncode == 0 else ""
        stdout, extra = {
            "rejection": (rejected, ""),
            "malformed-completion": (f"{completion} extra", ""),
            "duplicate-completion": (completion, completion),
        }.get(receipt, ("", ""))
        # Even a successful process with a dispatch checkpoint needs a unique, exact completion.
        stderr = f"{dispatch_marker(args)}\n{extra}" if returncode == 0 else extra
        return RunResult(tuple(args), returncode, stdout, stderr, timed_out, 0)

    monkeypatch.setattr(openocd_reader, "run_openocd", run)
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    with pytest.raises(expected, match=message) as error:
        openocd_reader.probe(settings, qualified=stub_openocd_qualification(**TARGET), **TARGET)
    assert type(error.value) is expected


@pytest.mark.parametrize(("returncode", "evidence"), [
    (1, "dispatch"),
    (1, "completion"),
    (1, "invalidation"),
    (0, "completion"),
])
def test_live_rejection_conflicting_with_target_activity_is_indeterminate(
    tmp_path, monkeypatch, returncode, evidence, stub_openocd_qualification,
):
    def run(args, **kwargs):
        rejected = args[1].split()[-1]
        if evidence == "dispatch":
            active = dispatch_marker(args)
        elif evidence == "completion":
            active = completion_marker(args)
        else:
            match = re.search(
                r"^set ::hwbench_session_invalid (HWBENCH_OPENOCD_SESSION_INVALID_[0-9a-f]{32})$",
                args[-1], re.MULTILINE,
            )
            assert match is not None
            active = match[1]
        return RunResult(tuple(args), returncode, rejected, active, False, 0)

    monkeypatch.setattr(openocd_reader, "run_openocd", run)
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    with pytest.raises(IndeterminateHardwareError, match="contradictory"):
        openocd_reader.probe(settings, qualified=stub_openocd_qualification(**TARGET), **TARGET)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "receipt", ["preinit-rejection", "contradictory", "malformed-rejection", "duplicate-rejection"]
)
async def test_live_rejection_latches_without_exact_unambiguous_proof(
    write_context, monkeypatch, stub_openocd_qualification, receipt,
):
    write_context.detected_override = jtag_census()
    monkeypatch.setattr(openocd_reader, "qualify_target", stub_openocd_qualification)
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        if len(calls) == 1:
            rejected = args[1].split()[-1]
            stdout, stderr = {
                "contradictory": (completion_marker(args), rejected),
                "malformed-rejection": (f"{rejected} extra", ""),
                "duplicate-rejection": (rejected, rejected),
            }.get(receipt, (rejected, "configuration error"))
            return RunResult(tuple(args), 1, stdout, stderr, False, 0)
        return RunResult(tuple(args), 0, f"{dispatch_marker(args)}\n", f"{completion_marker(args)}\n", False, 0)

    monkeypatch.setattr(openocd_reader, "run_openocd", run)
    server = server_module.build_server(context=write_context)
    args = {"target_cfg": TARGET["target_cfg"], "action": "halt"}
    if receipt != "preinit-rejection":
        message = "contradictory" if receipt == "contradictory" else "halt failed"
        with pytest.raises(ToolError, match=f"indeterminate_hardware.*{message}"):
            await server.call_tool("control_jtag_target", args)
        write_context.audit.close()
        with closing(AuditLog(write_context.settings)) as audit:
            assert audit.admission_state() == "latched"
            restarted = server_module.build_server(context=replace(write_context, audit=audit))
            with pytest.raises(ToolError, match="indeterminate_audit"):
                await restarted.call_tool("control_jtag_target", args)
        assert len(calls) == 1
        expected_phases = ["started", "latched", "failed"]
    else:
        with pytest.raises(ToolError, match="verification_failed.*rejected the target configuration before init"):
            await server.call_tool("control_jtag_target", args)
        result = await server.call_tool("control_jtag_target", args)
        assert result[1]["ok"]
        expected_phases = ["started", "failed", "started", "completed"]
    phases = [json.loads(line)["phase"] for line in write_context.audit.path.read_text().splitlines()]
    assert phases == expected_phases


@pytest.mark.asyncio
async def test_live_jtag_identity_guard_refusal_does_not_latch(
    write_context, monkeypatch, stub_openocd_qualification,
):
    write_context.detected_override = jtag_census()
    monkeypatch.setattr(openocd_reader, "qualify_target", stub_openocd_qualification)
    revalidate = write_context.revalidate_locked
    checks = 0
    launches = []

    def guard(*args, **kwargs):
        nonlocal checks
        checks += 1
        if checks == 1:
            raise AdapterIdentityError("adapter changed before launch")
        return revalidate(*args, **kwargs)

    def run(args, **kwargs):
        launches.append(args)
        return RunResult(tuple(args), 0, f"{dispatch_marker(args)}\n", f"{completion_marker(args)}\n", False, 0)

    monkeypatch.setattr(write_context, "revalidate_locked", guard)
    monkeypatch.setattr(openocd_reader, "run_openocd", run)
    server = server_module.build_server(context=write_context)
    args = {"target_cfg": TARGET["target_cfg"], "action": "halt"}
    with pytest.raises(ToolError, match="adapter_identity.*changed before launch"):
        await server.call_tool("control_jtag_target", args)
    assert checks == 1
    assert not launches
    result = await server.call_tool("control_jtag_target", args)
    assert result[1]["ok"]
    assert checks == 2
    assert len(launches) == 1
    phases = [json.loads(line)["phase"] for line in write_context.audit.path.read_text().splitlines()]
    assert phases == ["started", "failed", "started", "completed"]
