from __future__ import annotations

import asyncio
import errno
import hashlib
import json
import os
import select
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from random import Random
from threading import Event
from types import SimpleNamespace

import pytest
from anyio import CancelScope

from bench_analysis_mcp import sandbox, triage, workspace
from bench_analysis_mcp.errors import (
    SandboxFailedError,
    SandboxTimeoutError,
    SandboxUnavailableError,
    ToolInputError,
    WorkspaceViolation,
)
from bench_analysis_mcp.lifecycle import WorkCancelled
from bench_analysis_mcp.server import build_server
from bench_analysis_mcp.workspace import file_sha256_ro


def test_sandbox_fails_closed_when_bwrap_missing(tmp_path: Path, monkeypatch) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    monkeypatch.setattr(sandbox.shutil, "which", lambda _name: None)
    with pytest.raises(SandboxUnavailableError, match="refusing unsandboxed execution"):
        sandbox.run_analysis_python(ws, "print('hi')")


def test_sandbox_fails_closed_on_bwrap_namespace_permission_error(tmp_path: Path, monkeypatch) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    monkeypatch.setattr(sandbox.shutil, "which", lambda _name: "/usr/bin/bwrap")
    ns_err = b"bwrap: Creating new namespace failed: Permission denied\n"
    monkeypatch.setattr(
        sandbox,
        "_run_bounded_subprocess",
        lambda *args, **kwargs: (1, b"", ns_err, False, False, 0.01),
    )
    with pytest.raises(SandboxUnavailableError, match="refusing unsandboxed execution"):
        sandbox.run_analysis_python(ws, "print('hi')")


def test_sandbox_bwrap_command_enforces_hardened_flags(tmp_path: Path) -> None:
    inp = tmp_path / "dump.bin"
    inp.write_bytes(b"\x01\x02")
    args = sandbox.build_bwrap_base_args(
        "/usr/bin/bwrap",
        ro_binds=[(inp, "/in/dump.bin")],
        rw_out_dir=None,
    )
    assert "--unshare-all" in args
    assert "--unshare-user" in args
    assert "--disable-userns" in args
    assert "--die-with-parent" in args
    assert "--new-session" in args
    assert "--clearenv" in args
    assert "--cap-drop" in args and args[args.index("--cap-drop") + 1] == "ALL"
    assert "--uid" in args and args[args.index("--uid") + 1] == "65534"
    assert "--gid" in args and args[args.index("--gid") + 1] == "65534"
    assert "--dev" in args and args[args.index("--dev") + 1] == "/dev"
    assert "--tmpfs" in args and args[args.index("--tmpfs") + 1] == "/work"
    assert "--ro-bind" in args
    # Never bind workspace root or /dev/bus or /etc/passwd
    assert "/dev/bus" not in args
    assert "/etc/passwd" not in args


def test_system_mount_args_binds_uv_managed_base_prefix_and_symlinks_without_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home" / "benchuser"
    uv_py_root = fake_home / ".local" / "share" / "uv" / "python"
    real_base = uv_py_root / "cpython-3.11.15-linux-x86_64-gnu"
    (real_base / "bin").mkdir(parents=True)
    real_exe = real_base / "bin" / "python3.11"
    real_exe.write_bytes(b"#!/bin/sh\n")
    minor_link = uv_py_root / "cpython-3.11-linux-x86_64-gnu"
    os.symlink(real_base.name, minor_link)

    real_proj = tmp_path / "data" / "proj"
    venv = real_proj / ".venv"
    (venv / "bin").mkdir(parents=True)
    venv_exe = venv / "bin" / "python"
    os.symlink(str(minor_link / "bin" / "python3.11"), venv_exe)

    proj_link = fake_home / "proj"
    os.symlink(str(real_proj), proj_link)

    monkeypatch.setattr(sandbox.sys, "prefix", str(proj_link / ".venv"))
    monkeypatch.setattr(sandbox.sys, "exec_prefix", str(proj_link / ".venv"))
    monkeypatch.setattr(sandbox.sys, "base_prefix", str(real_base))
    monkeypatch.setattr(sandbox.sys, "base_exec_prefix", str(real_base))
    monkeypatch.setattr(sandbox.sys, "executable", str(proj_link / ".venv" / "bin" / "python"))

    os_args, py_args = sandbox._system_mount_args()
    args = [*os_args, *py_args]
    ro_binds = [
        (args[i + 1], args[i + 2])
        for i, tok in enumerate(args)
        if tok == "--ro-bind"
    ]
    symlinks = [
        (args[i + 1], args[i + 2])
        for i, tok in enumerate(args)
        if tok == "--symlink"
    ]

    assert (str(venv), str(venv)) in ro_binds
    assert str(venv) in py_args
    assert (str(real_base), str(real_base)) in ro_binds
    assert (real_base.name, str(minor_link)) in symlinks
    assert (str(real_proj), str(proj_link)) in symlinks
    # Never expose $HOME, ~/.local, or the uv parent directory
    bound_srcs = {src for src, _ in ro_binds}
    for forbidden in (fake_home, fake_home / ".local", uv_py_root, real_proj):
        assert str(forbidden) not in bound_srcs
    # Symlink inside the bound .venv must not be redundantly emitted as a top-level --symlink
    assert all(link != str(venv_exe) for _, link in symlinks)


def test_sandbox_enforces_cumulative_input_byte_cap_and_64_file_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert sandbox.MAX_INPUT_FILES == 64
    assert sandbox.RLIMIT_FSIZE_BYTES >= 128 * 1024 * 1024
    assert sandbox.MAX_SAVED_OUTPUT_BYTES >= 128 * 1024 * 1024
    assert sandbox.WORK_TMPFS_BYTES >= 128 * 1024 * 1024
    monkeypatch.setattr(sandbox, "MAX_INPUT_TOTAL_BYTES", 16)
    (tmp_path / "a.bin").write_bytes(b"A" * 10)
    (tmp_path / "b.bin").write_bytes(b"B" * 10)
    with pytest.raises(ToolInputError, match="total input_files size exceeds"):
        sandbox.run_analysis_python(tmp_path, "pass", input_files=["a.bin", "b.bin"])


def test_sandbox_rejects_protected_and_symlinked_input_files_before_bwrap(tmp_path: Path, monkeypatch) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    (ws / ".audit").mkdir(mode=0o700)
    (ws / ".audit" / "write_audit.jsonl").write_text("{}\n", encoding="utf-8")
    (ws / "devices.yaml").write_text("devices: []\n", encoding="utf-8")
    outside = tmp_path / "secret.bin"
    outside.write_bytes(b"SECRET")
    os.symlink(outside, ws / "link.bin")

    monkeypatch.setattr(sandbox.shutil, "which", lambda _name: "/usr/bin/bwrap")
    monkeypatch.setattr(
        sandbox,
        "_run_bounded_subprocess",
        lambda *args, **kwargs: pytest.fail("bwrap must not execute for forbidden input_files"),
    )

    for bad in (".audit/write_audit.jsonl", "devices.yaml", "link.bin", "../secret.bin"):
        with pytest.raises(WorkspaceViolation):
            sandbox.run_analysis_python(ws, "print('x')", input_files=[bad])


@pytest.mark.parametrize("root_has_same_name", [False, True])
def test_sandbox_inputs_use_private_copies_and_unambiguous_aliases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, root_has_same_name: bool
) -> None:
    basename = "x" * 255
    left = f"left/{basename}"
    right = f"right/{basename}"
    unique = "left/unique.bin"
    contents = {left: b"left", right: b"right", unique: b"unique"}
    if root_has_same_name:
        contents[basename] = b"root"
    for rel, data in contents.items():
        path = tmp_path / rel
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o600)

    staged_paths: list[Path] = []

    def read_bound_files(cmd, *, stdin_bytes, timeout_sec, **_kwargs):
        assert timeout_sec == sandbox.MAX_TIMEOUT_SEC
        inputs = json.loads(stdin_bytes)["inputs"]
        mounts = {
            cmd[i + 2]: Path(cmd[i + 1])
            for i, arg in enumerate(cmd)
            if arg == "--ro-bind" and cmd[i + 2].startswith("/in/")
        }
        staged_paths[:] = mounts.values()
        assert len(mounts) == len(contents)
        assert all((path.stat().st_mode & 0o777) == 0o444 for path in staged_paths)
        assert inputs["unique.bin"] == inputs[unique]
        assert (basename in inputs) is root_has_same_name

        # A producer may update its workspace file while the tool is running.
        (tmp_path / left).write_bytes(b"new data")
        result = b"|".join(mounts[inputs[rel]].read_bytes() for rel in contents)
        return 0, result, b"", False, False, 0.01

    monkeypatch.setattr(sandbox.shutil, "which", lambda _name: "/usr/bin/bwrap")
    monkeypatch.setattr(sandbox, "_run_bounded_subprocess", read_bound_files)
    result = sandbox.run_analysis_python(
        tmp_path, "pass", input_files=[*contents, f"left/./{basename}"], timeout_sec=10**400
    )
    assert result["stdout"] == b"|".join(contents.values()).decode()
    assert [entry["workspace_path"] for entry in result["mounted_inputs"]] == list(contents)
    assert all(not path.parent.exists() for path in staged_paths)


@pytest.mark.parametrize("restore", [False, True], ids=["replaced", "transient-swap"])
def test_sandbox_input_batch_does_not_follow_a_replaced_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, restore: bool,
) -> None:
    root = tmp_path / "workspace"
    replacement = tmp_path / "replacement"
    parked = tmp_path / "parked"
    root.mkdir()
    replacement.mkdir()
    (root / "first.bin").write_bytes(b"original first")
    (root / "second.bin").write_bytes(b"original second")
    (replacement / "second.bin").write_bytes(b"replacement second")
    real_open = os.open

    def swap_between_inputs(path, flags, mode=0o777, *, dir_fd=None):
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        if dir_fd is not None and path == "first.bin":
            root.rename(parked)
            replacement.rename(root)
        elif dir_fd is not None and path == "second.bin" and restore:
            root.rename(replacement)
            parked.rename(root)
        return fd

    def run(cmd, *, stdin_bytes, **kwargs):
        assert restore, "sandbox started despite a displaced workspace"
        inputs = json.loads(stdin_bytes)["inputs"]
        mounts = {
            cmd[i + 2]: Path(cmd[i + 1])
            for i, arg in enumerate(cmd)
            if arg == "--ro-bind" and cmd[i + 2].startswith("/in/")
        }
        result = b"|".join(mounts[inputs[rel]].read_bytes() for rel in ("first.bin", "second.bin"))
        return 0, result, b"", False, False, 0.01

    monkeypatch.setattr(sandbox.shutil, "which", lambda _name: "/usr/bin/bwrap")
    monkeypatch.setattr(sandbox, "_run_bounded_subprocess", run)
    monkeypatch.setattr(os, "open", swap_between_inputs)
    if restore:
        result = sandbox.run_analysis_python(root, "pass", input_files=["first.bin", "second.bin"])
        assert result["stdout"] == "original first|original second"
    else:
        with pytest.raises(WorkspaceViolation, match="workspace directory changed"):
            sandbox.run_analysis_python(root, "pass", input_files=["first.bin", "second.bin"])


@pytest.mark.parametrize("phase", ["output_only", "during_run", "cache_start"])
def test_sandbox_does_not_publish_outputs_to_a_replacement_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str,
) -> None:
    root = tmp_path / "workspace"
    retired = tmp_path / "retired"
    root.mkdir()
    (root / "input.bin").write_bytes(b"original input")
    mkdir = os.mkdir

    def replace_workspace():
        root.rename(retired)
        mkdir(root)
        (root / "sentinel").write_bytes(b"replacement owned data")

    def run(_cmd, *, output_quota, **kwargs):
        (output_quota[0].path / "output.bin").write_bytes(b"result")
        if phase != "cache_start":
            replace_workspace()
        return 0, b"", b"", False, False, 0.01

    def replace_at_cache_creation(path, mode=0o777, *, dir_fd=None):
        if dir_fd is not None and path == "analysis_cache":
            replace_workspace()
        return mkdir(path, mode, dir_fd=dir_fd)

    monkeypatch.setattr(sandbox.shutil, "which", lambda _name: "/usr/bin/bwrap")
    monkeypatch.setattr(sandbox, "_run_bounded_subprocess", run)
    if phase == "cache_start":
        monkeypatch.setattr(os, "mkdir", replace_at_cache_creation)
    inputs = [] if phase == "output_only" else ["input.bin"]
    with pytest.raises(WorkspaceViolation, match="(workspace|output cache) directory changed"):
        sandbox.run_analysis_python(root, "pass", input_files=inputs, allow_save_outputs=True)
    assert [path.name for path in root.iterdir()] == ["sentinel"]
    assert (root / "sentinel").read_bytes() == b"replacement owned data"
    assert not list((retired / "analysis_cache").glob("scripts/*"))


@pytest.mark.parametrize("code", [chr(0xD800), "#" + "é" * (sandbox.MAX_CODE_BYTES // 2)])
def test_sandbox_rejects_invalid_or_oversize_utf8_code(tmp_path: Path, code: str) -> None:
    with pytest.raises(ToolInputError, match="valid UTF-8|code exceeds"):
        sandbox.run_analysis_python(tmp_path, code)


def test_stage_validated_outputs_refuses_symlinks_and_enforces_size_cap(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    stage = tmp_path / "stage"
    stage.mkdir()
    dest = ws / "analysis_cache" / "scripts" / "test_run"
    dest.mkdir(parents=True)

    (stage / "good.bin").write_bytes(b"OKDATA")
    (stage / "huge.bin").write_bytes(b"X" * 2048)
    outside = tmp_path / "outside.txt"
    outside.write_text("SECRET", encoding="utf-8")
    os.symlink(outside, stage / "evil_link.bin")
    (stage / "original.bin").write_bytes(b"linked")
    os.link(stage / "original.bin", stage / "duplicate.bin")

    saved = sandbox._stage_validated_outputs(stage, dest, max_total_bytes=1024, max_files=10)
    assert len(saved) == 1
    assert saved[0]["rel_path"].endswith("good.bin")
    assert saved[0]["size_bytes"] == 6
    assert not (dest / "evil_link.bin").exists()
    assert not (dest / "huge.bin").exists()
    assert ((dest / saved[0]["rel_path"]).stat().st_mode & 0o777) == 0o600


@pytest.mark.parametrize("exit_code", [0, 1])
def test_script_outputs_publish_only_after_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exit_code: int
) -> None:
    def run(cmd, **_kwargs):
        output = Path(cmd[cmd.index("--bind") + 1])
        (output / "first.bin").write_bytes(b"first")
        (output / "second.bin").write_bytes(b"second")
        return exit_code, b"", b"", False, False, 0.01

    monkeypatch.setattr(sandbox.shutil, "which", lambda _name: "/usr/bin/bwrap")
    monkeypatch.setattr(sandbox, "_run_bounded_subprocess", run)
    result = sandbox.run_analysis_python(tmp_path, "pass", allow_save_outputs=True)
    if exit_code:
        assert result["output_dir"] is None and result["saved_outputs"] == []
        assert not (tmp_path / "analysis_cache").exists()
    else:
        published = tmp_path / result["output_dir"]
        outputs = {}
        for item in result["saved_outputs"]:
            path = tmp_path / item["rel_path"]
            assert path.parent == published
            payload = path.read_bytes()
            assert item["size_bytes"] == len(payload)
            assert item["sha256"] == hashlib.sha256(payload).hexdigest()
            outputs[path.name] = payload
        assert outputs == {"first.bin": b"first", "second.bin": b"second"}
        assert set(published.parent.iterdir()) == {published}


def test_script_outputs_leave_no_partial_generation_after_copy_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifacts = tmp_path / "analysis_cache" / "scripts"
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "first.bin").write_bytes(b"first")
    (stage / "second.bin").write_bytes(b"second")
    hash_file = sandbox._hash_open_file

    def fail_second(fh, stat, path, destination, **kwargs):
        if path == "second.bin":
            assert not [entry for entry in artifacts.iterdir() if not entry.name.startswith(".")]
            destination.write(b"partial")
            raise OSError("disk write interrupted")
        return hash_file(fh, stat, path, destination, **kwargs)

    monkeypatch.setattr(sandbox, "_hash_open_file", fail_second)
    with pytest.raises(SandboxFailedError, match="disk write interrupted"):
        sandbox._publish_script_outputs(tmp_path, stage)
    assert list(artifacts.iterdir()) == []


def test_script_outputs_leave_no_generation_if_source_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "stable.bin").write_bytes(b"stable")
    changing = stage / "unstable.bin"
    changing.write_bytes(b"original")
    hash_file = sandbox._hash_open_file

    def change_during_copy(fh, stat, path, destination, **kwargs):
        if path == changing.name:
            with changing.open("ab") as writer:
                writer.write(b"extended")
        return hash_file(fh, stat, path, destination, **kwargs)

    monkeypatch.setattr(sandbox, "_hash_open_file", change_during_copy)
    with pytest.raises(WorkspaceViolation, match="unstable.bin.*changed while being read"):
        sandbox._publish_script_outputs(tmp_path, stage)
    assert not any((tmp_path / "analysis_cache" / "scripts").iterdir())


def test_script_outputs_preserve_existing_empty_generation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "decoded.bin").write_bytes(b"output")
    time_tag, random_tag = "20260801T000000Z", "1" * 32
    existing = tmp_path / "analysis_cache" / "scripts" / f"{time_tag}_{random_tag}"
    existing.mkdir(parents=True)
    before = existing.stat()
    monkeypatch.setattr(sandbox, "time", SimpleNamespace(strftime=lambda *_: time_tag, gmtime=lambda: None))
    monkeypatch.setattr(sandbox.uuid, "uuid4", lambda: SimpleNamespace(hex=random_tag))

    with pytest.raises(SandboxFailedError, match="cannot publish sandbox outputs") as error:
        sandbox._publish_script_outputs(tmp_path, stage)
    assert isinstance(error.value.__cause__, FileExistsError)

    assert os.path.samestat(existing.stat(), before)
    assert not list(existing.iterdir())
    assert list(existing.parent.iterdir()) == [existing]


def test_script_outputs_clean_owned_stage_after_cache_rotation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache = tmp_path / "analysis_cache" / "scripts"
    parked = tmp_path / "previous-scripts"
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "decoded.bin").write_bytes(b"output")
    copy = sandbox._stage_validated_outputs

    def copy_then_rotate(staged, pending, **kwargs):
        saved = copy(staged, pending, **kwargs)
        old_pending, = cache.iterdir()
        cache.rename(parked)
        replacement = cache / old_pending.name
        (replacement / "files").mkdir(parents=True)
        (replacement / "marker").write_bytes(b"independent staging")
        return saved

    monkeypatch.setattr(sandbox, "_stage_validated_outputs", copy_then_rotate)
    with pytest.raises(WorkspaceViolation, match="output cache directory changed"):
        sandbox._publish_script_outputs(tmp_path, stage)

    assert not list(parked.iterdir())
    replacement, = cache.iterdir()
    assert (replacement / "marker").read_bytes() == b"independent staging"
    assert not list((replacement / "files").iterdir())


@pytest.mark.parametrize("rebind", ["symlink", "reparent"])
def test_script_outputs_reject_rebound_cache_ancestor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rebind: str,
) -> None:
    cache = tmp_path / "analysis_cache"
    retired = tmp_path / "retired-cache"
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "decoded.bin").write_bytes(b"output")
    copy = sandbox._stage_validated_outputs

    def stage_then_rebind(staged, pending, **kwargs):
        saved = copy(staged, pending, **kwargs)
        cache.rename(retired)
        if rebind == "symlink":
            cache.symlink_to(retired, target_is_directory=True)
        else:
            cache.mkdir()
            (retired / "scripts").rename(cache / "scripts")
        return saved

    monkeypatch.setattr(sandbox, "_stage_validated_outputs", stage_then_rebind)
    with pytest.raises(WorkspaceViolation, match="output cache directory changed"):
        sandbox._publish_script_outputs(tmp_path, stage)
    assert not list((cache / "scripts").iterdir())


def test_script_outputs_preserve_replacement_pending_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache = tmp_path / "analysis_cache" / "scripts"
    parked = tmp_path / "previous-pending"
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "decoded.bin").write_bytes(b"output")
    copy = sandbox._stage_validated_outputs

    def copy_after_rotation(staged, pending, **kwargs):
        original, = cache.iterdir()
        original.rename(parked)
        original.mkdir()
        (original / "marker").write_bytes(b"independent staging")
        return copy(staged, pending, **kwargs)

    monkeypatch.setattr(sandbox, "_stage_validated_outputs", copy_after_rotation)
    with pytest.raises(WorkspaceViolation, match="pending output directory changed"):
        sandbox._publish_script_outputs(tmp_path, stage)

    replacement, = cache.iterdir()
    assert {path.name: path.read_bytes() for path in replacement.iterdir()} == {"marker": b"independent staging"}
    assert (parked / "decoded.bin").read_bytes() == b"output"


@pytest.mark.parametrize("exit_code", [0, 1])
def test_binwalk_stages_only_successful_extraction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exit_code: int
) -> None:
    source = tmp_path / "input.bin"
    source.write_bytes(b"sample")
    dest = tmp_path / "dest"
    dest.mkdir()
    payload = b"\x00\xff" * (512 * 1024) + bytes(1024 * 1024)

    def run(cmd, **_kwargs):
        output = Path(cmd[cmd.index("--bind") + 1]) / "contents"
        output.mkdir()
        (output / "image.bin").write_bytes(payload)
        return exit_code, b"summary", b"diagnostic", False, False, 0.01

    monkeypatch.setattr(sandbox.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(sandbox, "_run_bounded_subprocess", run)
    if exit_code:
        with pytest.raises(SandboxFailedError, match="exited with code 1: diagnostic"):
            sandbox.run_binwalk_extract_sandboxed(source, dest)
        assert not any(dest.iterdir())
    else:
        saved, stdout, stderr = sandbox.run_binwalk_extract_sandboxed(source, dest)
        assert (stdout, stderr) == ("summary", "diagnostic")
        assert [item["rel_path"] for item in saved] == ["contents/image.bin"]
        assert saved[0]["sha256"] == hashlib.sha256(payload).hexdigest()
        assert saved[0]["size_bytes"] == len(payload)
        assert saved[0]["entropy"] == 1.0
        assert (dest / saved[0]["rel_path"]).read_bytes() == payload


def test_staging_respects_cumulative_byte_and_file_limits(tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    stage.mkdir()
    dest = tmp_path / "dest"
    dest.mkdir()
    for name, data in (("a", b"123"), ("b", b"456"), ("c", b"7"), ("d", b"")):
        (stage / name).write_bytes(data)
    (stage / "nested").mkdir()
    (stage / "nested" / "e").write_bytes(b"")
    saved = sandbox._stage_validated_outputs(stage, dest, max_total_bytes=4, max_files=2)
    assert [item["rel_path"] for item in saved] == ["a", "c"]
    assert {path.name: path.read_bytes() for path in dest.iterdir()} == {"a": b"123", "c": b"7"}


@pytest.mark.parametrize("limit", ["_MAX_OUTPUT_ENTRIES", "_MAX_OUTPUT_DEPTH"])
def test_script_outputs_reject_excessive_tree_work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str) -> None:
    stage = tmp_path / "stage"
    nested = stage / "a" / "b"
    nested.mkdir(parents=True)
    (nested / "payload.bin").write_bytes(b"sample")
    monkeypatch.setattr(sandbox, limit, 1)
    with pytest.raises(SandboxFailedError, match="sandbox output.*exceeds"):
        sandbox._publish_script_outputs(tmp_path, stage)
    assert not any((tmp_path / "analysis_cache" / "scripts").iterdir())


# ── Live bwrap Kernel Containment Tests ──────────────────────────────────────


def _require_live_bwrap() -> None:
    probe = sandbox.probe_bwrap()
    if not probe.available:
        pytest.skip(f"Live bwrap namespaces unavailable in this container/kernel: {probe.reason}")


def test_live_bwrap_reads_private_input_with_host_only_permissions(tmp_path: Path) -> None:
    _require_live_bwrap()
    path = tmp_path / "image"
    path.write_bytes(b"saved sample")
    path.chmod(0o600)
    result = sandbox.run_analysis_python(tmp_path, "print(INPUTS['image'].read_text())", input_files=[path.name])
    assert result["ok"], result["stderr"]
    assert result["stdout"] == "saved sample\n"


def test_live_bwrap_containment_net_fs_ro_timeout_memory_and_forkbomb(tmp_path: Path) -> None:
    _require_live_bwrap()

    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    (ws / ".audit").mkdir(mode=0o700)
    (ws / ".audit" / "write_audit.jsonl").write_text("AUDIT_SECRET\n", encoding="utf-8")
    (ws / "devices.yaml").write_text("devices: []\n", encoding="utf-8")
    (ws / "fw.bin").write_bytes(b"\xde\xad\xbe\xef")

    # 1. Input readable, /in/* read-only (EROFS), host workspace & /dev/tty* invisible, network blocked
    check_code = f"""
import errno, os, socket
from pathlib import Path

assert INPUTS["fw.bin"].read_bytes() == b"\\xde\\xad\\xbe\\xef"

# /in/* must be read-only
try:
    INPUTS["fw.bin"].write_bytes(b"hacked")
    raise AssertionError("expected EROFS on /in/fw.bin")
except OSError as e:
    assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM), e

# Host workspace, .audit, devices.yaml, and USB/serial /dev nodes must be invisible
assert not Path({str(ws / '.audit' / 'write_audit.jsonl')!r}).exists()
assert not Path({str(ws / 'devices.yaml')!r}).exists()
assert not list(Path("/dev").glob("ttyUSB*"))
assert not Path("/dev/bus/usb").exists()

# Network must be unreachable (loopback & external)
for host in ("127.0.0.1", "1.1.1.1"):
    s = socket.socket()
    s.settimeout(0.5)
    try:
        s.connect((host, 80))
        raise AssertionError(f"network connection to {{host}} should be blocked")
    except OSError:
        pass
    finally:
        s.close()

Path("/work/out/decoded.bin").write_bytes(b"CLEAN_OUT")
print("CONTAINMENT_OK")
"""
    res = sandbox.run_analysis_python(
        ws,
        check_code,
        input_files=["fw.bin"],
        timeout_sec=5.0,
        allow_save_outputs=True,
    )
    assert res["ok"] is True, res["stderr"]
    assert "CONTAINMENT_OK" in res["stdout"]
    assert len(res["saved_outputs"]) == 1
    assert (ws / res["saved_outputs"][0]["rel_path"]).read_bytes() == b"CLEAN_OUT"

    # 2. Timeout kills runaway script
    with pytest.raises(SandboxTimeoutError):
        sandbox.run_analysis_python(ws, "while True: pass", timeout_sec=1.0)

    # 3. 512 MiB memory cap enforced
    mem_res = sandbox.run_analysis_python(ws, "x = bytearray(700 * 1024 * 1024)", timeout_sec=5.0)
    assert mem_res["ok"] is False

    # 4. Fork-bomb / RLIMIT_NPROC cap enforced
    fork_res = sandbox.run_analysis_python(
        ws,
        "import os\nfor _ in range(64):\n    pid = os.fork()\n    if pid == 0: os._exit(0)\n",
        timeout_sec=5.0,
    )
    assert fork_res["ok"] is False


@pytest.mark.parametrize("close_pipes", [False, True], ids=["reading-pipes", "waiting-for-exit"])
async def test_mcp_sandbox_cancellation_reaps_child_and_removes_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, close_pipes: bool,
) -> None:
    mcp = build_server(tmp_path)
    loop = asyncio.get_running_loop()
    waiting_for_exit = asyncio.Event()
    processes = []
    stages = []
    run = sandbox._run_bounded_subprocess
    waitid = os.waitid

    class ObservedProcess(subprocess.Popen):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            processes.append(self)

    def observe_wait(idtype, pid, flags):
        if processes and pid == processes[0].pid:
            loop.call_soon_threadsafe(waiting_for_exit.set)
        return waitid(idtype, pid, flags)

    def run_test_child(_cmd, *, output_quota, **kwargs):
        stage = output_quota[0].path
        stages.append(stage)
        child = (
            "from pathlib import Path\n"
            "import os, sys, time\n"
            "Path(sys.argv[1]).write_bytes(b'output')\n"
            "if sys.argv[2] == 'close': os.close(1); os.close(2)\n"
            "time.sleep(20)\n"
        )
        return run([sys.executable, "-c", child, str(stage / "result.bin"), "close" if close_pipes else "open"],
                   output_quota=output_quota, **kwargs)

    async def cancel_when_running(scope: CancelScope) -> None:
        if close_pipes:
            await waiting_for_exit.wait()
        else:
            while not stages or not (stages[0] / "result.bin").exists():
                await asyncio.sleep(0.005)
        scope.cancel()

    monkeypatch.setattr(sandbox, "_require_bwrap", lambda: "/usr/bin/bwrap")
    monkeypatch.setattr(sandbox, "_run_bounded_subprocess", run_test_child)
    monkeypatch.setattr(subprocess, "Popen", ObservedProcess)
    monkeypatch.setattr(sandbox.os, "waitid", observe_wait)
    with CancelScope() as scope:
        canceller = asyncio.create_task(cancel_when_running(scope))
        try:
            await mcp.call_tool("run_analysis_python", {
                "code": "pass", "allow_save_outputs": True, "timeout_sec": 3.0,
            })
        finally:
            canceller.cancel()
    await asyncio.gather(canceller, return_exceptions=True)
    assert scope.cancelled_caught
    proc, = processes
    assert proc.returncode == -sandbox.signal.SIGKILL
    stage, = stages
    assert not stage.parent.exists()
    assert not (tmp_path / "analysis_cache").exists()


@pytest.mark.parametrize("committed", [False, True], ids=["before-rename", "after-rename"])
async def test_mcp_sandbox_cancellation_at_publication_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, committed: bool,
) -> None:
    mcp = build_server(tmp_path)
    loop = asyncio.get_running_loop()
    at_boundary = asyncio.Event()
    stopping = asyncio.Event()
    release = Event()
    cancel = None
    names_match = workspace._named_directory_matches
    rename = workspace._rename_noreplace

    def produce_output(_cmd, *, output_quota, **kwargs):
        nonlocal cancel
        cancel = kwargs.get("cancel")
        output_quota[0].path.joinpath("result.bin").write_bytes(b"complete output")
        return 0, b"", b"", False, False, 0.01

    def wait_for_request_cancellation() -> None:
        loop.call_soon_threadsafe(at_boundary.set)
        if cancel is not None and cancel.wait(2):
            loop.call_soon_threadsafe(stopping.set)
        assert release.wait(2)

    def match(parent_fd, name, info):
        matches = names_match(parent_fd, name, info)
        if matches and not committed and parent_fd is not None and name.startswith("."):
            wait_for_request_cancellation()
        return matches

    def rename_and_pause(fd, source, destination):
        rename(fd, source, destination)
        if committed:
            wait_for_request_cancellation()

    monkeypatch.setattr(sandbox, "_require_bwrap", lambda: "/usr/bin/bwrap")
    monkeypatch.setattr(sandbox, "_run_bounded_subprocess", produce_output)
    monkeypatch.setattr(workspace, "_named_directory_matches", match)
    monkeypatch.setattr(workspace, "_rename_noreplace", rename_and_pause)
    task = asyncio.create_task(mcp.call_tool("run_analysis_python", {"code": "pass", "allow_save_outputs": True}))
    try:
        await asyncio.wait_for(at_boundary.wait(), 2)
        task.cancel()
        await asyncio.wait_for(stopping.wait(), 2)
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done(), "cancellation escaped while the worker still owned the staged output"
    finally:
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 2)
    generations = list((tmp_path / "analysis_cache" / "scripts").iterdir())
    if committed:
        generation, = generations
        assert not generation.name.startswith(".")
        assert (generation / "result.bin").read_bytes() == b"complete output"
    else:
        assert generations == []


def test_unpack_cancelled_at_rename_does_not_publish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "image.bin").write_bytes(b"source")
    cancel = Event()
    match_name = workspace._named_directory_matches

    def cancel_before_rename(fd, name, info):
        matches = match_name(fd, name, info)
        if matches and fd is not None and name.startswith(".pending-"):
            cancel.set()
        return matches

    def produce_output(_cmd, *, output_quota, **kwargs):
        (output_quota[0].path / "data.bin").write_bytes(b"decoded")
        return 0, b"", b"", False, False, 0.01

    monkeypatch.setattr(sandbox.shutil, "which", lambda name: None if name == "file" else f"/usr/bin/{name}")
    monkeypatch.setattr(sandbox, "_run_bounded_subprocess", produce_output)
    monkeypatch.setattr(workspace, "_named_directory_matches", cancel_before_rename)
    with pytest.raises(WorkCancelled):
        triage.unpack_firmware_signatures(tmp_path, "image.bin", cancel=cancel)
    cache, = (tmp_path / "analysis_cache" / "extracted").iterdir()
    assert list(cache.iterdir()) == []


@pytest.mark.parametrize("phase", ["extract", "magic"])
async def test_mcp_unpack_cancellation_reaps_active_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str,
) -> None:
    (tmp_path / "image.bin").write_bytes(b"source")
    mcp = build_server(tmp_path)
    loop = asyncio.get_running_loop()
    ready = asyncio.Event()
    stages = []
    processes = []
    run = sandbox._run_bounded_subprocess

    class ObservedProcess(subprocess.Popen):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            processes.append(self)
            loop.call_soon_threadsafe(ready.set)

    def run_test_child(cmd, *, output_quota=None, **kwargs):
        if output_quota is not None:
            stage = output_quota[0].path
            stages.extend((stage.parent, Path(cmd[cmd.index("/in/target.bin") - 1]).parent))
            if phase == "magic":
                (stage / "data.bin").write_bytes(b"decoded")
                return 0, b"", b"", False, False, 0.01
        else:
            assert phase == "magic"
        return run([sys.executable, "-c", "import time; time.sleep(20)"], output_quota=output_quota, **kwargs)

    monkeypatch.setattr(sandbox.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(sandbox, "_run_bounded_subprocess", run_test_child)
    monkeypatch.setattr(subprocess, "Popen", ObservedProcess)
    request = asyncio.create_task(mcp.call_tool("unpack_firmware_signatures", {"path": "image.bin"}))
    try:
        await asyncio.wait_for(ready.wait(), 2)
    finally:
        request.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(request, 3)
    proc, = processes
    # Clean up also on regression, if the request returned before its child died.
    try:
        assert proc.returncode == -sandbox.signal.SIGKILL
    finally:
        if proc.returncode is None:
            proc.kill()
            await asyncio.to_thread(proc.wait, 2)
    assert all(not stage.exists() for stage in stages)
    cache, = (tmp_path / "analysis_cache" / "extracted").iterdir()
    assert list(cache.iterdir()) == []


@pytest.mark.parametrize("phase", ["snapshot", "stage", "reuse"])
async def test_mcp_unpack_cancellation_interrupts_file_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str,
) -> None:
    contents = Random(1).randbytes(1536 * 1024)
    (tmp_path / "image.bin").write_bytes(contents)
    release = Event()
    reading = asyncio.Event()
    loop = asyncio.get_running_loop()
    targets = []
    extract_stages = []
    mcp = build_server(tmp_path)

    def produce_output(cmd, *, output_quota, **kwargs):
        stage = output_quota[0].path
        extract_stages.extend((stage.parent, Path(cmd[cmd.index("/in/target.bin") - 1]).parent))
        (stage / "data.bin").write_bytes(contents)
        return 0, b"", b"", False, False, 0.01

    read = workspace._read_exact_into

    def pause_on_first_chunk(fh, target, path):
        pinned_path = Path(os.readlink(f"/proc/self/fd/{fh.fileno()}"))
        if (
            (phase == "snapshot" and path == "image.bin")
            or (phase == "stage" and path == "data.bin" and pinned_path.parent.name == "out")
            or (phase == "reuse" and path == "data.bin" and generation in pinned_path.parents)
        ):
            targets.append(pinned_path)
            if len(targets) == 1:
                loop.call_soon_threadsafe(reading.set)
                assert release.wait(3)
        read(fh, target, path)

    monkeypatch.setattr(sandbox.shutil, "which", lambda name: None if name == "file" else f"/usr/bin/{name}")
    monkeypatch.setattr(sandbox, "_run_bounded_subprocess", produce_output)
    generation = None
    if phase == "reuse":
        report = triage.unpack_firmware_signatures(tmp_path, "image.bin")
        generation = tmp_path / report["extracted_dir"]
    monkeypatch.setattr(workspace, "_read_exact_into", pause_on_first_chunk)
    monkeypatch.setattr(sandbox, "_read_exact_into", pause_on_first_chunk)
    request = asyncio.create_task(mcp.call_tool("unpack_firmware_signatures", {"path": "image.bin"}))
    try:
        await asyncio.wait_for(reading.wait(), 2)
        request.cancel()
        await asyncio.sleep(0)
    finally:
        release.set()
        request.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(request, 3)
    assert len(targets) == 1, "cancellation continued reading the rest of the file"
    assert all(not stage.exists() for stage in extract_stages)
    if phase == "snapshot":
        assert not (tmp_path / "analysis_cache").exists()
    else:
        cache, = (tmp_path / "analysis_cache" / "extracted").iterdir()
        assert list(cache.iterdir()) == ([generation] if generation else [])
        if generation is not None:
            assert (generation / "data.bin").read_bytes() == contents


def test_run_bounded_subprocess_large_stdin_timeout_no_deadlock() -> None:
    # Child sleeps without ever reading stdin; 256 KiB exceeds the 64 KiB Linux pipe buffer,
    # so writing stdin asynchronously is essential to ensure the wall-clock timeout fires.
    with pytest.raises(SandboxTimeoutError):
        sandbox._run_bounded_subprocess(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdin_bytes=b"X" * (256 * 1024),
            timeout_sec=0.5,
            max_stream_bytes=4096,
        )


def test_run_bounded_subprocess_times_out_when_descendant_holds_pipes() -> None:
    # The extra pipe reports whether the harmless sleeping descendant is
    # actually gone, independently of the runner closing its captured pipes.
    alive, inherited = os.pipe()
    try:
        try:
            code = (
                "import os, sys, time\n"
                "if os.fork() == 0:\n"
                "    os.write(int(sys.argv[1]), b'.'); time.sleep(3)\n"
            )
            with pytest.raises(SandboxTimeoutError):
                sandbox._run_bounded_subprocess(
                    [sys.executable, "-c", code, str(inherited)],
                    stdin_bytes=None,
                    timeout_sec=0.5,
                    pass_fds=(inherited,),
                )
        finally:
            os.close(inherited)
        poller = select.poll()
        poller.register(alive, select.POLLIN)
        assert poller.poll(1000) and os.read(alive, 1) == b".", "the descendant did not start"
        assert poller.poll(1000), "the descendant kept its inherited descriptor after timeout"
        assert os.read(alive, 1) == b""
    finally:
        os.close(alive)


@pytest.mark.parametrize("exit_code", [0, 37])
def test_subprocess_cleans_up_descendant_that_closed_capture_pipes(
    monkeypatch: pytest.MonkeyPatch, exit_code: int,
) -> None:
    alive, inherited = os.pipe()
    killpg = os.killpg
    observed_statuses: list[int] = []

    def verify_then_signal(pid: int, sig: int) -> None:
        status = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        assert status is not None and status.si_code == os.CLD_EXITED
        observed_statuses.append(status.si_status)
        killpg(pid, sig)

    monkeypatch.setattr(sandbox.os, "killpg", verify_then_signal)
    # Wait for the descendant to close the captured pipes and announce itself
    # through an independent pipe before the leader exits.
    code = """
import os, sys, time
gate, ready = os.pipe()
if os.fork() == 0:
    os.close(1)
    os.close(2)
    os.write(int(sys.argv[1]), b".")
    os.write(ready, b".")
    time.sleep(3)
    os._exit(0)
os.read(gate, 1)
os.write(1, b"finished")
os._exit(int(sys.argv[2]))
"""
    try:
        try:
            rc, out, err, *_ = sandbox._run_bounded_subprocess(
                [sys.executable, "-c", code, str(inherited), str(exit_code)],
                stdin_bytes=None, timeout_sec=2, pass_fds=(inherited,),
            )
        finally:
            os.close(inherited)
        assert (rc, out, err) == (exit_code, b"finished", b"")
        assert observed_statuses == [exit_code]
        poller = select.poll()
        poller.register(alive, select.POLLIN)
        assert poller.poll(1000) and os.read(alive, 1) == b"."
        assert poller.poll(1000), "descendant retained its descriptor after the runner returned"
        assert os.read(alive, 1) == b""
    finally:
        os.close(alive)


def test_subprocess_never_signals_numeric_group_if_leader_was_reaped(monkeypatch: pytest.MonkeyPatch) -> None:
    waitid = os.waitid

    def reaping_observer(idtype, pid, flags):
        if pid != os.getpid():
            waitid(idtype, pid, os.WEXITED)
        return waitid(idtype, pid, flags)

    def unexpected_signal(*_args):
        pytest.fail("tried to signal a group whose leader was reaped")

    monkeypatch.setattr(sandbox.os, "waitid", reaping_observer)
    monkeypatch.setattr(sandbox.os, "killpg", unexpected_signal)
    with pytest.raises(SandboxFailedError, match="leader is no longer waitable"):
        sandbox._run_bounded_subprocess(
            [sys.executable, "-c", "pass"], stdin_bytes=None, timeout_sec=2,
        )


@pytest.mark.parametrize("unavailable", ["sigchld", "waitid"])
def test_subprocess_checks_wait_ownership_before_spawning(
    monkeypatch: pytest.MonkeyPatch, unavailable: str,
) -> None:
    def cannot_wait(*_args):
        raise PermissionError("waitid unavailable")

    def unexpected_spawn(*_args, **_kwargs):
        pytest.fail("launched a process without wait ownership")

    if unavailable == "sigchld":
        monkeypatch.setattr(sandbox.signal, "getsignal", lambda _: sandbox.signal.SIG_IGN)
    else:
        monkeypatch.setattr(sandbox.os, "waitid", cannot_wait)
    monkeypatch.setattr(sandbox.subprocess, "Popen", unexpected_spawn)
    with pytest.raises(SandboxUnavailableError, match="requires"):
        sandbox._run_bounded_subprocess(["unused"], stdin_bytes=None, timeout_sec=1)


@pytest.mark.parametrize("over_quota", [False, True])
def test_subprocess_checks_quota_after_output_pipes_close(tmp_path: Path, monkeypatch, over_quota: bool) -> None:
    stage = tmp_path / "staging"
    stage.mkdir()
    (stage / "output").write_bytes(b"sample")
    permit, acknowledge = os.pipe()
    check = sandbox._check_staging_quota
    scans = 0

    def check_while_running(root, max_bytes: int, **kwargs) -> None:
        nonlocal scans
        check(root, max_bytes, **kwargs)
        scans += 1
        if scans == 1:
            os.write(acknowledge, b".")

    monkeypatch.setattr(sandbox, "_check_staging_quota", check_while_running)
    try:
        code = "import os, sys; os.close(1); os.close(2); os.read(int(sys.argv[1]), 1)"

        def run():
            with sandbox._pin_staging_output(stage) as pinned:
                return sandbox._run_bounded_subprocess(
                    [sys.executable, "-c", code, str(permit)],
                    stdin_bytes=None,
                    timeout_sec=1.5,
                    pass_fds=(permit,),
                    output_quota=(pinned, 5 if over_quota else 6),
                )

        if over_quota:
            with pytest.raises(SandboxFailedError, match="exceeded quota of 5 bytes"):
                run()
        else:
            assert run()[:3] == (0, b"", b"")
            assert scans >= 2  # During execution and again before returning.
    finally:
        os.close(acknowledge)
        os.close(permit)


@pytest.mark.parametrize("late_phase", ["quota_scan", "exit", "final_quota"])
def test_subprocess_rejects_expired_budget_before_returning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, late_phase: str,
) -> None:
    now = 0.0
    events: list[str] = []
    signalled = False

    with (
        open(os.devnull, "rb") as stdout,
        open(os.devnull, "rb") as stderr,
        sandbox._pin_staging_output(tmp_path) as stage,
    ):
        proc = SimpleNamespace(pid=-1, stdin=None, stdout=stdout, stderr=stderr, returncode=None, _child_created=True)

        def observe(_idtype, pid, _flags):
            nonlocal now
            if pid == os.getpid():
                raise ChildProcessError
            assert pid == proc.pid
            if late_phase == "quota_scan":
                return None
            now = 0.3 if late_phase == "exit" else 0.24
            return object()

        def killpg(pid, sig):
            nonlocal signalled
            assert (pid, sig) == (proc.pid, sandbox.signal.SIGKILL)
            signalled = True
            events.append("signal")

        def wait(*, timeout):
            assert signalled and timeout == 5.0
            events.append("reap")
            proc.returncode = -9 if late_phase == "quota_scan" else 0
            return proc.returncode

        def pause(duration):
            nonlocal now
            now += duration

        def slow_check(pinned, max_bytes, *, live, checkpoint):
            nonlocal now
            assert (pinned, max_bytes) == (stage, 1)
            assert live is (late_phase == "quota_scan") and checkpoint is not None
            events.append("quota")
            now += 0.1

        proc.wait = wait
        monkeypatch.setattr(sandbox.subprocess, "Popen", lambda *a, **kw: proc)
        monkeypatch.setattr(sandbox.os, "waitid", observe)
        monkeypatch.setattr(sandbox.os, "killpg", killpg)
        monkeypatch.setattr(sandbox, "time", SimpleNamespace(monotonic=lambda: now, sleep=pause))
        monkeypatch.setattr(sandbox, "_check_staging_quota", slow_check)
        with pytest.raises(SandboxTimeoutError, match="wall-clock limit of 0.3s"):
            sandbox._run_bounded_subprocess(
                ["fixture-worker"], stdin_bytes=None, timeout_sec=0.3,
                output_quota=None if late_phase == "exit" else (stage, 1),
            )

    expected = {
        "quota_scan": ["quota", "signal", "reap"],
        "exit": ["signal", "reap"],
        "final_quota": ["signal", "reap", "quota"],
    }
    assert events == expected[late_phase]


def test_subprocess_teardown_reaps_leader_when_killpg_raises_permission_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []
    with open(os.devnull, "rb") as stdout, open(os.devnull, "rb") as stderr:
        proc = SimpleNamespace(pid=-1, stdin=None, stdout=stdout, stderr=stderr, returncode=None, _child_created=True)

        def observe(_idtype, pid, _flags):
            if pid == os.getpid():
                raise ChildProcessError
            return object()

        def killpg(_pid, _sig):
            events.append("killpg")
            raise PermissionError(errno.EPERM, "Operation not permitted")

        def kill():
            events.append("kill")

        def wait(*, timeout):
            assert timeout == 5.0
            events.append("reap")
            proc.returncode = 0
            return 0

        proc.kill = kill
        proc.wait = wait
        monkeypatch.setattr(sandbox.subprocess, "Popen", lambda *a, **kw: proc)
        monkeypatch.setattr(sandbox.os, "waitid", observe)
        monkeypatch.setattr(sandbox.os, "killpg", killpg)
        rc, out, err, out_t, err_t, _ = sandbox._run_bounded_subprocess(
            ["fixture-worker"], stdin_bytes=None, timeout_sec=1.0,
        )
    assert (rc, out, err, out_t, err_t) == (0, b"", b"", False, False)
    assert events == ["killpg", "kill", "reap"]


def test_probe_bwrap_reports_unavailable_when_child_supervision_is_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sandbox.shutil, "which", lambda _name: "/usr/bin/bwrap")
    monkeypatch.setattr(
        sandbox,
        "_require_waitable_children",
        lambda: (_ for _ in ()).throw(SandboxUnavailableError("SIGCHLD ignored")),
    )
    probe = sandbox.probe_bwrap()
    assert not probe.available and probe.reason is not None and "SIGCHLD ignored" in probe.reason


def test_run_bounded_subprocess_drains_output_while_writing_input() -> None:
    code = (
        "import sys; "
        "sys.stdout.buffer.write(b'x' * 262144); sys.stdout.flush(); "
        "data = sys.stdin.buffer.read(); "
        "sys.stderr.write(str(len(data)))"
    )
    rc, out, err, out_truncated, err_truncated, _ = sandbox._run_bounded_subprocess(
        [sys.executable, "-c", code], stdin_bytes=b"y" * 262144, timeout_sec=2.0, max_stream_bytes=6
    )
    assert (rc, out, err) == (0, b"xxxxxx", b"262144")
    assert out_truncated and not err_truncated


def test_stage_validated_outputs_disambiguates_collisions_in_files_and_directories(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    stage = tmp_path / "stage"
    stage.mkdir(mode=0o700)
    dest = ws / "analysis_cache" / "scripts" / "run_collide"
    dest.mkdir(parents=True, mode=0o700)

    # Both names sanitize to "report_1.bin"
    (stage / "report@1.bin").write_bytes(b"FIRST")
    (stage / "report#1.bin").write_bytes(b"SECOND")
    (stage / "data_").write_bytes(b"ROOT FILE")
    for name, payload in (("data#", b"FIRST DIR"), ("data@", b"SECOND DIR")):
        (stage / name / "nested").mkdir(parents=True)
        (stage / name / "nested" / "report.bin").write_bytes(payload)
    for ending in ("#", "@"):
        (stage / ("a" * 254 + ending)).write_text(ending)

    saved = sandbox._stage_validated_outputs(stage, dest, max_total_bytes=4096, max_files=10)
    paths = {(dest / item["rel_path"]).read_bytes(): Path(item["rel_path"]) for item in saved}
    assert len(saved) == 7
    assert paths.keys() == {b"FIRST", b"SECOND", b"ROOT FILE", b"FIRST DIR", b"SECOND DIR", b"#", b"@"}
    assert paths[b"ROOT FILE"] == Path("data_")
    assert paths[b"FIRST DIR"].parts[1:] == paths[b"SECOND DIR"].parts[1:] == ("nested", "report.bin")
    assert paths[b"FIRST DIR"].parts[0] != paths[b"SECOND DIR"].parts[0]


def test_staged_output_names_remain_readable_by_workspace_tools(tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    dest = tmp_path / "dest"
    (stage / "nested" / "devices.yaml").mkdir(parents=True)
    dest.mkdir()
    (stage / "devices.yaml").write_bytes(b"extracted manifest")
    (stage / "_devices.yaml").write_bytes(b"colliding name")
    (stage / "nested" / "devices.yaml" / "payload").write_bytes(b"nested output")
    saved = sandbox._stage_validated_outputs(stage, dest, max_total_bytes=4096, max_files=10)
    assert len(saved) == 3
    for item in saved:
        assert file_sha256_ro(dest, item["rel_path"]).sha256 == item["sha256"]
    assert {(dest / item["rel_path"]).read_bytes() for item in saved} == {
        b"extracted manifest", b"colliding name", b"nested output",
    }


def test_check_staging_quota_enforces_cumulative_bytes_during_execution(tmp_path: Path) -> None:
    out_stage = tmp_path / "out_stage"
    out_stage.mkdir(mode=0o700)
    (out_stage / "part1.bin").write_bytes(b"A" * 600)
    (out_stage / "part2.bin").write_bytes(b"B" * 600)
    with sandbox._pin_staging_output(out_stage) as stage:
        with pytest.raises(SandboxFailedError, match="exceeded quota of 1024 bytes"):
            sandbox._check_staging_quota(stage, 1024, live=True)
        sandbox._check_staging_quota(stage, 2048, live=False)


def test_staging_quota_deduplicates_hardlinks_but_accounts_for_growth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = tmp_path / "one"
    first.write_bytes(b"X" * 60)
    os.link(first, tmp_path / "two")
    scandir = os.scandir

    @contextmanager
    def grow_between_aliases(fd):
        def snapshots(entries):
            for index, entry in enumerate(entries):
                if index == 1:
                    first.write_bytes(b"Y" * 101)
                yield entry

        with scandir(fd) as entries:
            yield snapshots(entries)

    with sandbox._pin_staging_output(tmp_path) as stage:
        sandbox._check_staging_quota(stage, 100, live=True)
        monkeypatch.setattr(sandbox.os, "scandir", grow_between_aliases)
        with pytest.raises(SandboxFailedError, match="exceeded quota of 100 bytes"):
            sandbox._check_staging_quota(stage, 100, live=True)


@pytest.mark.parametrize("fault", ["directory-open", "scan", "entry-stat", "permission"])
@pytest.mark.parametrize("live", [False, True], ids=["final", "live"])
def test_staging_quota_does_not_ignore_filesystem_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str, live: bool,
) -> None:
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / "data").write_bytes(b"output")
    open_fd, scandir = os.open, os.scandir

    def broken_open(path, flags, *args, dir_fd=None):
        if path == "nested" and dir_fd is not None:
            if fault == "permission":
                raise PermissionError(errno.EACCES, "cannot read directory")
            raise OSError(errno.EIO, "cannot open directory")
        return open_fd(path, flags, *args, dir_fd=dir_fd)

    def broken_stat(**_kwargs):
        raise OSError(errno.EIO, "cannot stat entry")

    @contextmanager
    def broken_scan(fd):
        if fault == "scan":
            raise OSError(errno.EIO, "cannot scan directory")
        with scandir(fd) as entries:
            yield (SimpleNamespace(name=entry.name, stat=broken_stat) for entry in entries)

    with sandbox._pin_staging_output(tmp_path) as stage, monkeypatch.context() as patch:
        if fault in ("directory-open", "permission"):
            patch.setattr(sandbox.os, "open", broken_open)
        else:
            patch.setattr(sandbox.os, "scandir", broken_scan)
        with pytest.raises(SandboxFailedError, match="cannot verify sandbox output quota"):
            sandbox._check_staging_quota(stage, 1024, live=live)


@pytest.mark.parametrize("live", [True, False], ids=["live", "final"])
def test_staging_quota_allows_disappearing_entries_only_during_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, live: bool,
) -> None:
    entry_path = tmp_path / "transient"
    entry_path.write_bytes(b"output")
    scandir = os.scandir

    @contextmanager
    def delete_before_stat(fd):
        with scandir(fd) as entries:
            entry = next(entries)
            entry_path.unlink()
            yield (entry,)

    with sandbox._pin_staging_output(tmp_path) as stage, monkeypatch.context() as patch:
        patch.setattr(sandbox.os, "scandir", delete_before_stat)
        if live:
            sandbox._check_staging_quota(stage, 1024, live=True)
        else:
            with pytest.raises(SandboxFailedError, match="cannot verify sandbox output quota"):
                sandbox._check_staging_quota(stage, 1024, live=False)


def test_final_staging_quota_rejects_changes_to_directory_during_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "payload").write_bytes(b"original")
    scandir = os.scandir

    @contextmanager
    def add_after_scan(fd):
        with scandir(fd) as entries:
            yield entries
        (tmp_path / "late").write_bytes(b"unverified")

    with sandbox._pin_staging_output(tmp_path) as stage, monkeypatch.context() as patch:
        patch.setattr(sandbox.os, "scandir", add_after_scan)
        with pytest.raises(SandboxFailedError, match="changed during final quota check"):
            sandbox._check_staging_quota(stage, 1024, live=False)


@pytest.mark.parametrize("tool", ["python", "binwalk"])
def test_staging_copy_rejects_replaced_output_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tool: str,
) -> None:
    (tmp_path / "image.bin").write_bytes(b"source")
    dest = tmp_path / "dest"
    dest.mkdir()

    def replace_staging(_cmd, *, output_quota, **_kwargs):
        path = output_quota[0].path
        path.rename(path.with_name("original"))
        path.mkdir()
        (path / "output").write_bytes(b"unverified")
        return 0, b"", b"", False, False, 0.01

    monkeypatch.setattr(sandbox.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(sandbox, "_run_bounded_subprocess", replace_staging)
    with pytest.raises(WorkspaceViolation, match="directory changed"):
        if tool == "python":
            sandbox.run_analysis_python(tmp_path, "pass", allow_save_outputs=True)
        else:
            sandbox.run_binwalk_extract_sandboxed(tmp_path / "image.bin", dest)
    assert not any(dest.iterdir()) and not list((tmp_path / "analysis_cache").rglob("output"))


def test_build_ghidra_bwrap_args_isolates_workspace_and_hardware(tmp_path: Path) -> None:
    ghidra_dir = tmp_path / "opt_ghidra"
    ghidra_dir.mkdir()
    ws = tmp_path / "workspace"
    cache = ws / "analysis_cache" / "ghidra"
    cache.mkdir(parents=True, mode=0o700)

    args = sandbox.build_ghidra_bwrap_args(
        "/usr/bin/bwrap",
        ghidra_dir=ghidra_dir,
        ghidra_cache_dir=cache,
        env={"BENCH_GHIDRA_MAX_HEAP": "4096m"},
    )
    assert "--unshare-all" in args
    assert "--unshare-user" in args
    assert "--disable-userns" in args
    assert "--cap-drop" in args and args[args.index("--cap-drop") + 1] == "ALL"
    assert "--clearenv" in args
    assert str(ghidra_dir.resolve()) in args
    assert str(cache.resolve()) in args
    # Must NEVER mount the parent workspace (which holds .audit/, .panel/, devices.yaml) or host /dev/bus
    assert str(ws.resolve()) not in args
    assert "/dev/bus" not in args
    # Home must be a writable tmpfs (not read-only dir) and editable package dir must be mounted RO
    home_idx = args.index("/home/ghidra")
    assert args[home_idx - 1] == "--tmpfs"
    pkg_dir = str(Path(sandbox.__file__).resolve().parent)
    assert pkg_dir in args


@pytest.mark.parametrize("ns_err", [
    b"bwrap: Creating new namespace failed: Permission denied\n",
    b"bwrap: cannot open /proc/sys/user/max_user_namespaces: Read-only file system\n",
    b"bwrap: sysctl user.max_user_namespaces = 1: Permission denied\n",
    b"ordinary diagnostic not from the sandbox launcher",
])
def test_readonly_probe_setup_diagnostics_are_independent_of_preview_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ns_err: bytes,
) -> None:
    bwrap = tmp_path / "bwrap"
    bwrap.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stderr.buffer.write({ns_err!r}); sys.exit(1)\n", encoding="utf-8",
    )
    bwrap.chmod(0o700)
    monkeypatch.setattr(sandbox.shutil, "which", lambda _name: str(bwrap))
    argv = ["/usr/bin/file", "-b", "/in/test-file"]
    if ns_err.startswith(b"bwrap:"):
        with pytest.raises(SandboxUnavailableError, match="namespace initialization failed"):
            sandbox.run_readonly_probe_sandboxed(argv, max_stream_bytes=8)
    else:
        assert sandbox.run_readonly_probe_sandboxed(argv, max_stream_bytes=8) == (1, b"", ns_err[:8])


@pytest.mark.parametrize("phase", ["preflight", "parallel", "cold-success"])
async def test_mcp_header_probe_owns_children_and_checks_bwrap_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str,
) -> None:
    (tmp_path / "image.bin").write_bytes(b"original")
    for binary in ("bwrap", "file", "binwalk"):
        script = tmp_path / binary
        if phase == "cold-success":
            body = "time.sleep(0.1); raise SystemExit(1)" if binary == "bwrap" else "print('fixture description')"
        else:
            body = "time.sleep(5)"
        script.write_text(f"#!{sys.executable}\nimport time\n{body}\n", encoding="utf-8")
        script.chmod(0o700)

    def which(name: str) -> str | None:
        return str(tmp_path / name) if name in ("bwrap", "file", "binwalk") else None

    monkeypatch.setattr(triage.shutil, "which", which)
    monkeypatch.delenv("BENCH_ANALYSIS_SANDBOX_PROBES", raising=False)
    monkeypatch.setattr(triage, "_sandbox_probe_available", False if phase == "parallel" else None)
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    processes: list[tuple[str, subprocess.Popen]] = []
    popen = subprocess.Popen
    expected = 1 if phase == "preflight" else 2

    def record_launch(cmd, **kwargs):
        proc = popen(cmd, **kwargs)
        processes.append((Path(cmd[0]).name, proc))
        if len(processes) >= expected:
            loop.call_soon_threadsafe(started.set)
        return proc

    monkeypatch.setattr(sandbox.subprocess, "Popen", record_launch)
    server = build_server(tmp_path)
    task = asyncio.create_task(server.call_tool("inspect_binary_headers", {"path": "image.bin"}))
    try:
        async with asyncio.timeout(3):
            if phase == "cold-success":
                _, report = await task
                assert report["file_output"] == report["binwalk_output"] == "fixture description"
                assert sorted(name for name, _ in processes) == ["binwalk", "bwrap", "file"]
            else:
                await started.wait()
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
                names = ["bwrap"] if phase == "preflight" else ["binwalk", "file"]
                assert sorted(name for name, _ in processes) == names
                assert all(proc.returncode == -sandbox.signal.SIGKILL for _, proc in processes)
                if phase == "preflight":
                    assert triage._sandbox_probe_available is None
    finally:
        task.cancel()
        for _, proc in processes:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)
        await asyncio.gather(task, return_exceptions=True)


def test_header_probe_cancel_during_hash_does_not_launch_tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "image.bin").write_bytes(b"image")
    cancel = Event()
    read = workspace._read_exact_into

    def cancel_after_read(fh, target, clean_rel):
        read(fh, target, clean_rel)
        cancel.set()

    def unexpected_tools(*_args, **_kwargs):
        pytest.fail("cancelled scan launched external probes")

    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 1)
    monkeypatch.setattr(workspace, "_read_exact_into", cancel_after_read)
    monkeypatch.setattr(triage, "_header_tool_outputs", unexpected_tools)
    with pytest.raises(WorkCancelled):
        triage.inspect_binary_headers(tmp_path, "image.bin", cancel=cancel)


def test_batch_file_magic_uses_sandbox_and_fails_closed_when_strict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bench_analysis_mcp import triage

    unpacked = tmp_path / "unpacked"
    unpacked.mkdir()
    sample = unpacked / "payload.bin"
    sample.write_bytes(b"\x7fELF" + b"\x00" * 16)

    seen_calls: list[tuple[list[str], tuple[Path, ...]]] = []

    def fake_probe(argv: list[str], *, fd: int | None = None, ro_bind_dirs=(), **_kw):
        assert fd is None
        seen_calls.append((argv, tuple(ro_bind_dirs)))
        return 0, b"ELF 32-bit\0", b""

    monkeypatch.setenv("BENCH_ANALYSIS_SANDBOX_PROBES", "1")
    monkeypatch.setattr(triage, "run_readonly_probe_sandboxed", fake_probe)

    res = triage._batch_file_magic("/usr/bin/file", [sample])
    assert res == ["ELF 32-bit"]
    assert len(seen_calls) == 1
    assert seen_calls[0][1] == (unpacked.resolve(),)

    def fail_ns(*_a, **_kw):
        raise SandboxUnavailableError("bwrap unavailable")

    monkeypatch.setattr(triage, "run_readonly_probe_sandboxed", fail_ns)
    with pytest.raises(SandboxUnavailableError, match="bwrap unavailable"):
        triage._batch_file_magic("/usr/bin/file", [sample])
