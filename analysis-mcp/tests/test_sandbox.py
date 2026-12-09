from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

from bench_analysis_mcp import sandbox
from bench_analysis_mcp.errors import (
    SandboxFailedError,
    SandboxTimeoutError,
    SandboxUnavailableError,
    ToolInputError,
    WorkspaceViolation,
)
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

    def fail_second(fh, stat, path, destination):
        if path == "second.bin":
            assert not [entry for entry in artifacts.iterdir() if not entry.name.startswith(".")]
            destination.write(b"partial")
            raise OSError("disk write interrupted")
        return hash_file(fh, stat, path, destination)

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

    def change_during_copy(fh, stat, path, destination):
        if path == changing.name:
            with changing.open("ab") as writer:
                writer.write(b"extended")
        return hash_file(fh, stat, path, destination)

    monkeypatch.setattr(sandbox, "_hash_open_file", change_during_copy)
    with pytest.raises(WorkspaceViolation, match="unstable.bin.*changed while being read"):
        sandbox._publish_script_outputs(tmp_path, stage)
    assert not any((tmp_path / "analysis_cache" / "scripts").iterdir())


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
    code = "import os, time\nif os.fork() == 0:\n    time.sleep(3)\n"
    with pytest.raises(SandboxTimeoutError):
        sandbox._run_bounded_subprocess([sys.executable, "-c", code], stdin_bytes=None, timeout_sec=0.5)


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
    with pytest.raises(SandboxFailedError, match="exceeded quota of 1024 bytes"):
        sandbox._check_staging_quota(out_stage, 1024)
    sandbox._check_staging_quota(out_stage, 2048)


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


def test_run_readonly_probe_sandboxed_fails_closed_on_ns_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = tmp_path / "probe.bin"
    f.write_bytes(b"ELF_TEST")
    monkeypatch.setattr(sandbox.shutil, "which", lambda _name: "/usr/bin/bwrap")
    ns_err = b"bwrap: Creating new namespace failed: Permission denied\n"
    monkeypatch.setattr(
        sandbox,
        "_run_bounded_subprocess",
        lambda *args, **kwargs: (1, b"", ns_err, False, False, 0.01),
    )
    fd = os.open(f, os.O_RDONLY)
    try:
        with pytest.raises(SandboxUnavailableError, match="namespace initialization failed"):
            sandbox.run_readonly_probe_sandboxed(["/usr/bin/file", "-b", f"/proc/self/fd/{fd}"], fd=fd)
    finally:
        os.close(fd)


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
