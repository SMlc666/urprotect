#!/usr/bin/env python3
"""Run one acquired AArch64 sample inside a bounded networkless bubblewrap root.

Only the real-sample matrix runner calls this helper.  The rootfs is mounted
read-only, the sample gets a temporary /tmp, and the helper retains bounded
stdout/stderr without uploading the rootfs or executable.

The process status is intentionally reported through a small JSON protocol.
The helper's 124/125 sentinels are never inferred from the target's exit code:
``helperStatus`` is populated for helper timeout/setup outcomes, while
``targetStatus`` is populated only after the target has crossed the readiness
boundary.  Every record carries this helper's producer identity. Runner
preflight failures are recorded by the matrix runner separately and never use
this helper-result protocol. The matrix runner consumes this record instead of
treating the helper's process exit status as the target status.
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import fcntl
import json
import os
from pathlib import Path
import re
import resource
import secrets
import selectors
import shutil
import signal
import subprocess
import sys
import time

from real_sample_schema import (
    ISOLATION_ENVIRONMENT_STATUS,
    ISOLATION_PRODUCER,
    ISOLATION_PROTOCOL_VERSION,
    ISOLATION_TIMEOUT_STATUS,
    MAX_ISOLATION_MODE_PROBE_BYTES,
    ROOT_MODE_PROBE_DENIALS,
    ROOT_MODE_PROBE_SUCCESS,
)

DEFAULT_LD_LIBRARY_PATH = (
    "/lib:/usr/lib:/lib/aarch64-linux-gnu:/usr/lib/aarch64-linux-gnu:"
    "/usr/lib/aarch64-linux-gnu/blas:/usr/lib/aarch64-linux-gnu/lapack:"
    "/lib/arm-linux-gnueabihf:/usr/lib/arm-linux-gnueabihf"
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rootfs", required=True, type=Path)
    parser.add_argument("--stdout", required=True, type=Path)
    parser.add_argument("--stderr", required=True, type=Path)
    parser.add_argument("--result-json", required=True, type=Path)
    parser.add_argument("--mode", required=True, choices=("root", "auto"))
    parser.add_argument(
        "--require-mode",
        choices=("root",),
        default=None,
        help="refuse automatic fallback to rootless when this stage requires root-mode execution",
    )
    parser.add_argument("--timeout", required=True, type=int)
    parser.add_argument("--memory-bytes", required=True, type=int)
    parser.add_argument("--process-limit", required=True, type=int)
    parser.add_argument("--output-limit", required=True, type=int)
    parser.add_argument("--argv0", default=None)
    parser.add_argument("--dropper", required=True)
    parser.add_argument("--lock", default=None)
    parser.add_argument(
        "--write-bind",
        action="append",
        nargs=2,
        metavar=("HOST_DIR", "CONTAINER_DIR"),
        default=[],
        help="bind one explicit runner-temporary output directory read-write in the isolated root",
    )
    parser.add_argument(
        "--read-bind",
        action="append",
        nargs=2,
        metavar=("HOST_DIR", "CONTAINER_DIR"),
        default=[],
        help="bind one explicit runner-owned input directory read-only under the isolated root's /tmp",
    )
    parser.add_argument(
        "--library-path-dir",
        action="append",
        default=[],
        metavar="CONTAINER_DIR",
        help="prepend one explicitly read-bound directory to the isolated target's library search path",
    )
    parser.add_argument("command", nargs=argparse.REMAINDER)
    return parser.parse_args()


def bounded_preexec(
    timeout_seconds: int,
    memory_bytes: int,
    process_limit: int,
    output_limit: int,
    *,
    set_no_new_privs: bool,
) -> None:
    os.setsid()
    if set_no_new_privs:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(38, 1, 0, 0, 0) != 0:
            error = ctypes.get_errno()
            raise OSError(error, "prctl(PR_SET_NO_NEW_PRIVS) failed")
    resource.setrlimit(resource.RLIMIT_CPU, (timeout_seconds + 1, timeout_seconds + 1))
    resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
    resource.setrlimit(resource.RLIMIT_NPROC, (process_limit, process_limit))
    resource.setrlimit(resource.RLIMIT_FSIZE, (output_limit, output_limit))


def append_output(buffers: dict[str, bytearray], name: str, chunk: bytes, limit: int) -> bool:
    current = buffers[name]
    if len(current) + len(chunk) <= limit:
        current.extend(chunk)
        return False
    remaining = max(0, limit - len(current))
    current.extend(chunk[:remaining])
    current.extend(b"\n[output-limit-exceeded]\n")
    return True


def write_result(
    path: Path,
    *,
    attempted: bool,
    helper_status: int | None,
    target_status: int | None,
    readiness_seen: bool,
    mode_selection: dict[str, object],
    signal_number: int | None = None,
) -> None:
    if helper_status == ISOLATION_TIMEOUT_STATUS:
        outcome = "helper-timeout"
    elif helper_status == ISOLATION_ENVIRONMENT_STATUS:
        outcome = "helper-environment"
    elif target_status is not None:
        outcome = "target-exit"
    else:
        outcome = "helper-protocol"
    record: dict[str, object] = {
        "schemaVersion": ISOLATION_PROTOCOL_VERSION,
        "producer": ISOLATION_PRODUCER,
        "attempted": attempted,
        "helperStatus": helper_status,
        "targetStatus": target_status,
        "readinessSeen": readiness_seen,
        "outcome": outcome,
        "modeSelection": mode_selection,
    }
    if signal_number is not None:
        record["targetSignal"] = signal_number
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def initialize_outputs(arguments: argparse.Namespace) -> None:
    for path in (arguments.stdout, arguments.stderr):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"")
    arguments.result_json.parent.mkdir(parents=True, exist_ok=True)


def finish_without_target(
    arguments: argparse.Namespace,
    message: str,
    *,
    helper_status: int | None = ISOLATION_ENVIRONMENT_STATUS,
    return_status: int | None = None,
    mode_selection: dict[str, object] | None = None,
) -> int:
    print(message, file=sys.stderr)
    write_result(
        arguments.result_json,
        attempted=False,
        helper_status=helper_status,
        target_status=None,
        readiness_seen=False,
        mode_selection=mode_selection or {
            "requestedMode": arguments.mode,
            "mode": None,
            "criterion": "preflight-not-reached",
            "callerEuid": os.geteuid(),
            "credentialPath": None,
            "rootProbe": None,
        },
    )
    return helper_status if return_status is None else return_status


def build_bwrap_command(
    *,
    bwrap: str,
    mode: str,
    rootfs: Path,
    write_bind_arguments: list[str],
    read_bind_arguments: list[str],
    library_path_dirs: list[str],
    dropper_bind: list[str],
    dropper_env: list[str],
    argv0: list[str],
    target_command: list[str],
) -> list[str]:
    command = [bwrap, "--die-with-parent", "--new-session"]
    if mode == "rootless":
        command.append("--unshare-user")
    command.extend([
        "--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
        "--clearenv", "--cap-drop", "ALL",
    ])
    if mode == "root":
        command.extend(["--cap-add", "CAP_SETGID", "--cap-add", "CAP_SETUID"])
    elif mode == "rootless":
        command.extend(["--uid", "65533", "--gid", "65533"])
    else:
        raise ValueError("unsupported isolation mode")
    command.extend([
        "--ro-bind", str(rootfs), "/",
        "--tmpfs", "/tmp",
        *write_bind_arguments,
        *read_bind_arguments,
        *dropper_bind,
        "--proc", "/proc",
        "--dev", "/dev",
        "--chdir", "/tmp",
        "--setenv", "PATH", "/bin:/usr/bin:/sbin:/usr/sbin",
        "--setenv", "HOME", "/tmp",
        "--setenv", "TERM", "xterm",
        "--setenv", "LANG", "C.UTF-8",
        "--setenv", "LC_ALL", "C.UTF-8",
        "--setenv", "LD_LIBRARY_PATH", ":".join([*library_path_dirs, DEFAULT_LD_LIBRARY_PATH]),
        *dropper_env,
        *argv0,
        "--",
        *target_command,
    ])
    return command


def root_probe_record(status: int, stdout: bytes, stderr: bytes) -> dict[str, object]:
    return {
        "status": status,
        "stdoutHex": stdout[:MAX_ISOLATION_MODE_PROBE_BYTES].hex(),
        "stderrHex": stderr[:MAX_ISOLATION_MODE_PROBE_BYTES].hex(),
        "stdoutTruncated": len(stdout) > MAX_ISOLATION_MODE_PROBE_BYTES,
        "stderrTruncated": len(stderr) > MAX_ISOLATION_MODE_PROBE_BYTES,
    }


def select_mode(
    arguments: argparse.Namespace,
    *,
    bwrap: str,
    rootfs: Path,
    dropper: Path,
) -> tuple[dict[str, object], str | None, str | None, str | None]:
    """Keep the real-sample root contract explicit; probe before rootless fallback."""
    caller_euid = os.geteuid()
    sudo = shutil.which("sudo") if caller_euid != 0 else None
    setpriv = shutil.which("setpriv")
    credential_path = "direct-root" if caller_euid == 0 else "sudo-root" if sudo else None
    selection: dict[str, object] = {
        "requestedMode": arguments.mode,
        "mode": None,
        "criterion": "preflight-not-reached",
        "callerEuid": caller_euid,
        "credentialPath": credential_path,
        "rootProbe": None,
    }
    if arguments.mode == "root":
        if caller_euid != 0 and sudo is None:
            selection["criterion"] = "root-mode-requested-without-root-credentials"
            return selection, None, sudo, setpriv
        selection["mode"] = "root"
        selection["criterion"] = "explicit-root-policy"
        return selection, "root", sudo, setpriv

    if caller_euid != 0 and sudo is None:
        selection["criterion"] = "root-mode-unavailable-without-sudo"
        return selection, None, sudo, setpriv

    probe_command = build_bwrap_command(
        bwrap=bwrap,
        mode="root",
        rootfs=rootfs,
        write_bind_arguments=[],
        read_bind_arguments=[],
        library_path_dirs=[],
        dropper_bind=["--dir", "/tmp/urp", "--ro-bind", str(dropper.parent), "/tmp/urp"],
        dropper_env=[
            "--setenv", "URP_ISOLATION_MODE", "root",
            "--setenv", "URP_MODE_PROBE_ONLY", "1",
        ],
        argv0=[],
        target_command=[f"/tmp/urp/{dropper.name}", "--mode-probe"],
    )
    wrapped_probe = ([sudo, "-n"] if sudo else []) + probe_command
    try:
        probe = subprocess.run(
            wrapped_probe,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=min(arguments.timeout, 10),
        )
        status = min(255, probe.returncode) if probe.returncode >= 0 else min(255, 128 - probe.returncode)
        stdout = probe.stdout
        stderr = probe.stderr
    except subprocess.TimeoutExpired as error:
        status = ISOLATION_TIMEOUT_STATUS
        stdout = error.stdout or b""
        stderr = error.stderr or b""
    except OSError as error:
        status = ISOLATION_ENVIRONMENT_STATUS
        stdout = b""
        stderr = f"root mode preflight could not start: {error}\n".encode("utf-8", errors="replace")
    selection["rootProbe"] = root_probe_record(status, stdout, stderr)
    if status == 0 and stdout == b"" and stderr == ROOT_MODE_PROBE_SUCCESS:
        selection["mode"] = "root"
        selection["criterion"] = "root-capability-probe-passed"
        return selection, "root", sudo, setpriv
    if (status, stderr) in ROOT_MODE_PROBE_DENIALS and stdout == b"":
        if caller_euid == 0:
            selection["criterion"] = "root-capability-probe-denied-with-root-caller"
            return selection, None, sudo, setpriv
        if sudo is not None and setpriv is not None:
            selection["mode"] = "rootless"
            selection["criterion"] = "root-capability-probe-denied"
            selection["credentialPath"] = "sudo-setpriv"
            return selection, "rootless", sudo, setpriv
        selection["criterion"] = "root-capability-probe-denied-without-rootless-prerequisites"
        return selection, None, sudo, setpriv
    selection["criterion"] = "root-probe-failed-unclassified"
    return selection, None, sudo, setpriv


def main() -> int:
    arguments = parse_args()
    initialize_outputs(arguments)
    rootfs = arguments.rootfs.resolve()
    if not rootfs.is_dir() or rootfs.is_symlink():
        return finish_without_target(arguments, "environment-unavailable: rootfs is not a regular directory")
    if not arguments.command or arguments.command[0] != "--":
        return finish_without_target(
            arguments,
            "usage: command must be preceded by --",
            helper_status=None,
            return_status=2,
        )
    command = arguments.command[1:]
    if not command or any("\x00" in value for value in command):
        return finish_without_target(
            arguments,
            "usage: isolated command is empty or contains NUL",
            helper_status=None,
            return_status=2,
        )
    bwrap = shutil.which("bwrap")
    if bwrap is None:
        return finish_without_target(arguments, "environment-unavailable: bubblewrap is missing")

    write_bind_arguments: list[str] = []
    tmpfs_write_bind_directories: set[str] = set()
    read_bind_arguments: list[str] = []
    tmpfs_read_bind_directories: set[str] = set()
    container_directory = re.compile(r"^/(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+$")
    for host_value, container_value in arguments.write_bind:
        host_path = Path(host_value)
        try:
            resolved_host = host_path.resolve(strict=True)
        except (OSError, RuntimeError):
            return finish_without_target(arguments, "environment-unavailable: write-bind host directory is unavailable")
        if (
            not host_path.is_absolute()
            or host_path.is_symlink()
            or resolved_host != host_path
            or not resolved_host.is_dir()
            or not container_directory.fullmatch(container_value)
            or any(part in {".", ".."} for part in Path(container_value).parts)
        ):
            return finish_without_target(
                arguments,
                "usage: invalid write-bind host or container directory",
                helper_status=None,
                return_status=2,
            )
        if arguments.dropper is not None and (
            container_value == "/tmp" or container_value == "/tmp/urp" or container_value.startswith("/tmp/urp/")
        ):
            return finish_without_target(
                arguments,
                "usage: write-bind destination conflicts with the isolation dropper",
                helper_status=None,
                return_status=2,
            )
        if container_value.startswith("/tmp/"):
            # /tmp is replaced by a private tmpfs before these mounts are
            # applied. Create destinations there with bubblewrap itself so a
            # rootless caller never needs to mutate a read-only host rootfs.
            relative_parts = Path(container_value).parts[2:]
            current = "/tmp"
            for part in relative_parts:
                current = f"{current}/{part}"
                if current not in tmpfs_write_bind_directories:
                    write_bind_arguments.extend(["--dir", current])
                    tmpfs_write_bind_directories.add(current)
        else:
            relative_parts = Path(container_value).parts[1:]
            current = rootfs
            for part in relative_parts:
                current = current / part
                if current.is_symlink():
                    return finish_without_target(
                        arguments,
                        "usage: invalid write-bind destination type",
                        helper_status=None,
                        return_status=2,
                    )
                if current.exists():
                    if not current.is_dir():
                        return finish_without_target(
                            arguments,
                            "usage: invalid write-bind destination type",
                            helper_status=None,
                            return_status=2,
                        )
                else:
                    try:
                        # The rootfs is mounted read-only before write binds are
                        # applied. Create this mountpoint in the extracted tree.
                        current.mkdir(mode=0o755)
                    except OSError:
                        return finish_without_target(
                            arguments,
                            "environment-unavailable: write-bind mountpoint could not be created in rootfs",
                        )
        write_bind_arguments.extend(["--bind", str(resolved_host), container_value])

    read_bind_destinations: set[str] = set()
    for host_value, container_value in arguments.read_bind:
        host_path = Path(host_value)
        try:
            resolved_host = host_path.resolve(strict=True)
        except (OSError, RuntimeError):
            return finish_without_target(arguments, "environment-unavailable: read-bind host directory is unavailable")
        if (
            not host_path.is_absolute()
            or host_path.is_symlink()
            or resolved_host != host_path
            or not resolved_host.is_dir()
            or not container_directory.fullmatch(container_value)
            or not container_value.startswith("/tmp/")
            or any(part in {".", ".."} for part in Path(container_value).parts)
        ):
            return finish_without_target(
                arguments,
                "usage: read-bind requires a regular host directory and a contained /tmp destination",
                helper_status=None,
                return_status=2,
            )
        if (
            container_value == "/tmp/urp"
            or container_value.startswith("/tmp/urp/")
            or container_value in read_bind_destinations
        ):
            return finish_without_target(
                arguments,
                "usage: read-bind destination conflicts with another isolation mount",
                helper_status=None,
                return_status=2,
            )
        relative_parts = Path(container_value).parts[2:]
        current = "/tmp"
        for part in relative_parts:
            current = f"{current}/{part}"
            if current not in tmpfs_read_bind_directories:
                read_bind_arguments.extend(["--dir", current])
                tmpfs_read_bind_directories.add(current)
        read_bind_arguments.extend(["--ro-bind", str(resolved_host), container_value])
        read_bind_destinations.add(container_value)

    library_path_dirs: list[str] = []
    for container_value in arguments.library_path_dir:
        if (
            not container_directory.fullmatch(container_value)
            or not container_value.startswith("/tmp/")
            or any(part in {".", ".."} for part in Path(container_value).parts)
            or container_value not in read_bind_destinations
        ):
            return finish_without_target(
                arguments,
                "usage: library-path directory must name an explicit read-bind destination",
                helper_status=None,
                return_status=2,
            )
        if container_value not in library_path_dirs:
            library_path_dirs.append(container_value)

    lock_file = None
    if arguments.lock is not None:
        try:
            lock_file = open(arguments.lock, "a+")
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        except OSError as error:
            if lock_file is not None:
                lock_file.close()
            return finish_without_target(arguments, f"environment-unavailable: could not lock isolation: {error}")

    # Mount the archive-derived root as '/', not the checkout or the host's
    # writable filesystem.  /tmp is the only writable target mount.
    argv0 = ["--argv0", arguments.argv0] if arguments.argv0 is not None else []
    dropper_bind: list[str] = []
    dropper_env: list[str] = []
    target_command = command
    if arguments.dropper is not None:
        dropper = Path(arguments.dropper).resolve()
        if not dropper.is_file() or dropper.is_symlink():
            if lock_file is not None:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
                lock_file.close()
            return finish_without_target(arguments, "environment-unavailable: isolation dropper is missing")
    else:
        dropper = Path("/nonexistent")

    mode_selection, selected_mode, sudo, setpriv = select_mode(
        arguments,
        bwrap=bwrap,
        rootfs=rootfs,
        dropper=dropper,
    )
    if selected_mode is None:
        if lock_file is not None:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            lock_file.close()
        return finish_without_target(
            arguments,
            f"environment-unavailable: isolation mode selection failed ({mode_selection['criterion']})",
            mode_selection=mode_selection,
        )

    if arguments.require_mode is not None and selected_mode != arguments.require_mode:
        if lock_file is not None:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            lock_file.close()
        return finish_without_target(
            arguments,
            f"environment-unavailable: required {arguments.require_mode} isolation mode is unavailable "
            f"(automatic selection chose {selected_mode})",
            mode_selection=mode_selection,
        )

    if selected_mode == "rootless" and (sudo is None or setpriv is None):
        if lock_file is not None:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            lock_file.close()
        mode_selection["mode"] = None
        mode_selection["criterion"] = "root-capability-probe-denied-without-rootless-prerequisites"
        return finish_without_target(
            arguments,
            "environment-unavailable: rootless isolation requires sudo and setpriv",
            mode_selection=mode_selection,
        )

    if selected_mode == "rootless" and (os.geteuid() == 0 or os.getuid() == 0):
        if lock_file is not None:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            lock_file.close()
        mode_selection["mode"] = None
        mode_selection["criterion"] = "root-capability-probe-denied-with-root-caller"
        return finish_without_target(
            arguments,
            "environment-unavailable: rootless isolation requires a non-root caller",
            mode_selection=mode_selection,
        )

    if selected_mode == "rootless" and setpriv is None:
        if lock_file is not None:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            lock_file.close()
        mode_selection["mode"] = None
        mode_selection["criterion"] = "root-capability-probe-denied-without-rootless-prerequisites"
        return finish_without_target(
            arguments,
            "environment-unavailable: setpriv is required for rootless isolation",
            mode_selection=mode_selection,
        )

    dropper_env = ["--setenv", "URP_ISOLATION_MODE", selected_mode]
    if selected_mode == "rootless":
        dropper_env.extend([
            "--setenv", "URP_EXPECTED_PARENT_UID", str(os.getuid()),
            "--setenv", "URP_EXPECTED_PARENT_GID", str(os.getgid()),
        ])
    argv0 = ["--argv0", arguments.argv0] if arguments.argv0 is not None else []
    target_command = command
    if arguments.dropper is not None:
        dropper_bind = ["--dir", "/tmp/urp", "--ro-bind", str(dropper.parent), "/tmp/urp"]
        dropper_env.extend(["--setenv", "URP_ARGV0", arguments.argv0 or command[0]])
        argv0 = []
        target_command = [f"/tmp/urp/{dropper.name}", *command]
    ready_expected = True
    ready_token = secrets.token_hex(32) if ready_expected else None
    ready_marker = (
        f"__URP_ISOLATION_READY__:{ready_token}__".encode("ascii")
        if ready_token is not None
        else None
    )
    if ready_token is not None:
        dropper_env.extend(["--setenv", "URP_READY_TOKEN", ready_token])
    bwrap_command = build_bwrap_command(
        bwrap=bwrap,
        mode=selected_mode,
        rootfs=rootfs,
        write_bind_arguments=write_bind_arguments,
        read_bind_arguments=read_bind_arguments,
        library_path_dirs=library_path_dirs,
        dropper_bind=dropper_bind,
        dropper_env=dropper_env,
        argv0=argv0,
        target_command=target_command,
    )
    if selected_mode == "rootless":
        assert sudo is not None and setpriv is not None
        wrapped = [
            sudo, "-n", setpriv,
            "--reuid", str(os.getuid()),
            "--regid", str(os.getgid()),
            "--clear-groups",
            "--no-new-privs",
            "--",
            *bwrap_command,
        ]
    else:
        wrapped = ([sudo, "-n"] if sudo else []) + bwrap_command

    def child_preexec() -> None:
        bounded_preexec(
            arguments.timeout,
            arguments.memory_bytes,
            arguments.process_limit,
            arguments.output_limit,
            set_no_new_privs=selected_mode == "root" and sudo is None,
        )

    try:
        process = subprocess.Popen(
            wrapped,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            preexec_fn=child_preexec,
        )
    except (OSError, ValueError) as error:
        if lock_file is not None:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            lock_file.close()
        return finish_without_target(
            arguments,
            f"environment-unavailable: could not start bubblewrap: {error}",
            mode_selection=mode_selection,
        )

    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    selector = selectors.DefaultSelector()
    assert process.stdout is not None and process.stderr is not None
    selector.register(process.stdout, selectors.EVENT_READ, "stdout")
    selector.register(process.stderr, selectors.EVENT_READ, "stderr")
    output_limited = False
    timed_out = False
    deadline = time.monotonic() + arguments.timeout

    def kill_process_group() -> None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def consume(key: selectors.SelectorKey) -> None:
        nonlocal output_limited
        try:
            chunk = os.read(key.fd, 64 * 1024)
        except OSError as error:
            if error.errno in {errno.EIO, errno.EBADF}:
                chunk = b""
            else:
                raise
        if not chunk:
            selector.unregister(key.fileobj)
            return
        if append_output(buffers, key.data, chunk, arguments.output_limit):
            output_limited = True
            kill_process_group()

    # Supervise the process itself, not just its stdout/stderr descriptors. A
    # target can close both streams and remain alive, so selector exhaustion is
    # never a completion condition.
    while process.poll() is None:
        remaining = max(0.0, deadline - time.monotonic())
        if remaining <= 0:
            timed_out = True
            kill_process_group()
            break
        if selector.get_map():
            events = selector.select(timeout=min(remaining, 0.25))
            for key, _ in events:
                consume(key)
                if output_limited:
                    break
        else:
            time.sleep(min(remaining, 0.05))
        if output_limited:
            break

    return_code = process.wait()
    # Drain bytes already available after the child exited, but do not wait for
    # a detached descendant that inherited a pipe descriptor.
    for key, _ in selector.select(timeout=0):
        consume(key)
    selector.close()
    process.stdout.close()
    process.stderr.close()

    captured_stderr = bytes(buffers["stderr"])
    ready_seen = ready_marker is not None and ready_marker in captured_stderr
    if ready_marker is not None:
        captured_stderr = captured_stderr.replace(ready_marker, b"")
    # The dropper emits a per-run marker only after bubblewrap has completed
    # setup. Without that boundary, a target can print bwrap-like diagnostics
    # and be misclassified as a pre-launch environment failure.
    setup_failed = not timed_out and not output_limited and not ready_seen

    arguments.stdout.write_bytes(bytes(buffers["stdout"]))
    arguments.stderr.write_bytes(captured_stderr)
    if lock_file is not None:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        lock_file.close()

    if timed_out or output_limited:
        attempted = ready_seen if ready_expected else True
        write_result(
            arguments.result_json,
            attempted=attempted,
            helper_status=ISOLATION_TIMEOUT_STATUS,
            target_status=None,
            readiness_seen=ready_seen,
            mode_selection=mode_selection,
        )
        return ISOLATION_TIMEOUT_STATUS
    if setup_failed:
        print("environment-unavailable: bubblewrap setup or namespace creation failed", file=sys.stderr)
        write_result(
            arguments.result_json,
            attempted=False,
            helper_status=ISOLATION_ENVIRONMENT_STATUS,
            target_status=None,
            readiness_seen=False,
            mode_selection=mode_selection,
        )
        return ISOLATION_ENVIRONMENT_STATUS

    attempted = ready_seen if ready_expected else True
    if return_code >= 0:
        target_status: int | None = return_code
        signal_number = None
    else:
        signal_number = -return_code
        target_status = min(255, 128 + signal_number)
    write_result(
        arguments.result_json,
        attempted=attempted,
        helper_status=None,
        target_status=target_status,
        readiness_seen=ready_seen,
        mode_selection=mode_selection,
        signal_number=signal_number,
    )
    # Preserve the target's normal exit status for callers that still inspect
    # the process result.  The JSON protocol is authoritative when 124/125
    # collide with helper sentinels.
    return target_status if target_status is not None else 128 + (signal_number or 0)


if __name__ == "__main__":
    raise SystemExit(main())
