#!/usr/bin/env python3
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts/run-isolated-real-sample.py"


class IsolatedRealSampleTests(unittest.TestCase):
    def compile_dropper(self, directory: Path) -> Path:
        compiler = shutil.which("cc")
        if compiler is None:
            self.skipTest("a C compiler is required for the isolation dropper contract")
        executable = directory / "dropper"
        compiled = subprocess.run(
            [
                compiler,
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wshadow",
                "-Wconversion",
                str(ROOT / "scripts/isolation-dropper.c"),
                "-o",
                str(executable),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
        return executable

    def run_helper(
        self,
        bwrap_body: str,
        command: list[str],
        timeout: int = 1,
        *,
        dropper: bool = False,
        write_bind: tuple[Path, str] | None = None,
        read_bind: tuple[Path, str] | None = None,
        library_path_dir: str | None = None,
        preserve_root_identity: bool = False,
        mode: str = "auto",
        require_mode: str | None = None,
        root_probe_result: str = "denied",
    ) -> tuple[subprocess.CompletedProcess[str], float]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            root.chmod(0o777)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            bwrap = fake_bin / "bwrap"
            bwrap_arguments = root / "bwrap.arguments"
            bwrap.write_text(
                "#!/bin/sh\n"
                "printf '%s\\0' \"$@\" > \"$FAKE_BWRAP_ARGUMENTS\"\n"
                "case \" $* \" in *\" --setenv URP_MODE_PROBE_ONLY 1 \"*)\n"
                "  printf '%s\\0' \"$@\" > \"$FAKE_ROOT_PROBE_ARGUMENTS\"\n"
                "  case \"$FAKE_ROOT_PROBE_RESULT\" in\n"
                "    passed) printf '%s' '__URP_ROOT_MODE_PROBE_OK__' >&2; exit 0 ;;\n"
                "    denied) printf '%s\\n' 'dropper: setgid: Operation not permitted' >&2; exit 125 ;;\n"
                "    unexpected) printf '%s\\n' 'test: unexpected root probe failure' >&2; exit 42 ;;\n"
                "  esac\n"
                "esac\n"
                + bwrap_body + "\n",
                encoding="utf-8",
            )
            bwrap.chmod(0o755)
            sudo_arguments = root / "sudo.arguments"
            sudo = fake_bin / "sudo"
            sudo.write_text(
                "#!/bin/sh\n"
                "printf '%s\\0' \"$@\" > \"$FAKE_SUDO_ARGUMENTS\"\n"
                "[ \"$1\" = -n ] || exit 97\n"
                "shift\n"
                "exec \"$@\"\n",
                encoding="utf-8",
            )
            sudo.chmod(0o755)
            setpriv_arguments = root / "setpriv.arguments"
            setpriv = fake_bin / "setpriv"
            setpriv.write_text(
                "#!/bin/sh\n"
                "printf '%s\\0' \"$@\" > \"$FAKE_SETPRIV_ARGUMENTS\"\n"
                "while [ \"$#\" -gt 0 ] && [ \"$1\" != -- ]; do shift; done\n"
                "[ \"$#\" -gt 0 ] || exit 98\n"
                "shift\n"
                "exec \"$@\"\n",
                encoding="utf-8",
            )
            setpriv.chmod(0o755)
            rootfs = root / "rootfs"
            rootfs.mkdir()
            self.rootfs = rootfs
            stdout = root / "stdout"
            stderr = root / "stderr"
            result_json = root / "result.json"
            dropper_path = root / "dropper"
            if dropper:
                dropper_path.write_text(
                    "#!/bin/sh\n"
                    "token=\"$URP_READY_TOKEN\"\n"
                    "printf '__URP_ISOLATION_READY__:%s__' \"$token\" >&2\n"
                    "unset URP_READY_TOKEN\n"
                    "exec \"$@\"\n",
                    encoding="utf-8",
                )
                dropper_path.chmod(0o755)
            environment = os.environ.copy()
            environment["PATH"] = f"{fake_bin}:{environment.get('PATH', '')}"
            environment["FAKE_ROOTFS_PATH"] = str(rootfs)
            environment["FAKE_BWRAP_ARGUMENTS"] = str(bwrap_arguments)
            root_probe_arguments = root / "root-probe.arguments"
            environment["FAKE_ROOT_PROBE_ARGUMENTS"] = str(root_probe_arguments)
            environment["FAKE_ROOT_PROBE_RESULT"] = root_probe_result
            environment["FAKE_SUDO_ARGUMENTS"] = str(sudo_arguments)
            environment["FAKE_SETPRIV_ARGUMENTS"] = str(setpriv_arguments)
            started = time.monotonic()
            helper_command = ["python3", str(HELPER)]
            if os.geteuid() == 0 and not preserve_root_identity:
                force_unprivileged = root / "force-unprivileged.py"
                force_unprivileged.write_text(
                    "import os, runpy, sys\n"
                    f"sys.path.insert(0, {str(HELPER.parent)!r})\n"
                    "os.geteuid = lambda: 1000\n"
                    "os.getuid = lambda: 1000\n"
                    "os.getgid = lambda: 1000\n"
                    f"runpy.run_path({str(HELPER)!r}, run_name='__main__')\n",
                    encoding="utf-8",
                )
                force_unprivileged.chmod(0o755)
                helper_command = ["python3", str(force_unprivileged)]

            completed = subprocess.run(
                [
                    *helper_command,
                    "--rootfs",
                    str(rootfs),
                    "--stdout",
                    str(stdout),
                    "--stderr",
                    str(stderr),
                    "--result-json",
                    str(result_json),
                    "--mode",
                    mode,
                    *( ["--require-mode", require_mode] if require_mode else [] ),
                    "--timeout",
                    str(timeout),
                    "--memory-bytes",
                    str(256 * 1024 * 1024),
                    "--process-limit",
                    "32",
                    "--output-limit",
                    str(1024 * 1024),
                    *( ["--write-bind", str(write_bind[0]), write_bind[1]] if write_bind else [] ),
                    *( ["--read-bind", str(read_bind[0]), read_bind[1]] if read_bind else [] ),
                    *( ["--library-path-dir", library_path_dir] if library_path_dir else [] ),
                    *( ["--dropper", str(dropper_path)] if dropper else [] ),
                    "--",
                    *command,
                ],
                cwd=ROOT,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
            )
            elapsed = time.monotonic() - started
            self.captured_stdout = stdout.read_bytes() if stdout.exists() else b""
            self.captured_stderr = stderr.read_bytes() if stderr.exists() else b""
            self.helper_result = (
                json.loads(result_json.read_text(encoding="utf-8"))
                if result_json.exists()
                else None
            )
            self.bwrap_arguments = (
                bwrap_arguments.read_bytes().decode("utf-8").split("\0")[:-1]
                if bwrap_arguments.exists()
                else []
            )
            self.root_probe_arguments = (
                root_probe_arguments.read_bytes().decode("utf-8").split("\0")[:-1]
                if root_probe_arguments.exists()
                else []
            )
            self.sudo_arguments = (
                sudo_arguments.read_bytes().decode("utf-8").split("\0")[:-1]
                if sudo_arguments.exists()
                else []
            )
            self.setpriv_arguments = (
                setpriv_arguments.read_bytes().decode("utf-8").split("\0")[:-1]
                if setpriv_arguments.exists()
                else []
            )
            return completed, elapsed

    def test_real_sample_root_mode_preserves_the_pre_round_eight_invocation(self) -> None:
        result, _ = self.run_helper(
            'source=""; while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do '
            'if [ "$1" = "--ro-bind" ]; then source="$2"; shift 3; '
            'elif [ "$1" = "--setenv" ]; then export "$2=$3"; shift 3; else shift; fi; done; '
            'shift; if [ "$1" = "/tmp/urp/dropper" ]; then shift; exec "$source/dropper" "$@"; fi; '
            'exec "$@"',
            ["/bin/sh", "-c", "exit 7"],
            dropper=True,
            mode="root",
            preserve_root_identity=True,
        )
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertEqual(self.helper_result["modeSelection"]["mode"], "root")
        self.assertEqual(self.helper_result["modeSelection"]["criterion"], "explicit-root-policy")
        self.assertEqual(self.root_probe_arguments, [])
        self.assertNotIn("--unshare-user", self.bwrap_arguments)
        self.assertNotIn("--uid", self.bwrap_arguments)
        self.assertNotIn("--gid", self.bwrap_arguments)
        self.assertIn("--cap-drop", self.bwrap_arguments)
        self.assertEqual(self.bwrap_arguments[self.bwrap_arguments.index("--cap-drop") + 1], "ALL")
        self.assertEqual(
            [self.bwrap_arguments[i + 1] for i, value in enumerate(self.bwrap_arguments[:-1]) if value == "--cap-add"],
            ["CAP_SETGID", "CAP_SETUID"],
        )
        self.assertEqual(self.setpriv_arguments, [])
        self.assertTrue(self.helper_result["attempted"])

    def test_auto_uses_rootless_shape_only_after_recorded_root_capability_denial(self) -> None:
        result, _ = self.run_helper(
            'source=""; while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do '
            'if [ "$1" = "--ro-bind" ]; then source="$2"; shift 3; '
            'elif [ "$1" = "--setenv" ]; then export "$2=$3"; shift 3; else shift; fi; done; '
            'shift; if [ "$1" = "/tmp/urp/dropper" ]; then shift; exec "$source/dropper" "$@"; fi; '
            'exec "$@"',
            ["/bin/sh", "-c", "exit 0"],
            dropper=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        selection = self.helper_result["modeSelection"]
        self.assertEqual(selection["mode"], "rootless")
        self.assertEqual(selection["criterion"], "root-capability-probe-denied")
        self.assertEqual(selection["rootProbe"]["status"], 125)
        self.assertEqual(
            bytes.fromhex(selection["rootProbe"]["stderrHex"]),
            b"dropper: setgid: Operation not permitted\n",
        )
        self.assertNotIn("--unshare-user", self.root_probe_arguments)
        self.assertIn("--cap-add", self.root_probe_arguments)
        self.assertIn("--unshare-user", self.bwrap_arguments)
        self.assertEqual(self.bwrap_arguments[self.bwrap_arguments.index("--uid") + 1], "65533")
        self.assertEqual(self.bwrap_arguments[self.bwrap_arguments.index("--gid") + 1], "65533")
        self.assertNotIn("--cap-add", self.bwrap_arguments)
        self.assertIn("--clear-groups", self.setpriv_arguments)

    def test_auto_keeps_root_shape_when_the_recorded_capability_probe_passes(self) -> None:
        result, _ = self.run_helper(
            'source=""; while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do '
            'if [ "$1" = "--ro-bind" ]; then source="$2"; shift 3; '
            'elif [ "$1" = "--setenv" ]; then export "$2=$3"; shift 3; else shift; fi; done; '
            'shift; if [ "$1" = "/tmp/urp/dropper" ]; then shift; exec "$source/dropper" "$@"; fi; '
            'exec "$@"',
            ["/bin/sh", "-c", "exit 0"],
            dropper=True,
            root_probe_result="passed",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        selection = self.helper_result["modeSelection"]
        self.assertEqual(selection["mode"], "root")
        self.assertEqual(selection["criterion"], "root-capability-probe-passed")
        self.assertEqual(selection["rootProbe"]["status"], 0)
        self.assertNotIn("--unshare-user", self.bwrap_arguments)
        self.assertNotIn("--uid", self.bwrap_arguments)
        self.assertNotIn("--gid", self.bwrap_arguments)
        self.assertEqual(self.setpriv_arguments, [])
        self.assertEqual(self.bwrap_arguments[self.bwrap_arguments.index("--cap-drop") + 1], "ALL")
        self.assertEqual(
            [self.bwrap_arguments[i + 1] for i, value in enumerate(self.bwrap_arguments[:-1]) if value == "--cap-add"],
            ["CAP_SETGID", "CAP_SETUID"],
        )

    def test_required_root_mode_runs_root_probe_result_without_rootless_shape(self) -> None:
        result, _ = self.run_helper(
            'source=""; while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do '
            'if [ "$1" = "--ro-bind" ]; then source="$2"; shift 3; '
            'elif [ "$1" = "--setenv" ]; then export "$2=$3"; shift 3; else shift; fi; done; '
            'shift; if [ "$1" = "/tmp/urp/dropper" ]; then shift; exec "$source/dropper" "$@"; fi; '
            'exec "$@"',
            ["/bin/sh", "-c", "exit 0"],
            dropper=True,
            require_mode="root",
            root_probe_result="passed",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        selection = self.helper_result["modeSelection"]
        self.assertEqual(selection["requestedMode"], "auto")
        self.assertEqual(selection["mode"], "root")
        self.assertEqual(selection["criterion"], "root-capability-probe-passed")
        self.assertEqual(selection["rootProbe"]["status"], 0)
        self.assertTrue(self.helper_result["attempted"])
        self.assertNotIn("--unshare-user", self.bwrap_arguments)
        self.assertEqual(self.setpriv_arguments, [])

    def test_required_root_mode_stops_before_rootless_fallback(self) -> None:
        result, _ = self.run_helper(
            'exit 99',
            ["/bin/true"],
            dropper=True,
            require_mode="root",
            root_probe_result="denied",
        )
        self.assertEqual(result.returncode, 125)
        selection = self.helper_result["modeSelection"]
        self.assertEqual(selection["mode"], "rootless")
        self.assertEqual(selection["criterion"], "root-capability-probe-denied")
        self.assertFalse(self.helper_result["attempted"])
        self.assertFalse(self.helper_result["readinessSeen"])
        self.assertIsNone(self.helper_result["targetStatus"])
        self.assertEqual(self.bwrap_arguments, self.root_probe_arguments)
        self.assertEqual(self.setpriv_arguments, [])
        self.assertIn("required root isolation mode", result.stderr)

    def test_auto_does_not_fallback_on_unclassified_root_probe_failure(self) -> None:
        result, _ = self.run_helper(
            'exit 99',
            ["/bin/true"],
            dropper=True,
            root_probe_result="unexpected",
        )
        self.assertEqual(result.returncode, 125)
        self.assertEqual(self.helper_result["modeSelection"]["mode"], None)
        self.assertEqual(self.helper_result["modeSelection"]["criterion"], "root-probe-failed-unclassified")
        self.assertEqual(self.bwrap_arguments, self.root_probe_arguments)
        self.assertFalse(self.helper_result["attempted"])

    @unittest.skipUnless(os.geteuid() == 0, "root caller probe policy requires a root-run test environment")
    def test_auto_does_not_select_rootless_for_a_root_caller(self) -> None:
        result, _ = self.run_helper(
            "exit 99",
            ["/bin/true"],
            dropper=True,
            preserve_root_identity=True,
        )
        selection = self.helper_result["modeSelection"]
        self.assertEqual(result.returncode, 125)
        self.assertIsNone(selection["mode"])
        self.assertEqual(selection["criterion"], "root-capability-probe-denied-with-root-caller")
        self.assertEqual(self.bwrap_arguments, self.root_probe_arguments)
        self.assertEqual(self.setpriv_arguments, [])

    def test_compiled_dropper_rejects_a_caller_without_the_sandbox_identity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="isolation-dropper-identity-") as directory:
            executable = self.compile_dropper(Path(directory))
            environment = os.environ.copy()
            environment.update({
                "URP_ISOLATION_MODE": "rootless",
                "URP_EXPECTED_PARENT_UID": "1000",
                "URP_EXPECTED_PARENT_GID": "1000",
                "URP_READY_TOKEN": "a" * 64,
            })
            result = subprocess.run(
                [str(executable), "/bin/true"],
                check=False,
                capture_output=True,
                text=True,
                env=environment,
            )
        self.assertEqual(result.returncode, 125)
        self.assertIn("did not apply the requested sandbox uid/gid", result.stderr)
        self.assertNotIn("__URP_ISOLATION_READY__", result.stderr)

    @unittest.skipUnless(os.geteuid() == 0, "root credential transition requires a root-run test environment")
    def test_compiled_dropper_root_mode_keeps_the_host_uid_gid_drop(self) -> None:
        with tempfile.TemporaryDirectory(prefix="isolation-dropper-root-mode-") as directory:
            executable = self.compile_dropper(Path(directory))
            environment = os.environ.copy()
            environment.update({
                "URP_ISOLATION_MODE": "root",
                "URP_EXPECTED_PARENT_UID": "internal-uid",
                "URP_EXPECTED_PARENT_GID": "internal-gid",
                "URP_READY_TOKEN": "a" * 64,
            })
            result = subprocess.run(
                [
                    str(executable),
                    "/bin/sh",
                    "-c",
                    'id -u; id -g; printf "%s\\n" "${URP_ISOLATION_MODE-unset}" "${URP_EXPECTED_PARENT_UID-unset}" "${URP_EXPECTED_PARENT_GID-unset}" "${URP_READY_TOKEN-unset}"',
                ],
                check=False,
                capture_output=True,
                text=True,
                env=environment,
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "65534\n65534\nunset\nunset\nunset\nunset\n")
        self.assertIn("__URP_ISOLATION_READY__", result.stderr)

    @unittest.skipUnless(os.geteuid() == 0, "credential transitions are exercised only in root-run test environments")
    def test_compiled_dropper_requires_supplementary_groups_to_be_cleared(self) -> None:
        setpriv = shutil.which("setpriv")
        if setpriv is None:
            self.skipTest("setpriv is required for the isolation credential contract")
        with tempfile.TemporaryDirectory(prefix="isolation-dropper-groups-") as directory:
            executable = self.compile_dropper(Path(directory))
            environment = os.environ.copy()
            environment.update({
                "URP_ISOLATION_MODE": "rootless",
                "URP_EXPECTED_PARENT_UID": "1000",
                "URP_EXPECTED_PARENT_GID": "1000",
                "URP_READY_TOKEN": "a" * 64,
            })
            ungrouped = subprocess.run(
                [
                    setpriv,
                    "--reuid", "65533",
                    "--regid", "65533",
                    "--clear-groups",
                    "--no-new-privs",
                    "--",
                    str(executable),
                    "/bin/true",
                ],
                check=False,
                capture_output=True,
                text=True,
                env=environment,
            )
            self.assertEqual(ungrouped.returncode, 0, ungrouped.stdout + ungrouped.stderr)
            self.assertIn("__URP_ISOLATION_READY__", ungrouped.stderr)
            grouped = subprocess.run(
                [
                    setpriv,
                    "--reuid", "65533",
                    "--regid", "65533",
                    "--groups", "65534",
                    "--no-new-privs",
                    "--",
                    str(executable),
                    "/bin/true",
                ],
                check=False,
                capture_output=True,
                text=True,
                env=environment,
            )
        self.assertEqual(grouped.returncode, 125)
        self.assertIn("supplementary groups were not cleared", grouped.stderr)
        self.assertNotIn("__URP_ISOLATION_READY__", grouped.stderr)

    def test_timeout_is_enforced_after_target_closes_both_streams(self) -> None:
        result, elapsed = self.run_helper(
            'source=""; '
            'while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do '
            'if [ "$1" = "--ro-bind" ]; then source="$2"; shift 3; '
            'elif [ "$1" = "--setenv" ]; then export "$2=$3"; shift 3; '
            'else shift; fi; done; '
            'shift; '
            'if [ "$1" = "/tmp/urp/dropper" ]; then shift; exec "$source/dropper" "$@"; fi; '
            'exec "$@"',
            ["/bin/sh", "-c", "exec 1>&-; exec 2>&-; exec sleep 3"],
            dropper=True,
        )
        self.assertEqual(result.returncode, 124, result.stderr)
        self.assertLess(elapsed, 2.5)
        self.assertEqual(
            self.helper_result,
            {
                "attempted": True,
                "helperStatus": 124,
                "outcome": "helper-timeout",
                "producer": "run-isolated-real-sample.py",
                "readinessSeen": True,
                "modeSelection": self.helper_result["modeSelection"],
                "schemaVersion": 2,
                "targetStatus": None,
            },
        )
        self.assertEqual(self.captured_stdout, b"")
        self.assertEqual(self.captured_stderr, b"")

    def test_target_exit_status_is_preserved(self) -> None:
        result, _ = self.run_helper(
            'source=""; '
            'while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do '
            'if [ "$1" = "--ro-bind" ]; then source="$2"; shift 3; '
            'elif [ "$1" = "--setenv" ]; then export "$2=$3"; shift 3; '
            'else shift; fi; done; '
            'shift; '
            'if [ "$1" = "/tmp/urp/dropper" ]; then shift; exec "$source/dropper" "$@"; fi; '
            'exec "$@"',
            ["/bin/sh", "-c", "exit 7"],
            dropper=True,
        )
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertTrue(self.helper_result["attempted"])
        self.assertIsNone(self.helper_result["helperStatus"])
        self.assertEqual(self.helper_result["targetStatus"], 7)

    def test_readiness_dropper_is_required_before_target_output_can_be_classified(self) -> None:
        result, _ = self.run_helper(
            'set -- "$@"; while [ "$1" != "--" ]; do shift; done; shift; exec "$@"',
            ["/bin/sh", "-c", "printf 'bwrap: setup failed\\n' >&2; exit 125"],
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("required: --dropper", result.stderr)
        self.assertIsNone(self.helper_result)

    def test_target_setup_marker_after_readiness_remains_a_target_exit(self) -> None:
        result, _ = self.run_helper(
            'source=""; '
            'while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do '
            'if [ "$1" = "--ro-bind" ]; then source="$2"; shift 3; '
            'elif [ "$1" = "--setenv" ]; then export "$2=$3"; shift 3; '
            'else shift; fi; done; '
            'shift; '
            'if [ "$1" = "/tmp/urp/dropper" ]; then shift; exec "$source/dropper" "$@"; fi; '
            'exec "$@"',
            ["/bin/sh", "-c", "printf 'bwrap: setup failed\\n' >&2; exit 7"],
            dropper=True,
        )
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertTrue(self.helper_result["attempted"])
        self.assertEqual(self.helper_result["outcome"], "target-exit")
        self.assertEqual(self.helper_result["targetStatus"], 7)
        self.assertIn(b"bwrap: setup failed\n", self.captured_stderr)

    def test_helper_clears_groups_before_rootless_single_identity_mapping(self) -> None:
        result, _ = self.run_helper(
            'source=""; '
            'while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do '
            'if [ "$1" = "--ro-bind" ]; then source="$2"; shift 3; '
            'elif [ "$1" = "--setenv" ]; then export "$2=$3"; shift 3; '
            'else shift; fi; done; '
            'shift; '
            'if [ "$1" = "/tmp/urp/dropper" ]; then shift; exec "$source/dropper" "$@"; fi; '
            'exec "$@"',
            ["/bin/sh", "-c", "exit 7"],
            dropper=True,
        )
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertEqual(self.sudo_arguments[0], "-n")
        self.assertTrue(self.sudo_arguments[1].endswith("/setpriv"))
        self.assertEqual(
            self.setpriv_arguments[:7],
            ["--reuid", "1000", "--regid", "1000", "--clear-groups", "--no-new-privs", "--"],
        )
        self.assertTrue(self.setpriv_arguments[7].endswith("/bwrap"))
        self.assertTrue(self.helper_result["attempted"])
        self.assertEqual(self.helper_result["targetStatus"], 7)
        self.assertIn("--unshare-user", self.bwrap_arguments)
        self.assertEqual(self.bwrap_arguments[self.bwrap_arguments.index("--uid") + 1], "65533")
        self.assertEqual(self.bwrap_arguments[self.bwrap_arguments.index("--gid") + 1], "65533")
        self.assertEqual(
            self.bwrap_arguments[self.bwrap_arguments.index("--ro-bind") + 1 : self.bwrap_arguments.index("--ro-bind") + 3],
            [str(self.rootfs), "/"],
        )
        self.assertEqual(self.bwrap_arguments[self.bwrap_arguments.index("--tmpfs") + 1], "/tmp")
        for namespace in ("--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts"):
            self.assertIn(namespace, self.bwrap_arguments)
        self.assertIn("--cap-drop", self.bwrap_arguments)
        self.assertEqual(self.bwrap_arguments[self.bwrap_arguments.index("--cap-drop") + 1], "ALL")
        self.assertNotIn("--cap-add", self.bwrap_arguments)
        self.assertNotIn("--bind", self.bwrap_arguments)
        self.assertNotIn(b"__URP_ISOLATION_READY__", self.captured_stderr)

    def test_target_exit_124_after_readiness_is_a_target_status(self) -> None:
        result, _ = self.run_helper(
            'source=""; '
            'while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do '
            'if [ "$1" = "--ro-bind" ]; then source="$2"; shift 3; '
            'elif [ "$1" = "--setenv" ]; then export "$2=$3"; shift 3; '
            'else shift; fi; done; '
            'shift; '
            'if [ "$1" = "/tmp/urp/dropper" ]; then shift; exec "$source/dropper" "$@"; fi; '
            'exec "$@"',
            ["/bin/sh", "-c", "exit 124"],
            dropper=True,
        )
        self.assertEqual(result.returncode, 124, result.stderr)
        self.assertTrue(self.helper_result["attempted"])
        self.assertIsNone(self.helper_result["helperStatus"])
        self.assertEqual(self.helper_result["targetStatus"], 124)
        self.assertEqual(self.helper_result["outcome"], "target-exit")

    def test_target_exit_125_after_readiness_is_a_target_status(self) -> None:
        result, _ = self.run_helper(
            'source=""; '
            'while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do '
            'if [ "$1" = "--ro-bind" ]; then source="$2"; shift 3; '
            'elif [ "$1" = "--setenv" ]; then export "$2=$3"; shift 3; '
            'else shift; fi; done; '
            'shift; '
            'if [ "$1" = "/tmp/urp/dropper" ]; then shift; exec "$source/dropper" "$@"; fi; '
            'exec "$@"',
            ["/bin/sh", "-c", "exit 125"],
            dropper=True,
        )
        self.assertEqual(result.returncode, 125, result.stderr)
        self.assertTrue(self.helper_result["attempted"])
        self.assertIsNone(self.helper_result["helperStatus"])
        self.assertEqual(self.helper_result["targetStatus"], 125)
        self.assertEqual(self.helper_result["outcome"], "target-exit")

    def test_write_bind_mounts_only_an_explicit_temporary_output_directory(self) -> None:
        with tempfile.TemporaryDirectory(prefix="isolated-real-sample-write-bind-") as directory:
            output_root = Path(directory) / "output"
            output_root.mkdir()
            result, _ = self.run_helper(
                'source=""; seen=0; '
                'while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do '
                'if [ "$1" = "--ro-bind" ]; then source="$2"; shift 3; '
                'elif [ "$1" = "--setenv" ]; then export "$2=$3"; shift 3; '
                'elif [ "$1" = "--bind" ]; then '
                '[ "$3" = "/evidence" ] || exit 1; seen=1; shift 3; '
                'else shift; fi; done; '
                '[ "$seen" -eq 1 ] || exit 1; shift; '
                'if [ "$1" = "/tmp/urp/dropper" ]; then shift; exec "$source/dropper" "$@"; fi; '
                'exec "$@"',
                ["/bin/sh", "-c", "exit 0"],
                dropper=True,
                write_bind=(output_root, "/evidence"),
            )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_write_bind_mountpoint_exists_in_read_only_root_before_bwrap_setup(self) -> None:
        with tempfile.TemporaryDirectory(prefix="isolated-real-sample-write-bind-rootfs-") as directory:
            output_root = Path(directory) / "output"
            output_root.mkdir()
            result, _ = self.run_helper(
                'rootfs=""; dropper_root=""; '
                'while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do '
                'if [ "$1" = "--ro-bind" ]; then '
                'if [ "$3" = "/" ]; then rootfs="$2"; else dropper_root="$2"; fi; shift 3; '
                'elif [ "$1" = "--setenv" ]; then export "$2=$3"; shift 3; '
                'else shift; fi; done; '
                'test -d "$rootfs/evidence" || { '
                'echo "missing write-bind mountpoint in rootfs" >&2; exit 42; }; '
                'shift; if [ "$1" = "/tmp/urp/dropper" ]; then shift; '
                'exec "$dropper_root/dropper" "$@"; fi; exec "$@"',
                ["/bin/true"],
                dropper=True,
                write_bind=(output_root, "/evidence"),
            )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_tmpfs_write_bind_mountpoint_is_created_without_mutating_rootfs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="isolated-real-sample-tmpfs-write-bind-") as directory:
            output_root = Path(directory) / "output"
            output_root.mkdir()
            result, _ = self.run_helper(
                'rootfs=""; dropper_root=""; '
                'while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do '
                'if [ "$1" = "--ro-bind" ]; then '
                'if [ "$3" = "/" ]; then rootfs="$2"; else dropper_root="$2"; fi; shift 3; '
                'elif [ "$1" = "--tmpfs" ]; then '
                '[ "$2" = "/tmp" ] || exit 41; shift 2; '
                'elif [ "$1" = "--dir" ]; then '
                '[ "$2" = "/tmp/urprotect-evidence" ] || [ "$2" = "/tmp/urp" ] || exit 42; shift 2; '
                'elif [ "$1" = "--bind" ]; then '
                '[ "$3" = "/tmp/urprotect-evidence" ] || exit 43; shift 3; '
                'elif [ "$1" = "--setenv" ]; then export "$2=$3"; shift 3; '
                'else shift; fi; done; '
                '[ -n "$rootfs" ] && [ -n "$dropper_root" ] || exit 44; '
                '[ ! -e "$rootfs/tmp/urprotect-evidence" ] || { '
                'echo "write-bind destination was created in the host rootfs" >&2; exit 45; }; '
                'shift; if [ "$1" = "/tmp/urp/dropper" ]; then shift; '
                'exec "$dropper_root/dropper" "$@"; fi; exec "$@"',
                ["/bin/true"],
                dropper=True,
                write_bind=(output_root, "/tmp/urprotect-evidence"),
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        tmpfs_index = self.bwrap_arguments.index("--tmpfs")
        directory_index = self.bwrap_arguments.index("/tmp/urprotect-evidence")
        bind_index = self.bwrap_arguments.index("--bind")
        self.assertEqual(self.bwrap_arguments[tmpfs_index + 1], "/tmp")
        self.assertGreater(directory_index, tmpfs_index)
        self.assertLess(directory_index, bind_index)
        self.assertEqual(self.bwrap_arguments[bind_index + 2], "/tmp/urprotect-evidence")

    def test_root_mode_source_runtime_is_read_only_bound_and_added_to_library_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="root-mode-source-runtime-") as directory:
            runtime_root = Path(directory)
            (runtime_root / "source-image").write_bytes(b"fixture")
            result, _ = self.run_helper(
                'source=""; while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do '
                'if [ "$1" = "--ro-bind" ]; then if [ "$3" = "/tmp/urp" ]; then source="$2"; fi; shift 3; '
                'elif [ "$1" = "--setenv" ]; then export "$2=$3"; shift 3; else shift; fi; done; '
                'shift; if [ "$1" = "/tmp/urp/dropper" ]; then shift; exec "$source/dropper" "$@"; fi; '
                'exec "$@"',
                ["/bin/sh", "-c", "exit 0"],
                dropper=True,
                read_bind=(runtime_root, "/tmp/urp-baseline-runtime"),
                library_path_dir="/tmp/urp-baseline-runtime",
                mode="root",
                preserve_root_identity=True,
            )
            self.assertEqual(0, result.returncode, result.stdout + result.stderr)
            bind_index = next(
                index for index, value in enumerate(self.bwrap_arguments[:-2])
                if value == "--ro-bind" and self.bwrap_arguments[index + 2] == "/tmp/urp-baseline-runtime"
            )
            self.assertEqual(
                [str(runtime_root), "/tmp/urp-baseline-runtime"],
                self.bwrap_arguments[bind_index + 1 : bind_index + 3],
            )
            library_path_indices = [
                index for index, value in enumerate(self.bwrap_arguments[:-2])
                if value == "--setenv" and self.bwrap_arguments[index + 1] == "LD_LIBRARY_PATH"
            ]
            self.assertTrue(library_path_indices)
            library_path = self.bwrap_arguments[library_path_indices[-1] + 2]
            self.assertTrue(library_path.startswith("/tmp/urp-baseline-runtime:"), library_path)
            self.assertNotIn("--bind", self.bwrap_arguments)

    def test_write_bind_rejects_non_root_or_traversing_destinations(self) -> None:
        with tempfile.TemporaryDirectory(prefix="isolated-real-sample-write-bind-invalid-") as directory:
            output_root = Path(directory) / "output"
            output_root.mkdir()
            result, _ = self.run_helper(
                'while [ "$1" != "--" ]; do shift; done; shift; exec "$@"',
                ["/bin/true"],
                dropper=True,
                write_bind=(output_root, "/evidence/../root"),
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid write-bind", result.stderr)

    def test_bubblewrap_namespace_failure_is_environment_status_before_readiness(self) -> None:
        result, _ = self.run_helper(
            'echo "bwrap: setting up namespace failed" >&2; exit 1',
            ["/bin/true"],
            dropper=True,
        )
        self.assertEqual(result.returncode, 125)
        self.assertIn("environment-unavailable", result.stderr)
        self.assertFalse(self.helper_result["attempted"])
        self.assertEqual(self.helper_result["helperStatus"], 125)
        self.assertIsNone(self.helper_result["targetStatus"])


if __name__ == "__main__":
    unittest.main()
