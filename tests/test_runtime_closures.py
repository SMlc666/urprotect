#!/usr/bin/env python3
import base64
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


BUILDER_SPEC = importlib.util.spec_from_file_location(
    "build_runtime_closure", ROOT / "scripts/build-runtime-closure.py"
)
assert BUILDER_SPEC is not None and BUILDER_SPEC.loader is not None
BUILDER = importlib.util.module_from_spec(BUILDER_SPEC)
BUILDER_SPEC.loader.exec_module(BUILDER)


class RuntimeClosureContractTests(unittest.TestCase):
    def test_locked_closure_covers_all_three_runtimes_and_registry(self) -> None:
        completed = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/validate-runtime-closures.py"),
                str(ROOT / "fixtures/real-samples/runtime-closures.json"),
                str(ROOT / "fixtures/real-samples/manifest.json"),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)

    def test_musl_closure_pins_the_current_index_and_preserves_registry_observation(self) -> None:
        closures = json.loads(
            (ROOT / "fixtures/real-samples/runtime-closures.json").read_text(encoding="utf-8")
        )
        musl = closures["runtimes"]["musl"]
        expected_index = "58e5ad5492759c9df3f7830d5db2512989f42e4b53b2cd9bbceea67de7d57c16"
        registry_index = "1b76ed780dcf5c798c2fc8e47f796a6de7dde4e989f76d7b73d8f19f17dc8798"
        self.assertEqual(
            musl["packageIndexUrl"],
            "https://dl-4.alpinelinux.org/alpine/v3.22/main/aarch64/APKINDEX.tar.gz",
        )
        self.assertEqual(musl["packageIndexSha256"], expected_index)
        self.assertEqual(musl["registryObservationIndexSha256"], registry_index)
        manifest = json.loads((ROOT / "fixtures/real-samples/manifest.json").read_text(encoding="utf-8"))
        alpine_7zip = next(
            project for project in manifest["corpus"]["projects"]
            if project["projectId"] == "alpine-7zip"
        )
        self.assertEqual(alpine_7zip["provenance"]["sourceIndexSha256"], registry_index)
        self.assertIn(registry_index, alpine_7zip["provenance"]["licenseSource"])
        self.assertEqual(
            musl["repositoryRoot"],
            "https://dl-4.alpinelinux.org/alpine/v3.22/main/aarch64/",
        )
        libarchive = closures["projects"]["alpine-libarchive"]
        for layer in ("baseline", "outerWrapper"):
            self.assertEqual(libarchive[layer]["expectedResult"], "accepted-and-runs")
            self.assertEqual(libarchive[layer]["expectedStatus"], 0)
        self.assertEqual(libarchive["baseline"]["command"], ["/usr/bin/bsdtar", "--version"])

    def test_isolation_protocol_separates_helper_and_target_statuses(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import real_sample_schema

            self.assertEqual(
                real_sample_schema.classify_isolated_result(
                    attempted=False,
                    helper_status=125,
                    target_status=None,
                    expected=0,
                ),
                "environment-unavailable",
            )
            self.assertEqual(
                real_sample_schema.classify_isolated_result(
                    attempted=True,
                    helper_status=124,
                    target_status=None,
                    expected=0,
                ),
                "runtime-failure",
            )
            self.assertEqual(
                real_sample_schema.classify_isolated_result(
                    attempted=True,
                    helper_status=None,
                    target_status=124,
                    expected=0,
                ),
                "runtime-failure",
            )
            self.assertEqual(
                real_sample_schema.classify_isolated_result(
                    attempted=True,
                    helper_status=None,
                    target_status=125,
                    expected=125,
                ),
                "runtime-failure",
            )
            self.assertEqual(
                real_sample_schema.classify_isolated_result(
                    attempted=True,
                    helper_status=None,
                    target_status=7,
                    expected=7,
                ),
                "accepted-and-runs",
            )
            self.assertEqual(
                real_sample_schema.classify_isolated_result(
                    attempted=True,
                    helper_status=None,
                    target_status=8,
                    expected=7,
                ),
                "runtime-failure",
            )
        finally:
            sys.path.pop(0)

    def test_reserved_isolation_status_cannot_be_expected_target_status(self) -> None:
        closure = json.loads(
            (ROOT / "fixtures/real-samples/runtime-closures.json").read_text()
        )
        closure["projects"]["minicom"]["baseline"]["expectedStatus"] = 124
        with tempfile.TemporaryDirectory() as temporary:
            closure_path = Path(temporary) / "runtime-closures.json"
            closure_path.write_text(json.dumps(closure), encoding="utf-8")
            completed = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/validate-runtime-closures.py"),
                    str(closure_path),
                    str(ROOT / "fixtures/real-samples/manifest.json"),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("reserved", completed.stderr)

    def test_control_characters_in_declared_command_are_rejected(self) -> None:
        closure = json.loads(
            (ROOT / "fixtures/real-samples/runtime-closures.json").read_text()
        )
        closure["projects"]["busybox"] = {
            "baseline": {"command": ["/bin/busybox", "true\n--version"]}
        }
        with tempfile.TemporaryDirectory() as temporary:
            closure_path = Path(temporary) / "runtime-closures.json"
            closure_path.write_text(json.dumps(closure), encoding="utf-8")
            completed = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/validate-runtime-closures.py"),
                    str(closure_path),
                    str(ROOT / "fixtures/real-samples/manifest.json"),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("control-free", completed.stderr)

    def test_default_policy_requires_baseline_and_outer_execution(self) -> None:
        closure = json.loads(
            (ROOT / "fixtures/real-samples/runtime-closures.json").read_text()
        )
        default = closure["projects"]["*"]
        self.assertEqual(default["baseline"]["expectedResult"], "accepted-and-runs")
        self.assertEqual(default["outerWrapper"]["expectedResult"], "accepted-and-runs")
        self.assertEqual(default["outerWrapper"]["mode"], "outer-execveat")


    def test_project_policy_inclusions_are_resolved_and_retained(self) -> None:
        closure = {
            "projects": {
                "*": {"includePackages": [{"package": "base", "reason": "default"}]},
                "sample": {
                    "includePackages": [
                        {"package": "locales-all", "reason": "UTF-8 oracle"}
                    ]
                },
            }
        }
        project = {"projectId": "sample"}
        policy = BUILDER.closure_project_policy(closure, project)
        self.assertEqual(
            BUILDER.policy_package_entries(policy, "includePackages"),
            [{"package": "locales-all", "reason": "UTF-8 oracle"}],
        )
        self.assertEqual(
            BUILDER.policy_package_entries(
                BUILDER.closure_project_policy(closure, {"projectId": "other"}),
                "includePackages",
            ),
            [{"package": "base", "reason": "default"}],
        )
        with self.assertRaises(SystemExit):
            BUILDER.policy_package_entries(
                {"includePackages": [{"package": "bad name"}]}, "includePackages"
            )

    def test_tmux_policy_locks_utf8_locale_and_zero_status_witness(self) -> None:
        closure = json.loads(
            (ROOT / "fixtures/real-samples/runtime-closures.json").read_text()
        )
        tmux = closure["projects"]["tmux"]
        self.assertEqual(tmux["baseline"]["command"], ["/usr/bin/tmux", "-V"])
        self.assertEqual(
            [entry["package"] for entry in tmux["includePackages"]], ["locales-all"]
        )

    def test_extract_deb_deadline_does_not_block_on_buffered_pipe(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_dpkg = fake_bin / "dpkg-deb"
            fake_dpkg.write_text("#!/bin/sh\nprintf x\nsleep 60\n", encoding="utf-8")
            fake_dpkg.chmod(0o755)
            archive = root / "sample.deb"
            archive.write_bytes(b"placeholder")
            budget = BUILDER.ExtractionBudget()
            budget.deadline = time.monotonic() + 0.2
            started = time.monotonic()
            with patch.dict("os.environ", {"PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}):
                with self.assertRaises(SystemExit) as failure:
                    BUILDER.extract_deb(archive, root / "rootfs", budget, "demo")
            self.assertIn("bounded-extract Debian package demo", str(failure.exception))
            self.assertLess(time.monotonic() - started, 3.0)

    def test_debian_include_package_enters_selected_closure(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            records = {
                name: {
                    "Package": name,
                    "Filename": f"pool/main/{name}.deb",
                    "SHA256": "0" * 64,
                    "Size": "1",
                    "Architecture": "arm64",
                    "Depends": "",
                }
                for name in ("tmux", "libc6", "locales-all")
            }
            args = SimpleNamespace(
                closure={
                    "projects": {
                        "tmux": {
                            "includePackages": [
                                {"package": "locales-all", "reason": "UTF-8 oracle"}
                            ]
                        }
                    }
                },
                index_dir=root / "index",
                work_root=root / "work",
                rootfs=root / "rootfs",
                package_cache=None,
            )
            runtime = {
                "packageIndexUrl": "https://example.invalid/Packages.xz",
                "packageIndexSha256": "0" * 64,
                "repositoryRoot": "https://example.invalid/",
            }
            project = {
                "projectId": "tmux",
                "provenance": {"archivePath": "pool/main/tmux.deb"},
            }

            def fake_acquire(*_arguments: object, **_keywords: object) -> Path:
                destination = _arguments[1]
                assert isinstance(destination, Path)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(b"x")
                return destination

            with (
                patch.object(BUILDER, "download"),
                patch.object(
                    BUILDER,
                    "parse_debian_index",
                    return_value=(records, {records["tmux"]["Filename"]: records["tmux"]}, {}),
                ),
                patch.object(BUILDER, "acquire_package", side_effect=fake_acquire),
                patch.object(BUILDER, "extract_deb"),
            ):
                lock = BUILDER.build_debian(args, runtime, project)

            self.assertEqual(
                {package["name"] for package in lock["packages"]},
                {"tmux", "libc6", "locales-all"},
            )
            self.assertEqual(
                lock["policyIncludes"],
                [{"package": "locales-all", "reason": "UTF-8 oracle"}],
            )

    def test_debian_dependency_frontier_counts_unique_packages_not_duplicate_edges(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            dependencies = {"seed": "alpha, beta", "alpha": "shared", "beta": "shared", "shared": ""}
            records = {
                name: {
                    "Package": name,
                    "Filename": f"pool/main/{name}.deb",
                    "SHA256": "a" * 64,
                    "Size": "1",
                    "Architecture": "arm64",
                    "Depends": dependency_list,
                }
                for name, dependency_list in dependencies.items()
            }
            args = SimpleNamespace(
                closure={"projects": {}},
                index_dir=root / "index",
                work_root=root / "work",
                rootfs=root / "rootfs",
                package_cache=None,
            )
            runtime = {
                "packageIndexUrl": "https://example.invalid/Packages.xz",
                "packageIndexSha256": "0" * 64,
                "repositoryRoot": "https://example.invalid/",
            }
            project = {
                "projectId": "diamond",
                "provenance": {"archivePath": records["seed"]["Filename"]},
            }

            def fake_acquire(*arguments: object, **_keywords: object) -> Path:
                destination = arguments[1]
                assert isinstance(destination, Path)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(b"x")
                return destination

            def build(max_packages: int) -> dict:
                with (
                    patch.object(BUILDER, "MAX_CLOSURE_PACKAGES", max_packages),
                    patch.object(BUILDER, "download"),
                    patch.object(
                        BUILDER,
                        "parse_debian_index",
                        return_value=(records, {records["seed"]["Filename"]: records["seed"]}, {}),
                    ),
                    patch.object(BUILDER, "acquire_package", side_effect=fake_acquire),
                    patch.object(BUILDER, "extract_deb"),
                ):
                    return BUILDER.build_debian(args, runtime, project)

            lock = build(4)
            self.assertEqual(
                {package["name"] for package in lock["packages"]},
                {"seed", "alpha", "beta", "shared"},
            )
            self.assertEqual(4, len(lock["packages"]))

            with self.assertRaisesRegex(SystemExit, "package-count limit"):
                build(3)

    def test_mpv_closure_keeps_package_cap_and_has_a_bounded_five_minute_operation_window(self) -> None:
        self.assertEqual(256, BUILDER.MAX_CLOSURE_PACKAGES)
        self.assertEqual(300, BUILDER.MAX_DEBIAN_CLOSURE_OPERATION_SECONDS)
        self.assertEqual(120, BUILDER.MAX_CLOSURE_OPERATION_SECONDS)


class RuntimePackageCacheTests(unittest.TestCase):
    def test_musl_source_apk_requires_registry_sha256_even_when_index_checksum_matches(self) -> None:
        def tar_bytes(entries: dict[str, bytes]) -> bytes:
            output = io.BytesIO()
            with tarfile.open(fileobj=output, mode="w:") as tar:
                for name, value in entries.items():
                    info = tarfile.TarInfo(name)
                    info.size = len(value)
                    tar.addfile(info, io.BytesIO(value))
            return output.getvalue()

        signature_member = gzip.compress(tar_bytes({".SIGN.RSA.fake": b"signature"}))
        control_member = gzip.compress(
            tar_bytes({".PKGINFO": b"P:7zip\nV:24.09-r0\nA:aarch64\n"})
        )
        data_member = gzip.compress(tar_bytes({"usr/bin/7z": b"genuine executable"}))
        genuine_apk = signature_member + control_member + data_member
        tampered_apk = bytearray(genuine_apk)
        tampered_apk[-1] ^= 1
        self.assertEqual(len(genuine_apk), len(tampered_apk))

        checksum = "Q1" + base64.b64encode(hashlib.sha1(control_member).digest()).decode()
        record = {
            "P": "7zip",
            "V": "24.09-r0",
            "A": "aarch64",
            "S": str(len(genuine_apk)),
            "C": checksum,
            "D": "",
        }
        expected_sha256 = hashlib.sha256(genuine_apk).hexdigest()
        self.assertNotEqual(hashlib.sha256(tampered_apk).hexdigest(), expected_sha256)
        project = {
            "projectId": "alpine-7zip",
            "provenance": {
                "packageName": "7zip",
                "version": "24.09-r0",
                "archiveSha256": expected_sha256,
            },
        }

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            genuine_path = root / "genuine.apk"
            tampered_path = root / "tampered.apk"
            genuine_path.write_bytes(genuine_apk)
            tampered_path.write_bytes(tampered_apk)
            algorithm, digest, expected_size = BUILDER.package_expectation(
                "musl", record, "7zip"
            )
            BUILDER.verify_package(genuine_path, "7zip", algorithm, digest, expected_size)
            BUILDER.verify_package(tampered_path, "7zip", algorithm, digest, expected_size)

            selected_archive = {"bytes": genuine_apk}
            args = SimpleNamespace(
                closure={"projects": {"alpine-7zip": {}}},
                index_dir=root / "index",
                work_root=root / "work",
                rootfs=root / "rootfs",
                package_cache=None,
            )
            runtime = {
                "packageIndexUrl": "https://example.invalid/APKINDEX.tar.gz",
                "packageIndexSha256": "0" * 64,
                "repositoryRoot": "https://example.invalid/",
            }

            def fake_download(
                _url: str,
                destination: Path,
                _expected_sha256: str | None = None,
                *,
                expected_size: int | None = None,
                **_kwargs: object,
            ) -> None:
                destination.parent.mkdir(parents=True, exist_ok=True)
                if expected_size is not None:
                    destination.write_bytes(selected_archive["bytes"])

            with (
                patch.object(BUILDER, "download", side_effect=fake_download),
                patch.object(BUILDER, "parse_apk_index", return_value=({"7zip": record}, {"7zip": record})),
                patch.object(BUILDER, "safe_extract_tar") as extract,
            ):
                lock = BUILDER.build_apk(args, runtime, project)
                package = lock["packages"][0]
                self.assertEqual(package["sha256"], expected_sha256)
                self.assertEqual(package["registrySha256"], expected_sha256)
                extract.assert_called_once()

                selected_archive["bytes"] = bytes(tampered_apk)
                args.rootfs = root / "tampered-rootfs"
                with self.assertRaisesRegex(SystemExit, "registry SHA-256"):
                    BUILDER.build_apk(args, runtime, project)
                self.assertEqual(extract.call_count, 1)

    def test_apk_index_parser_handles_signed_concatenated_gzip_members(self) -> None:
        def tar_bytes(entries: dict[str, bytes]) -> bytes:
            output = io.BytesIO()
            with tarfile.open(fileobj=output, mode="w:") as tar:
                for name, value in entries.items():
                    info = tarfile.TarInfo(name)
                    info.size = len(value)
                    tar.addfile(info, io.BytesIO(value))
            return output.getvalue()

        index_record = (
            b"P:demo\nV:1-r0\nA:aarch64\nS:7\nC:Q1"
            + base64.b64encode(bytes(range(20)))
            + b"\n\n"
        )
        signed_tar = tar_bytes({".SIGN": b"signature"})[:1024]
        package = gzip.compress(signed_tar) + gzip.compress(
            tar_bytes({"DESCRIPTION": b"index", "APKINDEX": index_record})
        )
        with tempfile.TemporaryDirectory() as temporary:
            index = Path(temporary) / "APKINDEX.tar.gz"
            index.write_bytes(package)
            by_name, providers = BUILDER.parse_apk_index(index)
            self.assertEqual(by_name["demo"]["S"], "7")
            self.assertIs(providers["demo"], by_name["demo"])

    def test_apk_c_checksum_uses_the_control_gzip_member(self) -> None:
        signature = gzip.compress(b"signature tar bytes")
        control = gzip.compress(b"control tar bytes")
        package = signature + control + gzip.compress(b"data tar bytes")
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "sample.apk"
            archive.write_bytes(package)
            expected = hashlib.sha1(control).hexdigest()
            self.assertEqual(BUILDER.apk_identity_digest(archive, "sha1"), expected)
            BUILDER.verify_package(archive, "sample", "apk-sha1", expected, len(package))
            tampered = bytearray(package)
            tampered[len(signature) + 10] ^= 1
            archive.write_bytes(tampered)
            with self.assertRaises(SystemExit):
                BUILDER.verify_package(archive, "sample", "apk-sha1", expected, len(package))

    def test_apk_c_checksum_accepts_apk_tools_encodings_only(self) -> None:
        digest = bytes(range(20))
        q1 = "Q1" + base64.b64encode(digest).decode()
        self.assertEqual(
            BUILDER.normalize_apk_checksum(q1, "sample"),
            ("sha1", digest.hex()),
        )
        self.assertEqual(
            BUILDER.normalize_apk_checksum("X1" + digest.hex(), "sample"),
            ("sha1", digest.hex()),
        )
        self.assertEqual(
            BUILDER.normalize_apk_checksum(
                "0123456789abcdef0123456789abcdef", "sample"
            ),
            ("md5", "0123456789abcdef0123456789abcdef"),
        )
        for value in (
            "Q2" + base64.b64encode(bytes(range(32))).decode(),
            "0123456789abcdef0123456789abcdef0123456789",
            "Q1not-a-checksum",
        ):
            with self.assertRaises(SystemExit):
                BUILDER.normalize_apk_checksum(value, "sample")

    def test_archive_absolute_links_are_root_relative_and_cannot_escape(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "links.tar.gz"
            output = root / "extract"
            outside = root / "outside"
            outside.mkdir()
            with tarfile.open(archive, mode="w:gz") as tar:
                link = tarfile.TarInfo("link")
                link.type = tarfile.SYMTYPE
                link.linkname = "/inside"
                tar.addfile(link)
            BUILDER.safe_extract_tar(archive, output, apk=True)
            self.assertEqual(os.readlink(output / "link"), "inside")

            unsafe_archive = root / "unsafe-links.tar.gz"
            with tarfile.open(unsafe_archive, mode="w:gz") as tar:
                link = tarfile.TarInfo("link")
                link.type = tarfile.SYMTYPE
                link.linkname = "/inside"
                tar.addfile(link)
                payload = b"inside only"
                member = tarfile.TarInfo("link/payload")
                member.size = len(payload)
                tar.addfile(member, io.BytesIO(payload))
            with self.assertRaises(SystemExit):
                BUILDER.safe_extract_tar(unsafe_archive, root / "unsafe-output", apk=True)
            self.assertFalse((outside / "payload").exists())

    def test_aggregate_extraction_budget_rejects_member_and_package_overflow(self) -> None:
        budget = BUILDER.ExtractionBudget()
        with self.assertRaises(SystemExit):
            budget.reserve_archive("oversized", BUILDER.MAX_CLOSURE_MEMBERS + 1, 0)
        for index in range(BUILDER.MAX_CLOSURE_PACKAGES):
            budget.reserve_package(f"package-{index}")
        with self.assertRaises(SystemExit):
            budget.reserve_package("overflow")

    def test_package_expectation_requires_locked_sizes(self) -> None:
        digest = "Q1" + base64.b64encode(bytes(range(20))).decode()
        self.assertEqual(
            BUILDER.package_expectation(
                "musl", {"C": digest, "S": "123"}, "sample"
            ),
            ("apk-sha1", bytes(range(20)).hex(), 123),
        )
        with self.assertRaises(SystemExit):
            BUILDER.package_expectation("musl", {"C": digest, "S": "0"}, "sample")
        with self.assertRaises(SystemExit):
            BUILDER.package_expectation(
                "glibc", {"SHA256": "0" * 64, "Size": "not-a-size"}, "sample"
            )

    def test_download_streams_and_repairs_a_digest_mismatch(self) -> None:
        payload = b"streamed package archive" * 1024
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.write_bytes(payload)
            destination = root / "indexes" / "index"
            BUILDER.download(source.as_uri(), destination, digest, max_bytes=len(payload))
            self.assertEqual(destination.read_bytes(), payload)
            destination.write_bytes(b"tampered")
            BUILDER.download(source.as_uri(), destination, digest, max_bytes=len(payload))
            self.assertEqual(destination.read_bytes(), payload)
            with self.assertRaises(SystemExit):
                BUILDER.download(source.as_uri(), root / "too-small", digest, max_bytes=1)

    def test_package_cache_rejects_symlink_entries(self) -> None:
        payload = b"locked package archive\n"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.deb"
            source.write_bytes(payload)
            cache = root / "cache"
            _, cached = BUILDER.package_cache_path(
                cache, "demo-package", "demo.deb", "sha256", digest
            )
            cached.parent.mkdir(parents=True)
            cached.symlink_to(source)
            with self.assertRaises(SystemExit):
                BUILDER.acquire_package(
                    source.as_uri(),
                    root / "sample" / "work.deb",
                    cache,
                    "demo-package",
                    "demo.deb",
                    "sha256",
                    digest,
                    len(payload),
                )

    def test_cache_reuses_verified_archive_and_repairs_tampering(self) -> None:
        payload = b"locked package archive\n"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.deb"
            source.write_bytes(payload)
            cache = root / "cache"
            destination = root / "sample" / "work.deb"
            cached = BUILDER.acquire_package(
                source.as_uri(),
                destination,
                cache,
                "demo-package",
                "../demo-package.deb",
                "sha256",
                digest,
                len(payload),
            )
            self.assertTrue(cached.is_file())
            self.assertTrue(cache in cached.parents)
            cached.write_bytes(b"tampered")
            repaired = BUILDER.acquire_package(
                source.as_uri(),
                destination,
                cache,
                "demo-package",
                "../demo-package.deb",
                "sha256",
                digest,
                len(payload),
            )
            self.assertEqual(repaired, cached)
            self.assertEqual(repaired.read_bytes(), payload)
            source.unlink()
            self.assertEqual(
                BUILDER.acquire_package(
                    source.as_uri(),
                    destination,
                    cache,
                    "demo-package",
                    "../demo-package.deb",
                    "sha256",
                    digest,
                    len(payload),
                ).read_bytes(),
                payload,
            )


if __name__ == "__main__":
    unittest.main()
