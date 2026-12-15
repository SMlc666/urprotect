#!/usr/bin/env python3
"""Focused contract tests for the reviewed bionic Node.js runtime lock."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "fixtures/real-samples/bionic-node-runtime-lock.json"
MANIFEST = ROOT / "fixtures/real-samples/manifest.json"
CANDIDATES = ROOT / "fixtures/real-samples/candidates.json"
CLOSURES = ROOT / "fixtures/real-samples/runtime-closures.json"
RUNNER = ROOT / "scripts/run-bionic-node-sample.sh"
VALIDATOR = ROOT / "scripts/validate-bionic-node-lock.py"
SCHEMA = ROOT / "scripts/real_sample_schema.py"


def load_lock_module():
    spec = importlib.util.spec_from_file_location("bionic_node_lock", ROOT / "scripts/bionic_node_lock.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load bionic lock validator")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class BionicNodeRuntimeLockTests(unittest.TestCase):
    def setUp(self) -> None:
        self.lock = json.loads(LOCK.read_text(encoding="utf-8"))
        self.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.module = load_lock_module()

    def test_reviewed_lock_validates_and_retains_candidate_provenance(self) -> None:
        self.assertEqual(
            self.module.validate_lock_document(self.lock, manifest=self.manifest), []
        )
        provenance = self.lock["candidateProvenance"]
        self.assertEqual(provenance["workflowRunId"], 37105636258)
        self.assertEqual(
            provenance["artifactSha256"],
            "ccd8022aef3671e4d0f33d9756adfbabd12bb057b1735732246887a155562f53",
        )
        self.assertEqual(provenance["status"], "candidate-lock")
        self.assertFalse(provenance["runtimeEvidence"])
        self.assertEqual(self.lock["compatibilityStatus"], "not-established")
        self.assertFalse(self.lock["runtimeEvidence"])

    def test_node_source_archive_url_is_synchronized_without_changing_package_identity(self) -> None:
        source_url = (
            "https://mirrors.tuna.tsinghua.edu.cn/termux/apt/termux-main/"
            "pool/main/n/nodejs/nodejs_26.14.0_aarch64.deb"
        )
        source_identity = {
            "projectId": "nodejs",
            "version": "26.14.0",
            "filename": "pool/main/n/nodejs/nodejs_26.14.0_aarch64.deb",
            "url": source_url,
            "sizeBytes": 10598752,
            "sha256": "04d8939b6fc4ff3d7c42d46c9700a214813e51e1385451eb2d52725bf269618c",
        }
        candidate_document = json.loads(CANDIDATES.read_text(encoding="utf-8"))
        candidate = next(
            item for item in candidate_document["candidates"]
            if item["projectId"] == "nodejs"
        )
        project = next(
            item for item in self.manifest["corpus"]["projects"]
            if item["projectId"] == "nodejs"
        )
        provenance = project["provenance"]
        candidate_provenance = candidate["provenance"]
        self.assertEqual(self.module.NODE_SOURCE_URL, source_url)
        self.assertEqual(self.lock["sourceArchiveLock"], source_identity)
        for fields in (provenance, candidate_provenance):
            self.assertEqual(fields["archiveUrl"], source_url)
            self.assertEqual(fields["version"], source_identity["version"])
            self.assertEqual(fields["archivePath"], source_identity["filename"])
            self.assertEqual(fields["archiveSizeBytes"], source_identity["sizeBytes"])
            self.assertEqual(fields["archiveSha256"], source_identity["sha256"])

        # Runtime installation URLs and package policy remain pinned to the
        # configured Termux package repository; only the source archive URL is
        # redirected to the byte-verified TUNA mirror.
        self.assertEqual(
            self.module.PACKAGE_REPOSITORY,
            "https://packages-cf.termux.dev/apt/termux-main",
        )
        self.assertEqual(self.lock["packageRepository"], self.module.PACKAGE_REPOSITORY)
        node_package = next(item for item in self.lock["packages"] if item["name"] == "nodejs")
        self.assertEqual(node_package["url"], self.module.NODE_LOCK_URL)
        self.assertTrue(node_package["url"].startswith(self.module.PACKAGE_REPOSITORY + "/"))
        self.assertEqual(
            node_package["dependencies"],
            self.module.EXPECTED_PACKAGES["nodejs"]["dependencies"],
        )

        # A URL-only repair must not rewrite the sample identity, runtime
        # fingerprint, execution statuses, or metadata-only lock status.
        self.assertEqual(project["identityKey"], "Node.js")
        self.assertEqual(project["target"]["runtime"], "bionic")
        self.assertEqual(project["target"]["loader"], "/system/bin/linker64")
        self.assertEqual(project["featureFingerprint"]["producer"], "termux-clang")
        self.assertEqual(project["featureFingerprint"]["type"], "ET_DYN")
        self.assertEqual(project["featureFingerprint"]["interpreter"], "/system/bin/linker64")
        self.assertEqual(project["executionPolicy"]["baseline"]["expectedResult"], "accepted-and-runs")
        self.assertEqual(project["executionPolicy"]["outerWrapper"]["expectedResult"], "accepted-and-runs")
        self.assertEqual(self.lock["status"], "reviewed-runtime-lock")
        self.assertIs(self.lock["runtimeEvidence"], False)
        self.assertEqual(self.lock["compatibilityStatus"], "not-established")
        self.assertEqual(candidate["disposition"], "selected")

        document = copy.deepcopy(self.lock)
        document["sourceArchiveLock"]["url"] = (
            "https://packages.termux.dev/apt/termux-main/"
            "pool/main/n/nodejs/nodejs_26.14.0_aarch64.deb"
        )
        errors = self.module.validate_lock_document(document, manifest=self.manifest)
        self.assertTrue(any("sourceArchiveLock url" in error for error in errors), errors)

    def test_historical_runtime_pass_archive_failure_and_refreshed_closure_pass_are_distinct(self) -> None:
        project = next(
            item for item in self.manifest["corpus"]["projects"]
            if item["projectId"] == "nodejs"
        )
        review = project["postLockRefreshEvidence"]
        self.assertEqual(review["version"], "26.14.0")
        self.assertEqual(review["hostedRunId"], 48070954614)
        self.assertEqual(
            review["sourceSha256"],
            "c5583b41fc658e14f928d7623fc584c415b95dc0b9a9b7c5fee9f79d81461c37",
        )
        self.assertEqual(review["static"], "validated-hosted")
        self.assertEqual(review["baseline"], "accepted-and-runs")
        self.assertEqual(review["outerWrapper"], "accepted-and-runs")
        self.assertIsNone(review["runtimeFailureDiagnostic"])
        self.assertEqual(
            review["previousRuntimeFailure"],
            {
                "hostedRunId": 48059085142,
                "diagnostic": 'CANNOT LINK EXECUTABLE: cannot locate symbol "_ZNSt6__ndk113__hash_memoryEPKvm"',
                "resolvedBy": "libc++ 30 data-only overlay",
            },
        )
        self.assertEqual(review["closureRefresh"], {
            "packages": [
                {
                    "package": "libc++",
                    "fromVersion": "29",
                    "toVersion": "30",
                    "sha256": "53d0b84a7ba7459024257cb94d5b136fe13ef858567f65a8064b35950799f2ca",
                },
                {
                    "package": "c-ares",
                    "fromVersion": "1.34.8",
                    "toVersion": "1.34.9",
                    "sha256": "623d84855e176f3f2a415d24c0e1d2f529356f4b5439bb3313e6d7ff0da4585c",
                },
                {
                    "package": "libsqlite",
                    "fromVersion": "3.53.4",
                    "toVersion": "3.54.1-2",
                    "sha256": "3f6368dbaa1faf4d6edf2844f6312d5eea25ebf1aea5912bd5cf622f7cb0083c",
                },
                {
                    "package": "npm",
                    "fromVersion": "11.20.0",
                    "toVersion": "12.2.3",
                    "sha256": "b867b6d931c1e6e44e3d038332dd85a0cb7b181690bc82b7f63b5f91e2b95e17",
                },
            ],
            "status": "accepted-pr-tier-only",
            "historical": True,
            "supersededBy": {
                "hostedRunIds": [48349192649, 48424666886],
                "status": "passed-pr-tier",
                "reason": "Run 48349192649 and its rerun failed preflight acquisition of the rotated libsqlite 3.54.1-2 archive. Run 48424666886, bound to code/evidence head a424d30, confirms baseline and outerWrapper accepted-and-runs with the hash-bound 3.55.0 package at PR tier; nightly/release and Bionic qualification remain open.",
                "package": {
                    "package": "libsqlite",
                    "fromVersion": "3.54.1-2",
                    "toVersion": "3.55.0",
                    "filename": "pool/main/libs/libsqlite/libsqlite_3.55.0_aarch64.deb",
                    "sizeBytes": 691112,
                    "sha256": "0c8374c392f60b43eb61437dae1b30d1a45807960a6b80f356a398b6b722ea3a",
                },
            },
        })
        policy = project["executionPolicy"]
        self.assertEqual(policy["static"]["expectedResult"], "validated")
        self.assertEqual(policy["baseline"]["expectedResult"], "accepted-and-runs")
        self.assertEqual(policy["outerWrapper"]["expectedResult"], "accepted-and-runs")
        self.assertEqual(policy["baseline"]["reviewStatus"], "passed-pr-tier")
        self.assertEqual(policy["outerWrapper"]["reviewStatus"], "passed-pr-tier")
        closures = json.loads(CLOSURES.read_text(encoding="utf-8"))
        for layer in ("baseline", "outerWrapper"):
            self.assertEqual(
                closures["projects"]["nodejs"][layer]["reviewStatus"],
                "passed-pr-tier",
            )
            self.assertEqual(closures["projects"]["nodejs"][layer]["expectedResult"], "accepted-and-runs")
        self.assertFalse(self.lock["runtimeEvidence"])
        self.assertEqual(self.lock["compatibilityStatus"], "not-established")

    def test_nodejs_26_14_icu_soname_is_provided_by_the_locked_icu_archive(self) -> None:
        node = next(item for item in self.lock["packages"] if item["name"] == "nodejs")
        icu = next(item for item in self.lock["packages"] if item["name"] == "libicu")
        self.assertIn("libicu", node["dependencies"]["Depends"].split(", "))
        self.assertEqual(icu["version"], "79.1")
        self.assertEqual(icu["filename"], "pool/main/libi/libicu/libicu_79.1_aarch64.deb")
        self.assertEqual(icu["localFilename"], "libicu_79.1_aarch64.deb")
        self.assertEqual(icu["sizeBytes"], 10312036)
        self.assertEqual(
            icu["sha256"],
            "83c980a010e957738e3567127801d66a1b9bd7e404a4fda98788048ee57d606c",
        )
        self.assertEqual(icu["dependencies"]["Depends"], "libc++")
        self.assertEqual(
            icu["url"],
            "https://packages-cf.termux.dev/apt/termux-main/"
            "pool/main/libi/libicu/libicu_79.1_aarch64.deb",
        )

    def test_nodejs_loader_closure_records_each_direct_soname_and_version_need(self) -> None:
        closure = self.lock["loaderDependencyClosure"]
        self.assertEqual(
            closure["sourceArtifactSha256"],
            "c5583b41fc658e14f928d7623fc584c415b95dc0b9a9b7c5fee9f79d81461c37",
        )
        providers = {entry["soname"]: entry["provider"] for entry in closure["directNeeded"]}
        self.assertEqual(
            providers,
            {
                "libz.so.1": {"kind": "base-package", "name": "zlib", "version": "1.3.2"},
                "libcares.so": {"kind": "locked-package", "name": "c-ares", "version": "1.34.9"},
                "libsqlite3.so": {"kind": "locked-package", "name": "libsqlite", "version": "3.55.0"},
                "libffi.so": {"kind": "base-package", "name": "libffi", "version": "3.8.0"},
                "libcrypto.so.3": {"kind": "base-package", "name": "openssl", "version": "1:3.6.3"},
                "libssl.so.3": {"kind": "base-package", "name": "openssl", "version": "1:3.6.3"},
                "libicui18n.so.79": {"kind": "locked-package", "name": "libicu", "version": "79.1"},
                "libicuuc.so.79": {"kind": "locked-package", "name": "libicu", "version": "79.1"},
                "libc.so": {"kind": "base-image", "imageId": self.lock["baseImage"]["id"]},
                "libm.so": {"kind": "base-image", "imageId": self.lock["baseImage"]["id"]},
                "libdl.so": {"kind": "base-image", "imageId": self.lock["baseImage"]["id"]},
                "libc++_shared.so": {"kind": "locked-package", "name": "libc++", "version": "30"},
            },
        )
        self.assertEqual(
            closure["versionNeeds"],
            [
                {"file": "libffi.so", "versions": ["LIBFFI_BASE_8.0", "LIBFFI_CLOSURE_8.0"]},
                {"file": "libcrypto.so.3", "versions": ["OPENSSL_3.0.0", "OPENSSL_3.2.0", "OPENSSL_3.4.0", "OPENSSL_3.5.0"]},
                {"file": "libssl.so.3", "versions": ["OPENSSL_3.0.0", "OPENSSL_3.2.0"]},
                {"file": "libc.so", "versions": ["LIBC", "LIBC_N"]},
                {"file": "libm.so", "versions": ["LIBC"]},
                {"file": "libdl.so", "versions": ["LIBC"]},
            ],
        )

    def test_refreshed_termux_package_archives_match_the_reviewed_index_records(self) -> None:
        self.assertEqual(
            self.lock["packageIndex"],
            {
                "url": "https://packages-cf.termux.dev/apt/termux-main/dists/stable/main/binary-aarch64/Packages.gz",
                "sha256": "34b373c05d7e0a7ad84216fcddb21b8bbe51e0321168e2303afc8deb5d865709",
                "sizeBytes": 745372,
            },
        )
        rows = {item["name"]: item for item in self.lock["packages"]}
        expected = {
            "c-ares": ("1.34.9", 200208, "623d84855e176f3f2a415d24c0e1d2f529356f4b5439bb3313e6d7ff0da4585c"),
            "libc++": ("30", 341604, "53d0b84a7ba7459024257cb94d5b136fe13ef858567f65a8064b35950799f2ca"),
            "libsqlite": ("3.55.0", 691112, "0c8374c392f60b43eb61437dae1b30d1a45807960a6b80f356a398b6b722ea3a"),
            "npm": ("12.2.3", 2072908, "b867b6d931c1e6e44e3d038332dd85a0cb7b181690bc82b7f63b5f91e2b95e17"),
        }
        for name, (version, size_bytes, sha256) in expected.items():
            with self.subTest(package=name):
                self.assertEqual(rows[name]["version"], version)
                self.assertEqual(rows[name]["sizeBytes"], size_bytes)
                self.assertEqual(rows[name]["sha256"], sha256)
        self.assertEqual(
            rows["libsqlite"]["filename"],
            "pool/main/libs/libsqlite/libsqlite_3.55.0_aarch64.deb",
        )
        self.assertEqual(
            rows["libsqlite"]["url"],
            "https://packages-cf.termux.dev/apt/termux-main/"
            "pool/main/libs/libsqlite/libsqlite_3.55.0_aarch64.deb",
        )
        self.assertEqual(rows["libsqlite"]["dependencies"]["Depends"], "zlib")
        self.assertEqual(
            self.lock["basePackageOverrides"],
            [{
                "package": "libc++",
                "baseVersion": "29",
                "lockedVersion": "30",
                "soname": "libc++_shared.so",
                "requiredSymbol": "_ZNSt6__ndk113__hash_memoryEPKvm",
                "evidence": "run-48059085142-linker-diagnostic-and-libc++-30-dynsym-export",
            }],
        )

    def test_elf_dependency_validator_rejects_a_direct_soname_without_a_closure_provider(self) -> None:
        dynamic = """Dynamic section at offset 0x100 contains 2 entries:
  Tag        Type                         Name/Value
 0x0000000000000001 (NEEDED)             Shared library: [libz.so.1]
 0x0000000000000001 (NEEDED)             Shared library: [libghost.so]
"""
        version_needs = """Version needs section '.gnu.version_r' contains 0 entries:
"""
        errors = self.module.validate_elf_dependency_texts(dynamic, version_needs, self.lock)
        self.assertTrue(any("libghost.so" in error and "no locked provider" in error for error in errors), errors)

    def test_elf_dependency_validator_accepts_retained_node_version_needs(self) -> None:
        dynamic = """Dynamic section at offset 0x100 contains 12 entries:
  Tag        Type                         Name/Value
 0x0000000000000001 (NEEDED)             Shared library: [libz.so.1]
 0x0000000000000001 (NEEDED)             Shared library: [libcares.so]
 0x0000000000000001 (NEEDED)             Shared library: [libsqlite3.so]
 0x0000000000000001 (NEEDED)             Shared library: [libffi.so]
 0x0000000000000001 (NEEDED)             Shared library: [libcrypto.so.3]
 0x0000000000000001 (NEEDED)             Shared library: [libssl.so.3]
 0x0000000000000001 (NEEDED)             Shared library: [libicui18n.so.79]
 0x0000000000000001 (NEEDED)             Shared library: [libicuuc.so.79]
 0x0000000000000001 (NEEDED)             Shared library: [libc.so]
 0x0000000000000001 (NEEDED)             Shared library: [libm.so]
 0x0000000000000001 (NEEDED)             Shared library: [libdl.so]
 0x0000000000000001 (NEEDED)             Shared library: [libc++_shared.so]
"""
        version_needs = """Version needs section '.gnu.version_r' contains 6 entries:
  000000: Version: 1  File: libffi.so  Cnt: 2
  0x0060:   Name: LIBFFI_BASE_8.0  Flags: none  Version: 7
  0x0070:   Name: LIBFFI_CLOSURE_8.0  Flags: none  Version: 8
  0x0010: Version: 1  File: libcrypto.so.3  Cnt: 4
  0x0080:   Name: OPENSSL_3.0.0  Flags: none  Version: 4
  0x0090:   Name: OPENSSL_3.2.0  Flags: none  Version: 11
  0x00a0:   Name: OPENSSL_3.4.0  Flags: none  Version: 12
  0x00b0:   Name: OPENSSL_3.5.0  Flags: none  Version: 13
  0x0020: Version: 1  File: libssl.so.3  Cnt: 2
  0x00c0:   Name: OPENSSL_3.0.0  Flags: none  Version: 9
  0x00d0:   Name: OPENSSL_3.2.0  Flags: none  Version: 10
  0x0030: Version: 1  File: libc.so  Cnt: 2
  0x00e0:   Name: LIBC  Flags: none  Version: 2
  0x00f0:   Name: LIBC_N  Flags: none  Version: 6
  0x0040: Version: 1  File: libm.so  Cnt: 1
  0x0100:   Name: LIBC  Flags: none  Version: 5
  0x0050: Version: 1  File: libdl.so  Cnt: 1
  0x0110:   Name: LIBC  Flags: none  Version: 3
"""
        errors = self.module.validate_elf_dependency_texts(dynamic, version_needs, self.lock)
        self.assertEqual(errors, [])

    def test_runtime_closure_anchors_the_reviewed_lock_digest(self) -> None:
        closures = json.loads(CLOSURES.read_text(encoding="utf-8"))
        bionic = closures["runtimes"]["bionic"]
        self.assertEqual(
            bionic["nodejsLockSha256"],
            self.module.lock_file_sha256(LOCK),
        )
        result = subprocess.run(
            [sys.executable, str(VALIDATOR), str(LOCK), "--manifest", str(MANIFEST), "--expected-sha256", bionic["nodejsLockSha256"]],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)

    def test_runtime_closure_identity_is_bound_to_the_reviewed_lock(self) -> None:
        for field, value in (
            ("image", "termux/termux-docker:latest"),
            ("imageId", "sha256:" + "0" * 64),
            ("loader", "/system/bin/other-linker"),
        ):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                closure = json.loads(CLOSURES.read_text(encoding="utf-8"))
                closure["runtimes"]["bionic"][field] = value
                path = Path(directory) / "runtime-closures.json"
                path.write_text(json.dumps(closure), encoding="utf-8")
                result = subprocess.run(
                    [sys.executable, str(ROOT / "scripts/validate-runtime-closures.py"), str(path), str(MANIFEST)],
                    cwd=ROOT,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(field, result.stderr)

    def test_changed_package_hash_url_size_architecture_and_dependency_fail(self) -> None:
        mutations = (
            ("sha256", "0" * 64, "package nodejs sha256"),
            ("url", "https://packages-cf.termux.dev/apt/termux-main/other.deb", "package nodejs url"),
            ("sizeBytes", 1, "package nodejs sizeBytes"),
            ("architecture", "amd64", "package nodejs architecture"),
        )
        for field, value, marker in mutations:
            with self.subTest(field=field):
                document = copy.deepcopy(self.lock)
                node = next(item for item in document["packages"] if item["name"] == "nodejs")
                node[field] = value
                errors = self.module.validate_lock_document(document, manifest=self.manifest)
                self.assertTrue(any(marker in error for error in errors), errors)

        document = copy.deepcopy(self.lock)
        node = next(item for item in document["packages"] if item["name"] == "nodejs")
        node["dependencies"]["Depends"] = "libc++ | ${unsupported:subst}"
        errors = self.module.validate_lock_document(document, manifest=self.manifest)
        self.assertTrue(any("unsupported dependency syntax" in error for error in errors), errors)

        wrong_runpath = copy.deepcopy(self.lock)
        wrong_runpath["execution"]["runpath"] = "$ORIGIN/../lib"
        runpath_errors = self.module.validate_lock_document(wrong_runpath, manifest=self.manifest)
        self.assertTrue(any("execution runpath" in error for error in runpath_errors), runpath_errors)

        wrong_artifact = copy.deepcopy(self.manifest)
        project = next(item for item in wrong_artifact["corpus"]["projects"] if item["projectId"] == "nodejs")
        project["provenance"]["artifactPath"] = "data/data/com.termux/files/usr/bin/other"
        artifact_errors = self.module.validate_lock_document(self.lock, manifest=wrong_artifact)
        self.assertTrue(any("manifest Node.js artifactPath" in error for error in artifact_errors), artifact_errors)

    def test_missing_base_provider_fails_the_depends_closure(self) -> None:
        document = copy.deepcopy(self.lock)
        document["basePackageInventory"]["packages"] = [
            package
            for package in document["basePackageInventory"]["packages"]
            if package["name"] != "libffi"
        ]
        document["basePackageInventory"]["count"] = 85
        document["basePackageInventory"]["sha256"] = self.module.inventory_sha256(document["basePackageInventory"]["packages"])
        errors = self.module.validate_lock_document(document, manifest=self.manifest)
        self.assertTrue(any("no locked provider for libffi" in error for error in errors), errors)

    def test_runner_uses_direct_archives_and_data_only_extraction(self) -> None:
        source = (ROOT / "scripts/bionic_node_runner.py").read_text(encoding="utf-8")
        entrypoint = RUNNER.read_text(encoding="utf-8")
        self.assertIn("--source-archive", source)
        self.assertIn("--max-filesize", source)
        self.assertIn('"$PREFIX/bin/bash" -o pipefail -c', source)
        self.assertIn(
            'dpkg-deb --fsys-tarfile "$archive" |\n  tar --extract --file=- --directory="$stage_dir" '
            "--no-overwrite-dir --no-same-owner --no-same-permissions --touch",
            source,
        )
        self.assertIn('merge_list_file="${stage_dir}.merge-list"', source)
        self.assertIn('replace_list_file="${stage_dir}.replace-list"', source)
        self.assertIn(
            'rm -rf -- "$stage_dir" "$merge_list_file" "$replace_list_file" "$tar_error_file"',
            source,
        )
        self.assertIn('prepare_replace_list', source)
        self.assertIn('xargs -0 -r rm -f -- < "$replace_list_file"', source)
        self.assertIn(
            'tar --create --file=- --directory="$stage_dir" --null '
            '--no-recursion --files-from="$merge_list_file" |',
            source,
        )
        self.assertNotIn('tar --create --file=- --directory="$stage_dir" . |', source)
        self.assertIn(
            'tar --extract --file=- --directory="$root_prefix" --no-overwrite-dir '
            '--no-same-owner --same-permissions --touch',
            source,
        )
        self.assertIn('find "$stage_dir" -mindepth 1 -print0 | validate_stage', source)
        self.assertIn('validate_destination_parent', source)
        self.assertNotIn('cat -- "$entry" > "$destination"', source)
        self.assertNotIn('cp -- "$entry" "$destination"', source)
        self.assertNotIn('stat -c "%a" -- "$entry"', source)
        self.assertNotIn("dpkg-deb --extract", source)
        self.assertIn('"--network", "none"', source)
        self.assertIn('"--user", "1000:1000"', source)
        self.assertIn("outer-path-preserving", source)
        self.assertIn("behaviorEquivalent", source)
        self.assertIn('"baseline"', source)
        self.assertIn('"outer"', source)
        self.assertNotIn("apt-get", source)
        self.assertNotIn("dpkg -i", source)
        self.assertIn("_reap_container", source)
        self.assertIn('"stop", "--time", "1"', source)
        self.assertIn('"wait"', source)
        self.assertIn('"rm", "--force"', source)
        self.assertIn("bionic_node_runner.py", entrypoint)
        self.assertNotIn("/artifacts", source)

    def test_capture_and_replay_use_the_same_canonical_package_query(self) -> None:
        capture = (ROOT / "scripts/capture-bionic-node-closure.py").read_text(encoding="utf-8")
        runner = (ROOT / "scripts/bionic_node_runner.py").read_text(encoding="utf-8")
        self.assertIn("${Package}", capture)
        self.assertIn("${Package}", runner)
        self.assertIn("${Architecture}", capture)
        self.assertIn("${Architecture}", runner)
        self.assertNotIn("${binary:Package}", capture)
        self.assertNotIn("${binary:Package}", runner)

    def test_locked_argv_hash_and_policy_gate_align_with_the_manifest(self) -> None:
        execution = self.lock["execution"]
        self.assertEqual(execution["argv"], [execution["artifactPath"], "--version"])
        self.assertEqual(execution["loader"], "/system/bin/linker64")
        self.assertEqual(execution["ldLibraryPath"], "/data/data/com.termux/files/usr/lib")
        self.assertEqual(execution["environment"], {
            "PATH": "/data/data/com.termux/files/usr/bin:/system/bin:/usr/bin",
            "HOME": "/tmp",
            "LD_LIBRARY_PATH": "/data/data/com.termux/files/usr/lib",
        })
        self.assertEqual(execution["shell"], "/data/data/com.termux/files/usr/bin/sh")
        self.assertEqual(execution["outerMode"], "outer-path-preserving")
        self.assertEqual(execution["expectedStatus"], 0)
        self.assertEqual(execution["runpath"], "/data/data/com.termux/files/usr/lib")
        node = next(project for project in self.manifest["corpus"]["projects"] if project["projectId"] == "nodejs")
        self.assertEqual(node["executionPolicy"]["baseline"]["expectedResult"], "accepted-and-runs")
        self.assertEqual(node["executionPolicy"]["outerWrapper"]["expectedResult"], "accepted-and-runs")
        self.assertEqual(node["executionPolicy"]["outerWrapper"]["mode"], "outer-path-preserving")
        changed_manifest = copy.deepcopy(self.manifest)
        changed_node = next(item for item in changed_manifest["corpus"]["projects"] if item["projectId"] == "nodejs")
        changed_node["executionPolicy"]["isolation"]["outputBytes"] += 1
        errors = self.module.validate_lock_document(self.lock, manifest=changed_manifest)
        self.assertTrue(any("isolation outputBytes" in error for error in errors), errors)

    def test_schema_accepts_real_bionic_container_protocol(self) -> None:
        spec = importlib.util.spec_from_file_location("real_sample_schema", SCHEMA)
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        schema = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = schema
        spec.loader.exec_module(schema)
        value = {
            "schemaVersion": 2,
            "producer": "run-bionic-node-sample.sh",
            "runtime": "bionic",
            "attempted": True,
            "helperStatus": None,
            "targetStatus": 0,
            "readinessSeen": True,
            "outcome": "target-exit",
            "containerStatus": 0,
            "dockerStatus": 0,
            "cleanupContainerStatus": 0,
            "timeoutSeconds": 30,
            "outputLimitBytes": 1048576,
            "outputBytes": 8,
            "memoryBytes": 536870912,
            "processLimit": 32,
            "lockSha256": self.module.lock_file_sha256(LOCK),
            "pathMode": "outer-path-preserving",
            "pathPolicy": "absolute-dt-runpath-preserved",
            "runpath": "/data/data/com.termux/files/usr/lib",
            "runpathVerified": True,
            "protocolAuthority": "host-generated-after-docker-inspect",
            "cleanupAuthority": "host-generated-after-docker-inspect",
            "allNamedContainersReaped": True,
        }
        self.assertEqual(schema.validate_isolation_result(value), [])

    def test_lock_cli_rejects_changed_lock_digest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "lock.json"
            document = copy.deepcopy(self.lock)
            document["packages"][0]["sizeBytes"] += 1
            path.write_text(json.dumps(document), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(VALIDATOR), str(path), "--manifest", str(MANIFEST)],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("package c-ares sizeBytes", result.stderr)


if __name__ == "__main__":
    unittest.main()
