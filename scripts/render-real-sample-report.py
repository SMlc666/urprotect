#!/usr/bin/env python3
"""Render bounded aggregate reports from public real-sample evidence.

The report groups by ``identityKey`` rather than libc/build variants and keeps
registry-only baseline output separate from CI observations.  It never reads
or copies an acquired ELF; only normalized JSON evidence is consumed.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from real_sample_schema import (  # noqa: E402
    FIRST_FAILURE_LAYERS,
    LAYERS,
    RESULTS,
    STATIC_RESULTS,
    diagnostic_code,
    effective_execution_policy,
    first_failure_layer,
    observed_features,
)
from real_sample_symbol_inventory import (  # noqa: E402
    DEFAULT_SYMBOL_INVENTORY_TIMEOUT_SECONDS,
    MAX_SYMBOL_INVENTORY_OUTPUT_BYTES,
    MAX_SYMBOL_INVENTORY_RECORDS,
)

REPORT_SCHEMA_VERSION = 2
THRESHOLD_PERCENT = 5.0
MAX_PROJECTS = 1000
SHA256 = re.compile(r"^[0-9a-f]{64}$")


class ReportError(Exception):
    """The retained evidence cannot be normalized into an aggregate."""


def load(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return default


def load_required(path: Path, label: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ReportError(f"could not read {label} {path}: {error}") from error


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, nargs="?", default=Path("fixtures/real-samples/manifest.json"))
    parser.add_argument("--tier", required=True, choices=("pr", "nightly", "release"))
    parser.add_argument("--artifact-root", type=Path)
    parser.add_argument("--runtime-closures", type=Path)
    parser.add_argument(
        "--protection-policy",
        type=Path,
        default=Path("fixtures/real-samples/protection-policy.json"),
    )
    parser.add_argument("--output-json", type=Path)
    parser.add_argument("--output-markdown", type=Path)
    parser.add_argument(
        "--dispositions",
        type=Path,
        default=Path("fixtures/real-samples/feature-dispositions.json"),
        help="reviewed roadmap dispositions for aggregate features",
    )
    parser.add_argument(
        "--require-evidence",
        action="store_true",
        help="fail when a project lacks CI result/fingerprint evidence",
    )
    parser.add_argument(
        "--registry-only",
        action="store_true",
        help="render a metadata-only baseline and never read per-project evidence",
    )
    return parser.parse_args()


def as_mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def counter_json(counter: Counter[str]) -> dict[str, int]:
    return {key: counter[key] for key in sorted(counter)}


def percent(count: int, total: int) -> float:
    return round((count * 100.0 / total), 2) if total else 0.0


def disposition_for(
    feature: str,
    dispositions: dict[str, Any],
) -> dict[str, Any]:
    value = dispositions.get(feature)
    if isinstance(value, dict):
        status = value.get("status")
        reason = value.get("reason")
        if isinstance(status, str) and isinstance(reason, str) and reason.strip():
            return {
                "status": status,
                "reason": reason,
                "source": value.get("source", "reviewed-feature-dispositions"),
            }
    # A newly observed feature is recorded as deferred rather than silently
    # promoted.  It remains visible to the next review wave and never changes
    # a product support status.
    return {
        "status": "deferred",
        "reason": "Observed after the registry disposition freeze; queue for the next evidence review wave.",
        "source": "aggregate-default",
    }


def declared_fingerprint(project: dict[str, Any]) -> dict[str, Any]:
    value = project.get("featureFingerprint")
    return value if isinstance(value, dict) else {}


def project_identity(project: dict[str, Any]) -> tuple[str, str]:
    project_id = project.get("projectId")
    identity = project.get("identityKey")
    if not isinstance(project_id, str) or not project_id:
        raise ReportError("manifest project has no projectId")
    if not isinstance(identity, str) or not identity:
        raise ReportError(f"{project_id} has no identityKey")
    return project_id, identity


def expected_layers(
    project: dict[str, Any],
    closures: dict[str, Any] | None = None,
    tier: str = "pr",
) -> dict[str, dict[str, Any]]:
    policy = effective_execution_policy(project, tier)
    values: dict[str, dict[str, Any]] = {}
    for layer in LAYERS:
        declaration = as_mapping(policy.get(layer))
        expected = declaration.get("expectedResult", "environment-unavailable")
        if layer == "static" and expected not in STATIC_RESULTS:
            raise ReportError(
                f"{project.get('projectId', '<unknown>')}: static policy uses execution result {expected!r}"
            )
        # Registry-only output is metadata, not an execution oracle. Static
        # validation is the one non-process fact represented as ``validated``;
        # dynamic layers use an explicit non-success placeholder.
        actual = "validated" if layer == "static" else "not-applicable"
        values[layer] = {
            "expected": expected,
            "actual": actual,
            "status": "metadata-only",
            "actualSource": "registry-baseline",
            "reason": (
                "Registry metadata records structural validation; no process was executed."
                if layer == "static"
                else "Metadata-only registry baseline; no process was executed for this layer."
            ),
        }
    if closures is not None:
        runtime = as_mapping(project.get("target")).get("runtime")
        project_policies = as_mapping(closures.get("projects"))
        project_id = project.get("projectId")
        project_override = project_policies.get(project_id)
        closure_policy = project_override if isinstance(project_override, dict) else project_policies.get("*")
        if runtime in {"glibc", "musl", "bionic"} and isinstance(closure_policy, dict):
            declared_policy = effective_execution_policy(project, tier)
            for layer in ("baseline", "outerWrapper", "hostContext"):
                declared = as_mapping(declared_policy.get(layer))
                declaration = as_mapping(closure_policy.get(layer))
                closure_result = declaration.get("expectedResult")
                registry_result = values[layer]["expected"]
                if declared.get("applicable") is False or registry_result == "not-applicable":
                    continue
                # A wildcard closure describes execution mechanics; it cannot
                # promote an explicit registry environment boundary. A
                # project-specific closure is an intentional per-sample override.
                if (
                    not isinstance(project_override, dict)
                    and registry_result == "environment-unavailable"
                    and closure_result == "accepted-and-runs"
                ):
                    continue
                if isinstance(closure_result, str):
                    values[layer]["expected"] = closure_result
    return values


def load_project_evidence(
    artifact_root: Path,
    project: dict[str, Any],
    *,
    registry_only: bool,
    require_evidence: bool,
    closures: dict[str, Any] | None,
    tier: str,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    project_id, _ = project_identity(project)
    if registry_only:
        return expected_layers(project, closures, tier), declared_fingerprint(project), "registry-baseline"
    sample_root = artifact_root / project_id
    result_path = sample_root / "result.json"
    fingerprint_path = sample_root / "elf-fingerprint.json"
    result = load(result_path, {})
    fingerprint = load(fingerprint_path, {})
    if require_evidence and (not isinstance(result, dict) or not isinstance(fingerprint, dict)):
        raise ReportError(f"{project_id}: result.json and elf-fingerprint.json are required")
    policy = effective_execution_policy(project, tier)
    if isinstance(result, dict) and isinstance(result.get("layers"), dict):
        layers: dict[str, Any] = {}
        for layer in LAYERS:
            value = result["layers"].get(layer)
            if isinstance(value, dict):
                layers[layer] = value
            else:
                layers[layer] = {
                    "expected": as_mapping(policy.get(layer)).get("expectedResult"),
                    "actual": "environment-unavailable",
                    "status": "failed",
                    "reason": "Layer result is missing from retained evidence.",
                }
    else:
        if require_evidence:
            raise ReportError(f"{project_id}: result.json has no layers")
        layers = expected_layers(project, closures, tier)
    if not isinstance(fingerprint, dict) or not fingerprint:
        if require_evidence:
            raise ReportError(f"{project_id}: fingerprint evidence is missing")
        return layers, declared_fingerprint(project), "registry-baseline"
    return layers, fingerprint, "ci-evidence"


def feature_observation(
    project: dict[str, Any], fingerprint: dict[str, Any], source: str
) -> list[str]:
    features = set(observed_features(fingerprint))
    if source == "registry-baseline":
        # Registry fields are immutable identity invariants, not inferred
        # feature support.  They are useful for the baseline only when clearly
        # labeled as declared metadata.
        for field, value in (
            ("elf.class", fingerprint.get("elfClass")),
            ("elf.data", fingerprint.get("data")),
            ("elf.machine", fingerprint.get("machine")),
        ):
            if isinstance(value, str) and value:
                features.add(f"{field}.{value}")
    return sorted(features)[:512]


def build_report(
    manifest: dict[str, Any],
    projects: list[dict[str, Any]],
    tier: str,
    artifact_root: Path,
    dispositions: dict[str, Any],
    *,
    registry_only: bool,
    require_evidence: bool,
    closures: dict[str, Any] | None,
) -> dict[str, Any]:
    if len(projects) > MAX_PROJECTS:
        raise ReportError(f"registry contains more than {MAX_PROJECTS} projects")
    corpus = as_mapping(manifest.get("corpus"))
    required_count = corpus.get("requiredProjectCount", len(projects))
    target_count = corpus.get("targetProjectCount", 100)
    if not isinstance(required_count, int) or required_count <= 0:
        raise ReportError("manifest corpus.requiredProjectCount must be a positive integer")
    if not isinstance(target_count, int) or target_count < required_count:
        raise ReportError("manifest corpus.targetProjectCount must cover the locked registry")

    layer_counts: dict[str, Counter[str]] = defaultdict(Counter)
    producer_counts: Counter[str] = Counter()
    runtime_counts: Counter[str] = Counter()
    loader_counts: Counter[str] = Counter()
    page_size_counts: Counter[str] = Counter()
    result_counts: Counter[str] = Counter()
    diagnostic_counts: Counter[str] = Counter()
    feature_projects: dict[str, set[str]] = defaultdict(set)
    feature_identities: dict[str, set[str]] = defaultdict(set)
    feature_variants: dict[str, set[str]] = defaultdict(set)
    feature_producers: dict[str, Counter[str]] = defaultdict(Counter)
    feature_runtimes: dict[str, Counter[str]] = defaultdict(Counter)
    feature_failures: dict[str, Counter[str]] = defaultdict(Counter)
    feature_diagnostics: dict[str, Counter[str]] = defaultdict(Counter)
    declared_feature_counts: Counter[str] = Counter()
    first_failure_counts: Counter[str] = Counter()
    records: list[dict[str, Any]] = []
    first_failures: list[dict[str, Any]] = []
    unexpected: list[dict[str, Any]] = []
    seen_projects: set[str] = set()
    seen_identities: dict[str, list[str]] = defaultdict(list)
    observation_sources: Counter[str] = Counter()

    for project in projects:
        if not isinstance(project, dict):
            raise ReportError("manifest corpus.projects contains a non-object")
        project_id, identity = project_identity(project)
        if project_id in seen_projects:
            raise ReportError(f"duplicate projectId in aggregate input: {project_id}")
        seen_projects.add(project_id)
        normalized_identity = identity.casefold()
        seen_identities[normalized_identity].append(project_id)
        target = as_mapping(project.get("target"))
        runtime = str(target.get("runtime", "unknown"))
        loader = str(target.get("loader", "unknown"))
        declared = declared_fingerprint(project)
        declared_tags = declared.get("expectedFeatureTags", [])
        if isinstance(declared_tags, list):
            for value in declared_tags[:256]:
                if isinstance(value, str):
                    declared_feature_counts[value] += 1
        layers, fingerprint, source = load_project_evidence(
            artifact_root,
            project,
            registry_only=registry_only,
            require_evidence=require_evidence,
            closures=closures,
            tier=tier,
        )
        observation_sources[source] += 1
        runtime_value = str(fingerprint.get("runtime", runtime))
        producer = str(fingerprint.get("producer", declared.get("producer", "unknown")))
        loader_value = str(fingerprint.get("loader", fingerprint.get("interpreter", loader) or "unknown"))
        page_size_value = fingerprint.get("pageSize", target.get("pageSize", "unknown"))
        page_size = str(page_size_value if page_size_value is not None else "unknown")
        producer_counts[producer] += 1
        runtime_counts[runtime_value] += 1
        loader_counts[loader_value] += 1
        page_size_counts[page_size] += 1

        feature_list = feature_observation(project, fingerprint, source)
        for feature in feature_list:
            feature_projects[feature].add(project_id)
            feature_identities[feature].add(normalized_identity)
            feature_variants[feature].add(project_id)
            feature_producers[feature][producer] += 1
            feature_runtimes[feature][runtime_value] += 1

        for layer in LAYERS:
            value = layers.get(layer)
            value = value if isinstance(value, dict) else {}
            expected = value.get("expected")
            actual = value.get("actual", "environment-unavailable")
            if layer == "static" and actual not in STATIC_RESULTS:
                raise ReportError(
                    f"{project_id}: retained static result uses execution result {actual!r}"
                )
            layer_counts[layer][str(actual)] += 1
            if isinstance(actual, str):
                result_counts[actual] += 1
            code = diagnostic_code(layer, value)
            if code:
                diagnostic_counts[code] += 1
            if expected != actual:
                unexpected.append(
                    {
                        "projectId": project_id,
                        "identityKey": identity,
                        "layer": layer,
                        "expected": expected,
                        "actual": actual,
                        "diagnostic": code,
                        "artifact": f"{project_id}/result.json",
                    }
                )
            if code:
                for feature in feature_list:
                    feature_diagnostics[feature][code] += 1

        explicit_failure = None
        result_path = artifact_root / project_id / "result.json"
        result_evidence: dict[str, Any] = {}
        if not registry_only:
            loaded_result = load(result_path, {})
            if isinstance(loaded_result, dict):
                result_evidence = loaded_result
                explicit_failure = loaded_result.get("firstFailureLayer")
        # Aggregate first-failure state is derived from the retained layer
        # outcomes.  The result-level field is retained for early acquisition /
        # fingerprint diagnostics, but it cannot override a passing or later
        # layer with an arbitrary valid taxonomy value.
        failure = first_failure_layer(layers)
        if failure is None and explicit_failure in {"acquisition", "fingerprint", "parse-model"}:
            fingerprint_error = isinstance(fingerprint, dict) and "error" in fingerprint
            if fingerprint_error:
                failure = explicit_failure
        if failure:
            first_failure_counts[failure] += 1
            failure_record = {
                "projectId": project_id,
                "identityKey": identity,
                "firstFailureLayer": failure,
                "artifact": f"{project_id}/result.json",
            }
            first_failures.append(failure_record)
            for feature in feature_list:
                feature_failures[feature][failure] += 1
        records.append(
            {
                "projectId": project_id,
                "identityKey": identity,
                "runtime": runtime_value,
                "loader": loader_value,
                "producer": producer,
                "pageSize": page_size,
                "fingerprintSource": source,
                "features": feature_list,
                "artifact": f"{project_id}/result.json",
                "artifactSha256": result_evidence.get("artifactSha256") if result_evidence else None,
                "sourceArtifactSha256": result_evidence.get("sourceArtifactSha256") if result_evidence else None,
                "runtimeArtifactSha256": result_evidence.get("runtimeArtifactSha256") if result_evidence else None,
                "firstFailureLayer": failure,
                "layers": {layer: layers.get(layer, {}) for layer in LAYERS},
            }
        )

    identity_count = len(seen_identities)
    if identity_count == 0:
        raise ReportError("aggregate input has no project identities")
    feature_histogram: list[dict[str, Any]] = []
    for feature in sorted(feature_identities):
        identity_total = len(feature_identities[feature])
        identity_percent = percent(identity_total, identity_count)
        feature_histogram.append(
            {
                "feature": feature,
                "identityCount": identity_total,
                "identityPercent": identity_percent,
                "identityKeys": sorted(feature_identities[feature]),
                "projectIds": sorted(feature_projects[feature]),
                "variants": sorted(feature_variants[feature]),
                "producerCoverage": counter_json(feature_producers[feature]),
                "runtimeCoverage": counter_json(feature_runtimes[feature]),
                "firstFailureLayers": counter_json(feature_failures[feature]),
                "diagnostics": counter_json(feature_diagnostics[feature]),
                "thresholdTriggered": identity_percent >= THRESHOLD_PERCENT,
                "disposition": disposition_for(feature, dispositions),
            }
        )

    current_count = len(projects)
    return {
        "schemaVersion": REPORT_SCHEMA_VERSION,
        "tier": tier,
        "evidenceMode": "registry-baseline" if registry_only else "ci-evidence",
        "observationSources": counter_json(observation_sources),
        "requiredProjectCount": required_count,
        "observedProjectCount": current_count,
        "identityCount": identity_count,
        "projectIds": sorted(seen_projects),
        "identityKeys": sorted(seen_identities),
        "coverage": {
            "approvedTargetProjectCount": target_count,
            "currentIdentityCount": identity_count,
            "shortfall": max(0, target_count - identity_count),
        },
        "layerCounts": {layer: counter_json(layer_counts[layer]) for layer in LAYERS},
        "firstFailureLayers": counter_json(first_failure_counts),
        "firstFailures": sorted(first_failures, key=lambda item: item["projectId"]),
        "runtimeCoverage": counter_json(runtime_counts),
        "loaderCoverage": counter_json(loader_counts),
        "pageSizeCoverage": counter_json(page_size_counts),
        "producerCoverage": counter_json(producer_counts),
        "diagnosticCoverage": counter_json(diagnostic_counts),
        "resultClassification": counter_json(result_counts),
        "featureCoverage": {
            item["feature"]: item["identityCount"] for item in feature_histogram
        },
        "featureHistogram": feature_histogram,
        "declaredFeatureCoverage": counter_json(declared_feature_counts),
        "unexpectedOutcomes": unexpected,
        "records": records,
        "projectIdentityGroups": {
            identity: sorted(project_ids)
            for identity, project_ids in sorted(seen_identities.items())
        },
    }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def close_function_protection_root(root: Path) -> str:
    if root.is_symlink() or not root.is_dir():
        raise ReportError(f"function-protection root is missing or unsafe: {root}")
    checksum_path = root / "checksums.json"
    checksum_path.unlink(missing_ok=True)
    members: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ReportError(f"function-protection root contains a symlink: {path}")
        if not path.is_file():
            continue
        data = path.read_bytes()
        if not data or len(data) > 16 * 1024 * 1024 or b"\0" in data[:4096]:
            raise ReportError(f"function-protection evidence file is empty, oversized, or binary: {path}")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ReportError(f"function-protection evidence is not UTF-8 text: {path}") from error
        members[path.relative_to(root).as_posix()] = hashlib.sha256(data).hexdigest()
    payload = {"schemaVersion": 1, "files": members}
    root_sha256 = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    payload["rootSha256"] = root_sha256
    checksum_path.write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return root_sha256


def key_value_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return values
    for line in lines:
        key, separator, value = line.partition("=")
        if separator and key and key not in values:
            values[key] = value
    return values


def validate_protection_policy(path: Path) -> dict[str, Any]:
    validator = Path(__file__).resolve().with_name("validate-protection-policy.py")
    try:
        completed = subprocess.run(
            [sys.executable, str(validator), str(path)],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ReportError(f"could not run protection policy validator: {error}") from error
    if completed.returncode != 0:
        raise ReportError(f"protection policy validation failed: {(completed.stderr or completed.stdout).strip()}")
    return load_required(path, "protection policy")


def finalize_function_protection_roots(
    projects: list[dict[str, Any]],
    artifact_root: Path,
    policy: dict[str, Any],
    tier: str,
) -> dict[str, Any]:
    tracked_rows = as_mapping(policy.get("pilotCandidates"))
    project_by_id = {project.get("projectId"): project for project in projects}
    records: list[dict[str, Any]] = []
    project_policies = as_mapping(policy.get("projects"))
    glibc_count = 0
    musl_count = 0
    bionic_count = 0
    for project_id in sorted(tracked_rows):
        project = project_by_id.get(project_id)
        if not isinstance(project, dict):
            raise ReportError(f"tracked project {project_id} is absent from the locked manifest")
        sample_root = artifact_root / project_id
        if sample_root.is_symlink() or not sample_root.is_dir():
            raise ReportError(f"tracked evidence directory is missing or unsafe: {sample_root}")
        provenance = as_mapping(project.get("provenance"))
        target = as_mapping(project.get("target"))
        entry = as_mapping(tracked_rows.get(project_id))
        member_path = provenance.get("artifactPath")
        archive_url = provenance.get("archiveUrl")
        archive_version = provenance.get("version")
        archive_sha256 = provenance.get("archiveSha256")
        runtime = target.get("runtime")
        identity_key = project.get("identityKey")
        if entry.get("memberPath") != member_path or entry.get("runtime") != runtime:
            raise ReportError(f"{project_id}: tracked member/runtime differs from the locked manifest")
        if not all(isinstance(value, str) and value for value in (member_path, archive_url, archive_version, runtime, identity_key)):
            raise ReportError(f"{project_id}: tracked identity/provenance is incomplete")
        if not isinstance(archive_sha256, str) or not SHA256.fullmatch(archive_sha256):
            raise ReportError(f"{project_id}: tracked archive digest is invalid")
        if runtime == "glibc":
            glibc_count += 1
        elif runtime == "musl":
            musl_count += 1
        elif runtime == "bionic":
            bionic_count += 1

        protection_root = sample_root / "function-protection"
        report_path = protection_root / "report.json"
        if report_path.is_file() and not report_path.is_symlink():
            report = load_required(report_path, f"{project_id} function-protection report")
            if not isinstance(report, dict):
                raise ReportError(f"{project_id}: function-protection report must be an object")
        else:
            hashes = key_value_file(sample_root / "hashes.txt")
            result = load(sample_root / "result.json", {})
            source_sha256 = hashes.get("sourceArtifactSha256")
            if not isinstance(source_sha256, str) or not SHA256.fullmatch(source_sha256):
                source_sha256 = result.get("artifactSha256") if isinstance(result, dict) else None
            if isinstance(source_sha256, str) and SHA256.fullmatch(source_sha256):
                raise ReportError(f"{project_id}: acquired tracked ELF is missing its bounded symbol inventory report")
            if protection_root.exists():
                raise ReportError(f"{project_id}: incomplete function-protection root exists without report.json")
            protection_root.mkdir()
            project_policy = as_mapping(project_policies.get(project_id))
            selectors = project_policy.get("selectors", [])
            if not isinstance(selectors, list):
                raise ReportError(f"{project_id}: selectors must be an explicit list")
            failure = {
                "stage": "source-acquisition",
                "diagnostic": {
                    "code": "SourceUnavailable",
                    "message": "No extracted member ELF was available for bounded symbol inventory.",
                },
            }
            write_document = lambda name, value: (protection_root / name).write_text(
                json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8"
            )
            write_document("inventory.json", {
                "schemaVersion": 1,
                "producer": "render-real-sample-report.py",
                "projectId": project_id,
                "memberPath": member_path,
                "archiveUrl": archive_url,
                "archiveVersion": archive_version,
                "archiveSha256": archive_sha256,
                "runtime": runtime,
                "sourceSha256": None,
                "status": "blocked",
                "outputLimitBytes": MAX_SYMBOL_INVENTORY_OUTPUT_BYTES,
                "timeoutSeconds": DEFAULT_SYMBOL_INVENTORY_TIMEOUT_SECONDS,
                "maxFunctionRecords": MAX_SYMBOL_INVENTORY_RECORDS,
                "selectableFunctionCount": 0,
                "symbols": [],
                "failure": failure["diagnostic"],
            })
            write_document("report.json", {
                "schemaVersion": 1,
                "producer": "render-real-sample-report.py",
                "tier": tier,
                "projectId": project_id,
                "identityKey": identity_key,
                "memberPath": member_path,
                "archiveUrl": archive_url,
                "archiveVersion": archive_version,
                "archiveSha256": archive_sha256,
                "runtime": runtime,
                "runtimeClosureSha256": None,
                "sourceSha256": None,
                "passes": entry.get("passes"),
                "candidateRunStatus": "not-started",
                "selection": {
                    "status": "blocked",
                    "requestedSelectors": selectors,
                    "requestedSelectorCount": len(selectors),
                    "uniqueRequestedFunctionCount": 0,
                    "resolutions": [],
                    "firstFailure": failure,
                },
                "functions": [],
                "counts": {
                    "eligible": 0,
                    "attempted": 0,
                    "candidateGenerated": 0,
                    "rejected": 0,
                    "validatedPassed": 0,
                    "validatedFailed": 0,
                    "skipped": 0,
                    "actuallyTransformed": 0,
                },
            })
            report = load_required(report_path, f"{project_id} function-protection report")

        closure_path = sample_root / "runtime-closure.json"
        try:
            closure_digest = sha256_file(closure_path)
        except OSError as error:
            raise ReportError(f"{project_id}: runtime closure evidence is unavailable: {error}") from error
        report["runtimeClosureSha256"] = closure_digest
        if report.get("tier") != tier:
            raise ReportError(f"{project_id}: function-protection tier differs from aggregate tier")
        report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        root_sha256 = close_function_protection_root(protection_root)
        selection = as_mapping(report.get("selection"))
        records.append({
            "projectId": project_id,
            "identityKey": identity_key,
            "memberPath": report.get("memberPath"),
            "selectionStatus": selection.get("status"),
            "requestedSelectorCount": selection.get("requestedSelectorCount"),
            "uniqueRequestedFunctionCount": selection.get("uniqueRequestedFunctionCount"),
            "firstFailure": selection.get("firstFailure"),
            "counts": report.get("counts"),
            "artifact": f"{project_id}/function-protection/report.json",
            "rootSha256": root_sha256,
        })
    return {
        "schemaVersion": 3,
        "trackedProjectCount": len(tracked_rows),
        "glibcProjectCount": glibc_count,
        "muslProjectCount": musl_count,
        "bionicProjectCount": bionic_count,
        "observedProjectCount": len(records),
        "records": records,
    }


def markdown_report(aggregate: dict[str, Any]) -> str:
    current = aggregate["identityCount"]
    target = aggregate["coverage"]["approvedTargetProjectCount"]
    lines = [
        f"# Public real-sample aggregate ({aggregate['tier']})",
        "",
        f"Distinct project identities: **{current}/{target}** "
        f"(shortfall: **{aggregate['coverage']['shortfall']}**).",
        f"Evidence mode: `{aggregate['evidenceMode']}`; report schema: `{aggregate['schemaVersion']}`.",
        "",
        "## First-failure layers",
        "",
        "| Layer | Identity count |",
        "| --- | ---: |",
    ]
    for layer in FIRST_FAILURE_LAYERS:
        lines.append(f"| `{layer}` | {aggregate['firstFailureLayers'].get(layer, 0)} |")
    lines.extend(["", "## Runtime layer outcomes", "", "| Project | Runtime | Layer | Result |", "| --- | --- | --- | --- |"])
    runtime_outcomes = []
    for record in aggregate["records"]:
        for layer in ("baseline", "outerWrapper", "hostContext"):
            outcome = as_mapping(record.get("layers")).get(layer)
            actual = as_mapping(outcome).get("actual")
            if actual != "not-applicable":
                runtime_outcomes.append((record.get("projectId", "unknown"), record.get("runtime", "unknown"), layer, actual))
    for project_id, runtime, layer, actual in sorted(runtime_outcomes):
        lines.append(f"| `{project_id}` | `{runtime}` | `{layer}` | `{actual}` |")
    protection = aggregate.get("functionProtection")
    if isinstance(protection, dict):
        lines.extend([
            "",
            f"## Function-protection tracked rows ({protection.get('trackedProjectCount', 'unknown')} tracked; "
            f"{protection.get('glibcProjectCount', 'unknown')} glibc; "
            f"{protection.get('muslProjectCount', 'unknown')} musl; "
            f"{protection.get('bionicProjectCount', 'unknown')} Bionic)",
            "",
            "| Project | Selection | Unique functions | Eligible | Attempted | Candidate | Rejected | Validated passed | Validated failed | Transformed |",
            "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for record in protection.get("records", []):
            if not isinstance(record, dict):
                continue
            counts = as_mapping(record.get("counts"))
            lines.append(
                f"| `{record.get('projectId', 'unknown')}` | `{record.get('selectionStatus', 'unknown')}` "
                f"| {record.get('uniqueRequestedFunctionCount', 0)} "
                f"| {counts.get('eligible', 0)} | {counts.get('attempted', 0)} "
                f"| {counts.get('candidateGenerated', 0)} | {counts.get('rejected', 0)} "
                f"| {counts.get('validatedPassed', 0)} | {counts.get('validatedFailed', 0)} "
                f"| {counts.get('actuallyTransformed', 0)} |"
            )
    lines.extend(["", "## Feature frequency", "", "| Feature | Identities | Percent | Disposition |", "| --- | ---: | ---: | --- |"])
    for item in aggregate["featureHistogram"]:
        disposition = item["disposition"]["status"]
        lines.append(
            f"| `{item['feature']}` | {item['identityCount']} | "
            f"{item['identityPercent']:.2f}% | `{disposition}` |"
        )
    lines.extend(["", "## Runtime, loader, producer, and page-size coverage", ""])
    for title, key in (
        ("Runtime", "runtimeCoverage"),
        ("Loader", "loaderCoverage"),
        ("Producer", "producerCoverage"),
        ("Page size", "pageSizeCoverage"),
    ):
        lines.extend([f"### {title}", "", "| Value | Identities |", "| --- | ---: |"])
        for value, count in aggregate[key].items():
            lines.append(f"| `{value}` | {count} |")
        lines.append("")
    lines.extend(["## Unexpected outcomes", ""])
    if aggregate["unexpectedOutcomes"]:
        for item in aggregate["unexpectedOutcomes"]:
            lines.append(
                f"- `{item['projectId']}` / `{item['layer']}` expected "
                f"`{item['expected']}` but observed `{item['actual']}` "
                f"(diagnostic `{item.get('diagnostic') or 'none'}`)."
            )
    else:
        lines.append("- None recorded in the aggregate input.")
    lines.extend(
        [
            "",
            "Registry-only baseline facts are labeled metadata; they do not promote product support.",
            "Per-sample evidence is linked by `projectId`; raw archives and binaries are never retained here.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    arguments = parse_args()
    artifact_root = arguments.artifact_root or Path(".artifacts/real-samples") / arguments.tier
    output_json = arguments.output_json or artifact_root / "aggregate.json"
    output_markdown = arguments.output_markdown or artifact_root / "aggregate.md"
    try:
        manifest = load_required(arguments.manifest, "manifest")
        corpus = as_mapping(manifest.get("corpus"))
        raw_projects = corpus.get("projects")
        if not isinstance(raw_projects, list):
            raise ReportError("manifest corpus.projects must be an array")
        projects = [project for project in raw_projects if isinstance(project, dict)]
        dispositions_data = load(arguments.dispositions, {}) if arguments.dispositions else {}
        if isinstance(dispositions_data, dict):
            dispositions = as_mapping(dispositions_data.get("dispositions", dispositions_data))
        else:
            dispositions = {}
        closures = None
        if arguments.runtime_closures is not None:
            closures = load_required(arguments.runtime_closures, "runtime closures")
        protection_policy = validate_protection_policy(arguments.protection_policy)
        aggregate = build_report(
            manifest,
            projects,
            arguments.tier,
            artifact_root.resolve(),
            dispositions,
            registry_only=arguments.registry_only,
            require_evidence=arguments.require_evidence,
            closures=closures,
        )
        if not arguments.registry_only:
            aggregate["functionProtection"] = finalize_function_protection_roots(
                projects,
                artifact_root.resolve(),
                protection_policy,
                arguments.tier,
            )
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_markdown.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(aggregate, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        output_markdown.write_text(markdown_report(aggregate), encoding="utf-8")
    except (OSError, ReportError, ValueError, TypeError) as error:
        print(f"FAIL real-sample aggregate: {error}", file=sys.stderr)
        return 1
    print(f"PASS real-sample aggregate: {output_json} and {output_markdown}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
