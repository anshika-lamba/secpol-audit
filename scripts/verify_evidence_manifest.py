#!/usr/bin/env python3
"""Verify evidence/MANIFEST.json structure and SHA-256 integrity.

This detects missing or modified artifacts. Hashes alone do not authenticate
who captured an artifact or when it was produced.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _confined(root: Path, path: Path, label: str) -> Path:
    resolved_root = root.resolve()
    resolved = path.resolve()
    try:
        resolved.relative_to(resolved_root)
    except ValueError as exc:
        raise ValueError(f"{label}: path escapes repository root ({path})") from exc
    if not resolved.is_file():
        raise ValueError(f"{label}: file is missing ({path})")
    return resolved


def _resolve_policy(root: Path, name: str) -> Path:
    """Resolve a source policy while excluding bundled demo copies."""
    if Path(name).name != name or name in (".", ".."):
        raise ValueError(f"policy name must be a plain filename, got {name!r}")

    canonical = root / "qnx_demo" / "mutants" / name
    if canonical.is_file():
        return _confined(root, canonical, f"canonical source policy {name!r}")

    # Small verifier fixtures and downstream repositories may place the policy
    # elsewhere. Preserve the unique-match contract, but never count the
    # intentionally duplicated wheel demo assets as source policies.
    bundle_root = (root / "secpol_audit" / "assets" / "demo_bundle").resolve()
    matches = []
    for candidate in root.rglob(name):
        if ".git" in candidate.parts:
            continue
        try:
            candidate.resolve().relative_to(bundle_root)
        except ValueError:
            matches.append(candidate)
    if len(matches) != 1:
        raise ValueError(
            f"policy {name!r}: expected one repository file, found {len(matches)}"
        )
    return _confined(root, matches[0], f"policy {name!r}")


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject duplicate keys instead of silently accepting the last value."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        result[key] = value
    return result


def _verify_canonical_index(
    root: Path, manifest_path: Path, data: dict[str, object],
    *, expected_commit: str | None = None,
) -> list[str]:
    """Verify the v3 root pointer, canonical capture index, and archived legacy receipt."""
    errors: list[str] = []
    canonical = data.get("canonical_capture")
    if not isinstance(canonical, dict):
        return ["canonical_capture must be an object"]

    source_commit = canonical.get("source_commit")
    capture_date = canonical.get("capture_date")
    if not isinstance(source_commit, str) or not re.fullmatch(r"[0-9a-f]{40}", source_commit):
        errors.append("canonical_capture.source_commit must be a full Git SHA")
    if expected_commit is not None and source_commit != expected_commit:
        errors.append(
            f"source_commit mismatch: expected {expected_commit}, got {source_commit}"
        )
    if not isinstance(capture_date, str):
        errors.append("canonical_capture.capture_date must be an ISO-8601 string")
    else:
        try:
            datetime.fromisoformat(capture_date.replace("Z", "+00:00"))
        except ValueError:
            errors.append("canonical_capture.capture_date is not valid ISO-8601")

    index_rel = canonical.get("index_path")
    index_digest = canonical.get("index_sha256")
    if not isinstance(index_rel, str) or not index_rel:
        errors.append("canonical_capture.index_path must be a repository-relative path")
        index_path = None
    else:
        try:
            index_path = _confined(
                root, manifest_path.parent / index_rel, "canonical capture index"
            )
        except (ValueError, OSError) as exc:
            errors.append(str(exc))
            index_path = None
    if not isinstance(index_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", index_digest):
        errors.append("canonical_capture.index_sha256 must be a lowercase SHA-256 digest")
    elif index_path is not None:
        actual = _sha256(index_path)
        if actual != index_digest:
            errors.append(
                f"canonical index SHA-256 mismatch (expected {index_digest}, got {actual})"
            )

    historical = data.get("historical_archive")
    if not isinstance(historical, dict):
        errors.append("historical_archive must be an object")
    else:
        old_path_value = historical.get("path")
        if not isinstance(old_path_value, str) or not old_path_value:
            errors.append("historical_archive.path must be a repository-relative path")
        else:
            try:
                old_path = _confined(
                    root, manifest_path.parent / old_path_value, "historical manifest archive"
                )
                old_data = json.loads(
                    old_path.read_text(encoding="utf-8"),
                    object_pairs_hook=_unique_json_object,
                )
                if not isinstance(old_data, dict):
                    errors.append("historical manifest archive must contain a JSON object")
                else:
                    if old_data.get("source_commit") != historical.get("source_commit"):
                        errors.append("historical archive source_commit does not match root index")
                    if old_data.get("capture_date") != historical.get("capture_date"):
                        errors.append("historical archive capture_date does not match root index")
            except (ValueError, OSError, json.JSONDecodeError) as exc:
                errors.append(f"historical archive: {exc}")

    index: dict[str, object] | None = None
    if index_path is not None:
        try:
            parsed = json.loads(
                index_path.read_text(encoding="utf-8"),
                object_pairs_hook=_unique_json_object,
            )
            if not isinstance(parsed, dict):
                errors.append("canonical capture index root must be a JSON object")
            else:
                index = parsed
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            errors.append(f"cannot read canonical capture index: {exc}")

    if index is not None:
        capture_id = canonical.get("capture_id")
        if not isinstance(capture_id, str) or not re.fullmatch(r"run_[0-9]+", capture_id):
            errors.append("canonical_capture.capture_id must be a run_<number> identifier")
            capture_id = None
        if capture_id is not None and index_rel != f"{capture_id}/ARTIFACT_INDEX.json":
            errors.append("canonical_capture.index_path must point to its capture_id directory")
        if index.get("schema_version") != 1 or index.get("capture_id") != capture_id:
            errors.append("canonical index must be schema_version 1 and match canonical_capture.capture_id")
        for key in ("source_commit", "capture_date"):
            if index.get(key) != canonical.get(key):
                errors.append(f"canonical index {key} does not match root pointer")
        workflow = index.get("workflow")
        if not isinstance(workflow, dict):
            errors.append("canonical index workflow must be an object")
            workflow = {}
        if workflow.get("run_id") != canonical.get("workflow_run_id"):
            errors.append("canonical index workflow.run_id does not match root pointer")
        if workflow.get("url") != canonical.get("workflow_run_url"):
            errors.append("canonical index workflow.url does not match root pointer")
        if workflow.get("job_status") != "success":
            errors.append("canonical index workflow job_status must be success")

        # Source policies are committed with the repository and can be checked
        # locally. Generated binaries and QEMU images remain in the attested
        # Actions artifact bundle and are validated by their recorded digests.
        policies = index.get("policies_sha256")
        if not isinstance(policies, dict) or not policies:
            errors.append("canonical index policies_sha256 must be a non-empty object")
        else:
            for name, expected in sorted(policies.items()):
                if (
                    not isinstance(name, str)
                    or not isinstance(expected, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", expected)
                ):
                    errors.append(f"canonical index policies_sha256.{name}: invalid SHA-256 digest")
                    continue
                try:
                    policy_path = _resolve_policy(root, name)
                except (ValueError, OSError) as exc:
                    errors.append(f"canonical index policies_sha256.{name}: {exc}")
                    continue
                actual = _sha256(policy_path)
                if actual != expected:
                    errors.append(
                        f"canonical index policies_sha256.{name}: SHA-256 mismatch "
                        f"(expected {expected}, got {actual})"
                    )

        for section in (
            "generated_policies_sha256",
            "compiled_policies_sha256",
            "images_sha256",
            "evidence_logs_sha256",
        ):
            entries = index.get(section)
            if not isinstance(entries, dict) or not entries:
                errors.append(f"canonical index {section} must be a non-empty object")
                continue
            for name, digest in entries.items():
                if (
                    not isinstance(name, str)
                    or not name
                    or not isinstance(digest, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", digest)
                ):
                    errors.append(f"canonical index {section}.{name}: invalid SHA-256 entry")

        artifacts = index.get("artifacts")
        by_id: dict[int, dict[str, object]] = {}
        if not isinstance(artifacts, list) or not artifacts:
            errors.append("canonical index artifacts must be a non-empty list")
            artifacts = []
        for item in artifacts:
            if not isinstance(item, dict):
                errors.append("canonical index artifact entries must be objects")
                continue
            artifact_id = item.get("id")
            name = item.get("name")
            digest = item.get("archive_sha256")
            if not isinstance(artifact_id, int) or artifact_id <= 0:
                errors.append("canonical index artifact id must be a positive integer")
                continue
            if artifact_id in by_id:
                errors.append(f"duplicate canonical artifact id: {artifact_id}")
            by_id[artifact_id] = item
            if not isinstance(name, str) or not name.strip():
                errors.append(f"artifact {artifact_id} name must be non-empty")
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                errors.append(f"artifact {artifact_id} archive_sha256 must be a lowercase SHA-256 digest")
            if not isinstance(item.get("size_bytes"), int) or item.get("size_bytes", 0) <= 0:
                errors.append(f"artifact {artifact_id} size_bytes must be positive")
            for time_key in ("created_at", "expires_at"):
                time_value = item.get(time_key)
                if not isinstance(time_value, str):
                    errors.append(f"artifact {artifact_id} {time_key} must be ISO-8601")
                else:
                    try:
                        datetime.fromisoformat(time_value.replace("Z", "+00:00"))
                    except ValueError:
                        errors.append(f"artifact {artifact_id} {time_key} is not valid ISO-8601")

        for receipt_key, expected_id_key, expected_sha_key in (
            ("provenance_manifest", "provenance_manifest_artifact_id", "provenance_manifest_sha256"),
            ("oracle_receipt", "oracle_receipt_artifact_id", "oracle_receipt_sha256"),
        ):
            receipt = index.get(receipt_key)
            if not isinstance(receipt, dict):
                errors.append(f"canonical index {receipt_key} must be an object")
                continue
            artifact_id = receipt.get("artifact_id")
            artifact = by_id.get(artifact_id) if isinstance(artifact_id, int) else None
            if artifact is None:
                errors.append(f"canonical index {receipt_key} references an unknown artifact id")
            elif artifact.get("archive_sha256") != receipt.get("artifact_sha256"):
                errors.append(f"canonical index {receipt_key} archive digest does not match artifact inventory")
            subject_sha = receipt.get("subject_sha256")
            if not isinstance(subject_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", subject_sha):
                errors.append(f"canonical index {receipt_key}.subject_sha256 is invalid")
            if receipt.get("attestation_verification") is None:
                errors.append(f"canonical index {receipt_key} lacks attestation verification status")
            root_value = data.get(expected_sha_key)
            if root_value != subject_sha:
                errors.append(f"root {expected_sha_key} does not match canonical index {receipt_key}")

        if len(by_id) < 7:
            errors.append("canonical index must enumerate exactly seven Actions artifacts")

    return errors


def verify_manifest(
    root: Path, manifest_path: Path, *, require_capture_provenance: bool = False,
    expected_commit: str | None = None,
) -> list[str]:
    errors: list[str] = []
    try:
        data = json.loads(
            manifest_path.read_text(encoding="utf-8"),
            object_pairs_hook=_unique_json_object,
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return [f"cannot read manifest: {exc}"]
    if not isinstance(data, dict):
        return ["manifest root must be a JSON object"]

    if data.get("schema_version") == 3:
        return _verify_canonical_index(
            root, manifest_path, data, expected_commit=expected_commit
        )

    commit = data.get("source_commit")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        errors.append("source_commit must be a full 40-character lowercase Git SHA")

    capture_date = data.get("capture_date")
    if not isinstance(capture_date, str):
        errors.append("capture_date must be an ISO-8601 string")
    else:
        try:
            datetime.fromisoformat(capture_date.replace("Z", "+00:00"))
        except ValueError:
            errors.append("capture_date is not valid ISO-8601")

    if expected_commit is not None and commit != expected_commit:
        errors.append(f"source_commit mismatch: expected {expected_commit}, got {commit}")

    if require_capture_provenance:
        if data.get("schema_version") != 2:
            errors.append("schema_version must be 2 when capture provenance is required")
        capture = data.get("capture")
        if not isinstance(capture, dict):
            errors.append("capture must be an object when capture provenance is required")
            capture = {}
        if capture.get("kind") in (None, "", "unspecified"):
            errors.append("capture.kind must identify a concrete capture method")
        if capture.get("source_commit") != commit:
            errors.append("capture.source_commit must match top-level source_commit")
        if capture.get("receipt_generated_at_utc") != capture_date:
            errors.append("capture.receipt_generated_at_utc must match capture_date")
        repository = capture.get("repository")
        if not isinstance(repository, str) or not re.fullmatch(r"[^/\\s]+/[^/\\s]+", repository):
            errors.append("capture.repository must be owner/repository")
        workflow = capture.get("workflow")
        if not isinstance(workflow, dict):
            errors.append("capture.workflow must be an object")
            workflow = {}
        for key in ("name", "run_id", "run_attempt", "event", "ref"):
            value = workflow.get(key)
            if not isinstance(value, str) or not value.strip():
                errors.append(f"capture.workflow.{key} must be a non-empty string")
        run_id = workflow.get("run_id")
        if isinstance(run_id, str) and run_id.isdigit() and isinstance(repository, str):
            expected_url = f"https://github.com/{repository}/actions/runs/{run_id}"
            if workflow.get("run_url") != expected_url:
                errors.append("capture.workflow.run_url does not match repository and run_id")
        else:
            errors.append("capture.workflow.run_url cannot be verified without repository and numeric run_id")
        runner = capture.get("runner")
        if not isinstance(runner, dict):
            errors.append("capture.runner must be an object")
            runner = {}
        for key in ("os", "architecture"):
            value = runner.get(key)
            if not isinstance(value, str) or not value.strip():
                errors.append(f"capture.runner.{key} must be a non-empty string")
        environment = data.get("environment")
        if not isinstance(environment, dict):
            errors.append("environment must be an object")
            environment = {}
        for key in ("qnx_sdp_baseline", "qnx_sdp_version", "qnx_target", "qcc_version", "qemu_version", "qnx_host_toolchain_root"):
            value = environment.get(key)
            if not isinstance(value, str) or not value.strip() or value == "unreported":
                errors.append(f"environment.{key} must be reported")
        if not isinstance(data.get("build_command"), str) or not data["build_command"].strip():
            errors.append("build_command must be a non-empty string")
        for key in ("integrity_statement", "attestation"):
            value = data.get(key)
            if not isinstance(value, str) or not value.strip():
                errors.append(f"{key} must explain the receipt's trust limitations")
        if not data.get("evidence_logs_sha256"):
            errors.append("evidence_logs_sha256 must contain at least one captured log")
        if not data.get("policies_sha256"):
            errors.append("policies_sha256 must contain at least one source policy")

    sections = (
        ("policies_sha256", _resolve_policy),
        ("evidence_logs_sha256", lambda _root, name: manifest_path.parent / name),
    )
    if require_capture_provenance:
        sections += (
            ("generated_policies_sha256", lambda _root, name: _root / "qnx_demo" / "build" / name),
            ("compiled_policies_sha256", lambda _root, name: _root / "qnx_demo" / "build" / name),
            ("images_sha256", lambda _root, name: _root / "qnx_demo" / "build" / name),
        )
    for section, resolver in sections:
        entries = data.get(section)
        if not isinstance(entries, dict) or not entries:
            errors.append(f"{section} must be a non-empty object")
            continue
        for name, expected in sorted(entries.items()):
            if not isinstance(name, str) or not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
                errors.append(f"{section}.{name}: expected a lowercase SHA-256 digest")
                continue
            try:
                path = _confined(root, resolver(root, name), f"{section}.{name}")
            except (ValueError, OSError) as exc:
                errors.append(str(exc))
                continue
            actual = _sha256(path)
            if actual != expected:
                errors.append(f"{section}.{name}: SHA-256 mismatch (expected {expected}, got {actual})")

    retained = data.get("retained_logs_not_recaptured", {})
    if retained and not isinstance(retained, dict):
        errors.append("retained_logs_not_recaptured must be an object")
        retained = {}
    if retained:
        names = retained.get("logs", [])
        if not isinstance(names, list) or any(not isinstance(name, str) for name in names):
            errors.append("retained_logs_not_recaptured.logs must be a list of paths")
        else:
            hashes = data.get("evidence_logs_sha256", {})
            for name in names:
                if name not in hashes:
                    errors.append(f"retained log {name!r} has no hash entry")
        if not isinstance(retained.get("note"), str) or not retained.get("note", "").strip():
            errors.append("retained_logs_not_recaptured.note must explain capture provenance")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="repository root")
    parser.add_argument("--manifest", type=Path, default=Path("evidence/MANIFEST.json"), help="manifest path relative to --root")
    parser.add_argument("--require-capture-provenance", action="store_true", help="Require a complete schema-v2 QNX capture receipt, not just legacy hashes")
    parser.add_argument("--expected-commit", help="Require the receipt's source commit to equal this full Git SHA")
    args = parser.parse_args()
    root = args.root.resolve()
    manifest = args.manifest if args.manifest.is_absolute() else root / args.manifest
    errors = verify_manifest(root, manifest, require_capture_provenance=args.require_capture_provenance, expected_commit=args.expected_commit)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(f"Evidence manifest: FAIL ({len(errors)} issue(s))", file=sys.stderr)
        return 1
    print("Evidence manifest: PASS (hash integrity and manifest structure)")
    print("NOTE: capture origin and time require a separately verified artifact attestation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
