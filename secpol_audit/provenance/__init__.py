"""Append-only SHA-256 hash-chained Build Witness & human review provenance (Part I).

Important honesty boundary: a SHA-256 hash chain detects post-hoc modification,
deletion, or reordering of recorded events relative to the chain head; it does
NOT cryptographically prove original execution truth or trusted wall-clock time
without an external hardware/CI attestation signature.
"""

from __future__ import annotations

import hashlib
import html
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
VALID_REVIEW_STATES = frozenset({"NOT_REVIEWED", "ACCEPTED", "REJECTED", "NEEDS_INVESTIGATION"})


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass(frozen=True)
class WitnessEvent:
    seq: int
    event_type: str
    timestamp_utc: str
    payload: dict[str, Any]
    prev_hash: str
    event_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "event_type": self.event_type,
            "timestamp_utc": self.timestamp_utc,
            "payload": self.payload,
            "prev_hash": self.prev_hash,
            "event_hash": self.event_hash,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> WitnessEvent:
        return cls(
            seq=int(d["seq"]),
            event_type=str(d["event_type"]),
            timestamp_utc=str(d["timestamp_utc"]),
            payload=dict(d["payload"]),
            prev_hash=str(d["prev_hash"]),
            event_hash=str(d["event_hash"]),
        )


@dataclass
class HumanReview:
    state: str = "NOT_REVIEWED"
    reviewer: str | None = None
    reviewed_at_utc: str | None = None
    notes: str = ""
    is_human: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "reviewer": self.reviewer,
            "reviewed_at_utc": self.reviewed_at_utc,
            "notes": self.notes,
            "is_human": self.is_human,
        }


@dataclass
class BuildWitnessChain:
    chain_id: str
    events: list[WitnessEvent] = field(default_factory=list)
    artifacts_sha256: dict[str, str] = field(default_factory=dict)
    review: HumanReview = field(default_factory=HumanReview)
    disclaimer: str = (
        "SHA-256 hash chain detects later modification, deletion, or reordering of events; "
        "it does not independently prove original execution truth or trusted timestamp without external attestation."
    )

    def append(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        timestamp_utc: str | None = None,
    ) -> WitnessEvent:
        ts = timestamp_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        seq = len(self.events)
        prev = self.events[-1].event_hash if self.events else GENESIS_HASH
        body = {
            "seq": seq,
            "event_type": event_type,
            "timestamp_utc": ts,
            "payload": payload,
            "prev_hash": prev,
        }
        ev_hash = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
        ev = WitnessEvent(
            seq=seq,
            event_type=event_type,
            timestamp_utc=ts,
            payload=dict(payload),
            prev_hash=prev,
            event_hash=ev_hash,
        )
        self.events.append(ev)
        return ev

    def record_artifact(self, label: str, path: str | Path) -> str:
        digest = sha256_file(path)
        self.artifacts_sha256[label] = digest
        self.append("ARTIFACT_HASHED", {"label": label, "path": str(path), "sha256": digest})
        return digest

    def set_human_review(
        self,
        state: str,
        *,
        reviewer: str,
        notes: str = "",
        is_human: bool = True,
    ) -> None:
        if state not in VALID_REVIEW_STATES:
            raise ValueError(f"Invalid review state '{state}'")
        if not is_human or not reviewer.strip() or reviewer.strip().lower() in ("ai", "bot", "llm", "agent", "gemini", "claude", "gpt"):
            raise PermissionError("AI/automated agents cannot self-approve human review evidence")
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.review = HumanReview(
            state=state,
            reviewer=reviewer.strip(),
            reviewed_at_utc=ts,
            notes=notes,
            is_human=True,
        )
        self.append(
            "HUMAN_REVIEW",
            {"state": state, "reviewer": reviewer.strip(), "notes": notes},
            timestamp_utc=ts,
        )

    def verify_chain(self, *, base_dir: str | Path | None = None) -> tuple[bool, list[str]]:
        """Validate sequence numbering, prev_hash linkage, event hashes, and optional artifact files."""
        errors: list[str] = []
        expected_prev = GENESIS_HASH
        for idx, ev in enumerate(self.events):
            if ev.seq != idx:
                errors.append(f"Event sequence gap/reorder at index {idx}: found seq={ev.seq}")
            if ev.prev_hash != expected_prev:
                errors.append(f"Broken prev_hash link at seq={ev.seq}")
            body = {
                "seq": ev.seq,
                "event_type": ev.event_type,
                "timestamp_utc": ev.timestamp_utc,
                "payload": ev.payload,
                "prev_hash": ev.prev_hash,
            }
            recomputed = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
            if recomputed != ev.event_hash:
                errors.append(f"Tampered event_hash at seq={ev.seq}")
            expected_prev = ev.event_hash

        # Summary fields are serialized beside the event chain. Bind them back
        # to the chain so editing a summary cannot silently change readiness or
        # artifact identity while leaving every event hash valid.
        recorded_artifacts: dict[str, str] = {}
        latest_review: WitnessEvent | None = None
        for ev in self.events:
            if ev.event_type == "ARTIFACT_HASHED":
                payload = ev.payload
                label = payload.get("label")
                digest = payload.get("sha256")
                if (
                    not isinstance(label, str)
                    or not label
                    or not isinstance(digest, str)
                    or len(digest) != 64
                    or any(ch not in "0123456789abcdef" for ch in digest)
                ):
                    errors.append(f"Malformed ARTIFACT_HASHED event at seq={ev.seq}")
                    continue
                recorded_artifacts[label] = digest
            elif ev.event_type == "HUMAN_REVIEW":
                latest_review = ev

        if recorded_artifacts != self.artifacts_sha256:
            errors.append("Artifact hash summary does not match ARTIFACT_HASHED events")

        if latest_review is None:
            if (
                self.review.state != "NOT_REVIEWED"
                or self.review.reviewer is not None
                or self.review.reviewed_at_utc is not None
                or self.review.notes
                or self.review.is_human
            ):
                errors.append("Human review summary has no matching HUMAN_REVIEW event")
        else:
            payload = latest_review.payload
            review_matches = (
                payload.get("state") == self.review.state
                and payload.get("reviewer") == self.review.reviewer
                and payload.get("notes", "") == self.review.notes
                and latest_review.timestamp_utc == self.review.reviewed_at_utc
                and self.review.is_human is True
            )
            if not review_matches:
                errors.append("Human review summary does not match latest HUMAN_REVIEW event")

        if base_dir is not None:
            bd = Path(base_dir)
            try:
                if bd.is_symlink():
                    raise ValueError("artifact base directory is a symlink")
                resolved_base = bd.resolve(strict=True)
                if not resolved_base.is_dir():
                    raise ValueError("artifact base path is not a directory")
            except (OSError, ValueError) as exc:
                errors.append(f"Invalid artifact base directory: {exc}")
                resolved_base = None

            for label, expected in sorted(self.artifacts_sha256.items()):
                # Labels are portable relative paths, never filesystem paths supplied
                # by an untrusted witness document.
                candidate = Path(label)
                if (
                    not label
                    or "\\" in label
                    or candidate.is_absolute()
                    or any(part in ("", ".", "..") for part in candidate.parts)
                ):
                    errors.append(f"Unsafe artifact path label: '{label}'")
                    continue
                if resolved_base is None:
                    continue
                p = bd / candidate
                current = bd
                symlinked = False
                for part in candidate.parts:
                    current = current / part
                    if current.is_symlink():
                        symlinked = True
                        break
                if symlinked:
                    errors.append(f"Refusing symlinked artifact path for '{label}'")
                    continue
                try:
                    resolved_path = p.resolve(strict=True)
                    if not resolved_path.is_relative_to(resolved_base):
                        errors.append(f"Artifact path escapes base directory for '{label}'")
                        continue
                except (OSError, RuntimeError):
                    errors.append(f"Missing artifact file for '{label}'")
                    continue
                if not resolved_path.is_file():
                    errors.append(f"Missing artifact file for '{label}'")
                    continue
                actual = sha256_file(resolved_path)
                if actual != expected:
                    errors.append(f"Artifact SHA-256 mismatch for '{label}'")
        return (len(errors) == 0), errors

    def not_ready_reasons(self) -> list[str]:
        reasons: list[str] = []
        ok, errs = self.verify_chain()
        if not ok:
            reasons.extend(errs)
        if not self.events:
            reasons.append("No witness events recorded")
        if self.review.state != "ACCEPTED" or not self.review.is_human:
            reasons.append(f"Human review not ACCEPTED (current state: {self.review.state})")
        return reasons

    def to_dict(self) -> dict[str, Any]:
        ok, errs = self.verify_chain()
        return {
            "chain_id": self.chain_id,
            "head_hash": self.events[-1].event_hash if self.events else GENESIS_HASH,
            "chain_valid": ok,
            "chain_errors": errs,
            "review": self.review.to_dict(),
            "not_ready_reasons": self.not_ready_reasons(),
            "disclaimer": self.disclaimer,
            "artifacts_sha256": self.artifacts_sha256,
            "events": [e.to_dict() for e in self.events],
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> BuildWitnessChain:
        rev = d.get("review") or {}
        chain = cls(
            chain_id=str(d["chain_id"]),
            events=[WitnessEvent.from_dict(e) for e in d.get("events", [])],
            artifacts_sha256=dict(d.get("artifacts_sha256", {})),
            review=HumanReview(
                state=str(rev.get("state", "NOT_REVIEWED")),
                reviewer=rev.get("reviewer"),
                reviewed_at_utc=rev.get("reviewed_at_utc"),
                notes=str(rev.get("notes", "")),
                is_human=bool(rev.get("is_human", False)),
            ),
        )
        # head_hash is a serialized convenience field, not an independent
        # trust anchor. Reject receipts where it disagrees with the actual
        # final event (or the genesis hash for an empty chain).
        serialized_head = d.get("head_hash")
        if serialized_head is not None:
            actual_head = chain.events[-1].event_hash if chain.events else GENESIS_HASH
            if serialized_head != actual_head:
                raise ValueError("Serialized head_hash does not match the event chain")
        return chain

    def to_markdown(self) -> str:
        ok, _ = self.verify_chain()
        lines = [
            f"# Build Witness Report: `{self.chain_id}`",
            "",
            f"- **Chain Integrity:** `{'VALID' if ok else 'INVALID'}`",
            f"- **Head SHA-256:** `{self.events[-1].event_hash if self.events else GENESIS_HASH}`",
            f"- **Human Review:** `{self.review.state}` ({self.review.reviewer or 'unassigned'})",
            f"- **Disclaimer:** {self.disclaimer}",
            "",
        ]
        reasons = self.not_ready_reasons()
        if reasons:
            lines.append("## Not-Ready Reasons")
            for r in reasons:
                lines.append(f"- {r}")
            lines.append("")
        lines.append("## Hash-Chained Events")
        lines.append("| Seq | Timestamp (UTC) | Type | Event Hash (prefix) |")
        lines.append("| ---: | :--- | :--- | :--- |")
        for e in self.events:
            lines.append(f"| {e.seq} | `{e.timestamp_utc}` | `{e.event_type}` | `{e.event_hash[:16]}` |")
        return "\n".join(lines) + "\n"

    def to_html(self) -> str:
        ok, _ = self.verify_chain()
        rows = "\n".join(
            f"<tr><td>{e.seq}</td><td><code>{html.escape(e.timestamp_utc)}</code></td>"
            f"<td><code>{html.escape(e.event_type)}</code></td>"
            f"<td><code>{html.escape(e.event_hash[:16])}</code></td></tr>"
            for e in self.events
        )
        reasons = self.not_ready_reasons()
        reasons_html = (
            "<ul>" + "".join(f"<li>{html.escape(r)}</li>" for r in reasons) + "</ul>"
            if reasons
            else "<p>All readiness gates satisfied.</p>"
        )
        return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Build Witness — {html.escape(self.chain_id)}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#111}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ddd;padding:.5rem;text-align:left}}
.badge{{padding:.2rem .5rem;border-radius:4px;font-weight:600;background:{'#dcfce7' if ok else '#fee2e2'}}}</style></head>
<body><h1>Build Witness: {html.escape(self.chain_id)}</h1>
<p><span class="badge">{'VALID' if ok else 'INVALID'}</span> Review: <strong>{html.escape(self.review.state)}</strong></p>
<p><small>{html.escape(self.disclaimer)}</small></p>
<h2>Readiness</h2>{reasons_html}
<h2>Events ({len(self.events)})</h2>
<table><thead><tr><th>Seq</th><th>UTC</th><th>Type</th><th>Hash</th></tr></thead><tbody>{rows}</tbody></table>
</body></html>"""


__all__ = [
    "GENESIS_HASH",
    "VALID_REVIEW_STATES",
    "WitnessEvent",
    "HumanReview",
    "BuildWitnessChain",
    "sha256_file",
    "build_e2e_policy_witness",
]


def _resolve_witness_input(root: Path, relative_label: str) -> Path:
    """Resolve one witness input without allowing traversal or symlink escapes."""
    if not isinstance(relative_label, str) or not relative_label:
        raise ValueError("Witness input label must be a non-empty relative path")
    if "\\" in relative_label or relative_label.startswith("/") or any(
        part in ("", ".", "..") for part in relative_label.split("/")
    ):
        raise ValueError(f"Unsafe witness input path: {relative_label!r}")
    # Reject Windows drive/UNC forms even when verification runs on POSIX.
    if ":" in relative_label:
        raise ValueError(f"Unsafe witness input path: {relative_label!r}")

    candidate = root
    for part in relative_label.split("/"):
        candidate = candidate / part
        if candidate.is_symlink():
            raise ValueError(f"Refusing symlinked witness input: {relative_label!r}")
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Missing or unresolvable witness input {relative_label!r}: {exc}") from exc
    if not resolved.is_relative_to(root):
        raise ValueError(f"Witness input escapes repository root: {relative_label!r}")
    if not resolved.is_file():
        raise ValueError(f"Witness input is not a regular file: {relative_label!r}")
    return resolved


def build_e2e_policy_witness(
    repo_root: str | Path,
    *,
    chain_id: str,
    secpol_rel: str,
    ifs_rel: str,
    manifest_rel: str,
    log_rel: str,
) -> BuildWitnessChain:
    """Build a complete build-to-boot-to-runtime SHA-256 hash chain re-derived directly from disk."""
    from secpol_audit.blast import analyze_blast, load_expected_probes_manifest
    from secpol_audit.build_doctor import analyze_build_file
    from secpol_audit.parser_ifs import parse_ifs_file
    from secpol_audit.parser_secpol import parse_secpol_file

    supplied_root = Path(repo_root)
    if supplied_root.is_symlink():
        raise ValueError("Refusing symlinked repository root for Build Witness inputs")
    root = supplied_root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Build Witness repository root must be a directory")
    chain = BuildWitnessChain(chain_id=chain_id)

    # Resolve every caller-supplied label once, before reading or hashing. These
    # labels are later serialized into the receipt and must remain repo-relative.
    secpol_path = _resolve_witness_input(root, secpol_rel)
    ifs_path = _resolve_witness_input(root, ifs_rel)
    manifest_path = _resolve_witness_input(root, manifest_rel)
    log_path = _resolve_witness_input(root, log_rel)

    # 1. Hash source policy, IFS recipe, expected-probes manifest, and raw QNX 8.0 QEMU log
    chain.record_artifact(secpol_rel, secpol_path)
    chain.record_artifact(ifs_rel, ifs_path)
    chain.record_artifact(manifest_rel, manifest_path)
    chain.record_artifact(log_rel, log_path)

    # 2. Run Build Doctor cross-check on the exact IFS + policy
    bd = analyze_build_file(ifs_path, secpol_path=secpol_path, host_root=ifs_path.parent)
    chain.append(
        "BUILD_DOCTOR_VERIFIED",
        {"status": bd.to_dict()["summary"]["status"], "errors": bd.error_count, "warnings": bd.warning_count},
    )

    # 3. Re-derive blast completeness directly from the raw QNX 8.0 QEMU log
    pol = parse_secpol_file(secpol_path)
    ifs = parse_ifs_file(ifs_path)
    exp = load_expected_probes_manifest(manifest_path)
    log_text = log_path.read_text(encoding="utf-8", errors="replace")
    rep = analyze_blast(pol, ifs=ifs, log_text=log_text, log_path=log_rel, expected_probe_specs=exp)
    c = rep.completeness
    chain.append(
        "RUNTIME_BLAST_VERIFIED",
        {
            "result": c.result,
            "probes_completed": c.probes_completed,
            "probes_total": c.probes_total,
            "kernel_events_correlated": c.kernel_events_correlated,
            "dropped_events": c.dropped_events,
            "mismatches": c.mismatches,
            "kernel_policy_id": c.kernel_policy_id,
        },
    )
    return chain
