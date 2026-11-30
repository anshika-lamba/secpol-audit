"""Regression tests binding Build Witness summaries to their event chain."""

from secpol_audit.provenance import BuildWitnessChain


def test_verify_chain_rejects_modified_artifact_summary(tmp_path):
    artifact = tmp_path / "capture.log"
    artifact.write_text("original capture", encoding="utf-8")
    chain = BuildWitnessChain(chain_id="artifact-summary")
    chain.record_artifact("capture.log", artifact)

    chain.artifacts_sha256["capture.log"] = "0" * 64

    ok, errors = chain.verify_chain()
    assert not ok
    assert any("Artifact hash summary does not match" in error for error in errors)


def test_verify_chain_rejects_unrecorded_artifact_summary(tmp_path):
    chain = BuildWitnessChain(chain_id="unrecorded-artifact")
    chain.artifacts_sha256["capture.log"] = "a" * 64

    ok, errors = chain.verify_chain()
    assert not ok
    assert any("Artifact hash summary does not match" in error for error in errors)


def test_verify_chain_rejects_modified_human_review_state():
    chain = BuildWitnessChain(chain_id="review-summary")
    chain.set_human_review("ACCEPTED", reviewer="Reviewer")

    chain.review.state = "REJECTED"

    ok, errors = chain.verify_chain()
    assert not ok
    assert any("Human review summary does not match" in error for error in errors)


def test_verify_chain_rejects_review_without_human_review_event():
    chain = BuildWitnessChain(chain_id="forged-review")
    chain.review.state = "ACCEPTED"
    chain.review.reviewer = "Reviewer"
    chain.review.reviewed_at_utc = "2026-11-30T00:00:00Z"
    chain.review.is_human = True

    ok, errors = chain.verify_chain()
    assert not ok
    assert any("no matching HUMAN_REVIEW event" in error for error in errors)


def test_verify_chain_accepts_consistent_artifact_and_review(tmp_path):
    artifact = tmp_path / "capture.log"
    artifact.write_text("capture", encoding="utf-8")
    chain = BuildWitnessChain(chain_id="consistent-summary")
    chain.record_artifact("capture.log", artifact)
    chain.set_human_review("ACCEPTED", reviewer="Reviewer")

    ok, errors = chain.verify_chain(base_dir=tmp_path)
    assert ok
    assert errors == []
