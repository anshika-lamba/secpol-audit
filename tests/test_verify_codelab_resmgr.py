from __future__ import annotations

from harness.verify_codelab_resmgr import verify


GOOD = """=== CODELAB_RESMGR_BEGIN ===
ATTACH=ALLOW path=/dev/codelab_allow pid=100 id=1
CLIENT_OPEN=ALLOW path=/dev/codelab_allow pid=101
ATTACH=DENIED path=/dev/codelab_deny pid=102 errno=13 (Permission denied)
=== SECPOL_AUDIT_DONE ===
"""


def test_accepts_real_allow_open_and_policy_deny_sequence() -> None:
    assert verify(GOOD) == []


def test_rejects_path_collision_as_policy_denial() -> None:
    log = GOOD.replace("errno=13 (Permission denied)", "errno=17 (File exists)")
    assert any("expected exactly one denied attach" in item for item in verify(log))


def test_rejects_missing_client_open() -> None:
    log = GOOD.replace("CLIENT_OPEN=ALLOW path=/dev/codelab_allow pid=101\n", "")
    assert any("expected exactly one client open" in item for item in verify(log))


def test_rejects_denied_path_being_attached() -> None:
    log = GOOD.replace(
        "ATTACH=DENIED path=/dev/codelab_deny pid=102 errno=13 (Permission denied)",
        "ATTACH=ALLOW path=/dev/codelab_deny pid=102 id=2",
    )
    assert any("denied pathname was unexpectedly attached" in item for item in verify(log))
