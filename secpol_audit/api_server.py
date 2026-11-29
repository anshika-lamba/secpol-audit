"""Live FastAPI backend server for secpol-audit Web Dashboard (Part M).

Binds strictly to 127.0.0.1 by default, enforces read-only workspace confinement
via `SecpolPlatformService`, and serves both live JSON endpoints and the
interactive systems-engineering dashboard.
"""

from __future__ import annotations

import argparse
from importlib.resources import files
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse

from secpol_audit.service import SecpolPlatformService, WorkspaceSecurityError


def create_app(workspace_root: str | Path) -> FastAPI:
    svc = SecpolPlatformService(workspace_root)
    app = FastAPI(title="secpol-audit QNX 8.0 API", version="1.0.0")

    @app.get("/api/health")
    def api_health() -> dict[str, Any]:
        return {
            "status": "ok",
            "mode": "LIVE_API",
            "workspace_root": str(svc.workspace_root),
            "toolchain": svc.check_toolchain(),
        }

    @app.get("/api/policies")
    def api_policies() -> dict[str, Any]:
        return {"policies": svc.list_policies(), "build_files": svc.list_build_files()}

    @app.get("/api/analyze")
    def api_analyze(
        policy_path: str = Query("qnx_demo/mutants/M3_blast_escalate.secpol"),
        ifs_path: str | None = Query(None),
    ) -> dict[str, Any]:
        try:
            return svc.analyze_policy(policy_path, ifs_path=ifs_path)
        except (WorkspaceSecurityError, FileNotFoundError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/blast")
    def api_blast(
        policy_path: str = Query("qnx_demo/mutants/M3_blast_escalate.secpol"),
        ifs_path: str | None = Query("qnx_demo/build_blast.ifs.in"),
        log_path: str | None = Query("evidence/blast/M3_blast_escalate.log"),
        expected_probes_path: str | None = Query("qnx_demo/blast_expected_probes.json"),
    ) -> dict[str, Any]:
        try:
            return svc.analyze_blast_radius(
                policy_path,
                ifs_path=ifs_path,
                log_path=log_path,
                expected_probes_path=expected_probes_path,
            )
        except (WorkspaceSecurityError, FileNotFoundError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/remediate")
    def api_remediate(
        policy_path: str = Query("qnx_demo/mutants/M3_blast_escalate.secpol"),
    ) -> dict[str, Any]:
        try:
            return svc.preview_remediation(policy_path)
        except (WorkspaceSecurityError, FileNotFoundError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/build-doctor")
    def api_build_doctor(
        build_path: str = Query("qnx_demo/build_blast.ifs.in"),
        secpol_path: str | None = Query("qnx_demo/mutants/M3_blast_escalate.secpol"),
    ) -> dict[str, Any]:
        try:
            return svc.run_build_doctor(build_path, secpol_path=secpol_path)
        except (WorkspaceSecurityError, FileNotFoundError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/target")
    def api_target(
        profile: str = Query("qemu-m3-capture"),
    ) -> dict[str, Any]:
        try:
            return svc.inspect_target(profile)
        except (ValueError, FileNotFoundError, WorkspaceSecurityError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/ipc")
    def api_ipc(
        source: str = Query("qnx-adas-live"),
    ) -> dict[str, Any]:
        try:
            return svc.analyze_ipc_scenario(source)
        except (ValueError, FileNotFoundError, WorkspaceSecurityError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/witness")
    def api_witness(
        target: str = Query("ADAS_12svc_blast"),
    ) -> dict[str, Any]:
        try:
            return svc.build_e2e_witness(target)
        except (ValueError, FileNotFoundError, WorkspaceSecurityError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        dash = svc.workspace_root / "web-dashboard" / "index.html"
        if dash.is_file():
            return dash.read_text(encoding="utf-8")
        try:
            return files("secpol_audit").joinpath("assets", "fallback_dashboard.html").read_text(encoding="utf-8")
        except (FileNotFoundError, ModuleNotFoundError) as exc:
            raise HTTPException(status_code=404, detail="No workspace dashboard or packaged fallback is available") from exc

    return app


def main(argv: list[str] | None = None) -> int:
    import uvicorn

    ap = argparse.ArgumentParser(description="secpol-audit local read-only web console")
    ap.add_argument("--workspace", default=".")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ns = ap.parse_args(argv)
    uvicorn.run(create_app(ns.workspace), host=ns.host, port=ns.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
