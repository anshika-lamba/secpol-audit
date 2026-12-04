#!/usr/bin/env python3
"""Import and verify the immutable QNX 8.0 Run #46 evidence artifacts."""
from __future__ import annotations
import argparse, hashlib, json, shutil, subprocess
from pathlib import Path

RUN_ID = "47253832034"
SOURCE_COMMIT = "1a6c97f274dcd000d3c98d574e697d732c2228db"
ARTIFACTS = {
 "oracle":"qnx8-live-oracle-1a6c97f274dcd000d3c98d574e697d732c2228db",
 "images":"qnx8-images-and-provenance-1a6c97f274dcd000d3c98d574e697d732c2228db",
 "sentry":"qnx8-sentry-qemu-logs-1a6c97f274dcd000d3c98d574e697d732c2228db",
 "m3fixed":"qnx8-m3-fixed-qemu-1a6c97f274dcd000d3c98d574e697d732c2228db",
 "blast":"qnx8-blast-qemu-logs-1a6c97f274dcd000d3c98d574e697d732c2228db",
 "adas":"qnx8-adas-blast-qemu-logs-1a6c97f274dcd000d3c98d574e697d732c2228db",
 "secpolgen":"qnx8-secpolgen-capture-1a6c97f274dcd000d3c98d574e697d732c2228db",
}
def sha(data): return hashlib.sha256(data).hexdigest()
def read(root, artifact, rel):
 p=root/artifact/rel
 if p.is_file(): return p.read_bytes()
 # download-artifact may flatten a single-file artifact; recover by exact basename.
 hits=list(root.rglob(Path(rel).name))
 if len(hits)==1: return hits[0].read_bytes()
 if hits:
  payloads=[x.read_bytes() for x in hits]
  if len({sha(x) for x in payloads})==1: return payloads[0]
 raise SystemExit(f"missing or ambiguous artifact member: {artifact}/{rel}; candidates={hits}")
def put(out, rel, data):
 p=out/rel; p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(data)
def find_member(root, basename):
 leaf=Path(basename).name
 hits=[]
 for artifact in ARTIFACTS.values(): hits.extend((root/artifact).rglob(leaf))
 if not hits: raise SystemExit(f"missing artifact member {basename}")
 payloads=[p.read_bytes() for p in hits]
 digests={sha(data) for data in payloads}
 if len(digests)!=1: raise SystemExit(f"conflicting duplicate artifact members {basename}: {hits}")
 return payloads[0]
def verify_source_policies(manifest):
 names=subprocess.check_output(["git","ls-tree","-r","--name-only",SOURCE_COMMIT],text=True).splitlines()
 for basename,expected in manifest.get("policies_sha256",{}).items():
  hits=[n for n in names if Path(n).name==basename]
  if len(hits)!=1: raise SystemExit(f"cannot uniquely resolve source policy {basename}: {hits}")
  data=subprocess.check_output(["git","show",f"{SOURCE_COMMIT}:{hits[0]}"])
  if sha(data)!=expected: raise SystemExit(f"source policy hash mismatch: {hits[0]}")
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--artifacts-dir",type=Path,required=True)
 ap.add_argument("--output-dir",type=Path,required=True)
 a=ap.parse_args(); root=a.artifacts_dir; out=a.output_dir
 if out.exists(): shutil.rmtree(out)
 out.mkdir(parents=True)
 mb=read(root,ARTIFACTS["images"],"PROVENANCE_MANIFEST.json"); m=json.loads(mb)
 if m.get("schema_version")!=2 or m.get("source_commit")!=SOURCE_COMMIT: raise SystemExit("wrong manifest schema/source commit")
 w=m.get("capture",{}).get("workflow",{})
 if w.get("run_id")!=RUN_ID or w.get("run_url")!=f"https://github.com/anshika-lamba/secpol-audit/actions/runs/{RUN_ID}": raise SystemExit("manifest workflow identity mismatch")
 if m.get("capture",{}).get("source_commit")!=SOURCE_COMMIT: raise SystemExit("capture commit mismatch")
 rb=read(root,ARTIFACTS["oracle"],"qnx8_oracle_receipt.json"); r=json.loads(rb)
 if r.get("schema_version")!=1 or r.get("capture_commit")!=SOURCE_COMMIT or str(r.get("workflow_run_id"))!=RUN_ID: raise SystemExit("oracle receipt identity/schema mismatch")
 if r.get("result")!="PASS": raise SystemExit("oracle receipt is not PASS")
 summary=r.get("summary",{})
 for k,v in {"mkifs_cases":49,"secpol_cases":10,"silent_disagreements":0,"parser_crashes":0,"mkifs_execution_errors":0}.items():
  if summary.get(k)!=v: raise SystemExit(f"unexpected oracle summary for {k}: {summary.get(k)}")
 put(out,"PROVENANCE_MANIFEST.json",mb); put(out,"qnx8_oracle_receipt.json",rb)
 logs={
  "M3_engine_fixed.log":("m3fixed","evidence/qemu_logs/M3_engine_fixed.log"),
  "M3_fixed.log":("m3fixed","evidence/qemu_logs/M3_fixed.log"),
  "blast/M0_blast_clean.log":("blast","M0_blast_clean.log"),
  "blast/M3_blast_escalate.log":("blast","M3_blast_escalate.log"),
  "adas_blast/ADAS_12svc_blast.log":("adas","ADAS_12svc_blast.log"),
  "adas_blast/ADAS_12svc_fixed_blast.log":("adas","ADAS_12svc_fixed_blast.log"),
  "secpolgen/secpolgen_capture.log":("secpolgen","secpolgen_capture.log"),
 }
 for target,(key,src) in logs.items(): put(out,target,read(root,ARTIFACTS[key],src))
 extras={
  "blast/M0_blast_completeness.json":("blast","M0_blast_completeness.json"),
  "blast/M3_blast_completeness.json":("blast","M3_blast_completeness.json"),
  "adas_blast/ADAS_12svc_blast_completeness.json":("adas","ADAS_12svc_blast_completeness.json"),
  "adas_blast/ADAS_12svc_fixed_blast_completeness.json":("adas","ADAS_12svc_fixed_blast_completeness.json"),
  "secpolgen/qnx8_generated.secpol":("secpolgen","qnx8_generated.secpol"),
  "secpolgen/qnx8_unused.txt":("secpolgen","qnx8_unused.txt"),
  "secpolgen/qnx8_errors.txt":("secpolgen","qnx8_errors.txt"),
  "qemu_logs/M0_sentry_clean.log":("sentry","M0_sentry_clean.log"),
  "qemu_logs/M3_sentry_escalate.log":("sentry","M3_sentry_escalate.log"),
 }
 for target,(key,src) in extras.items(): put(out,target,read(root,ARTIFACTS[key],src))
 for rel,expected in m.get("evidence_logs_sha256",{}).items():
  p=out/rel
  if not p.is_file() or sha(p.read_bytes())!=expected: raise SystemExit(f"manifest log hash mismatch: {rel}")
 for group in ("compiled_policies_sha256","generated_policies_sha256","images_sha256"):
  for name,expected in m.get(group,{}).items():
   if sha(find_member(root,name))!=expected: raise SystemExit(f"{group} hash mismatch: {name}")
 verify_source_policies(m)
 binary=sorted(list(m.get("compiled_policies_sha256",{}))+list(m.get("images_sha256",{})))
 lines=["# Run 46 binary evidence retained as Actions artifacts","",
 "Compiled policies and IFS images were hash-verified during import and intentionally remain in the original Actions artifacts as generated binaries.","",
 f"Workflow: https://github.com/anshika-lamba/secpol-audit/actions/runs/{RUN_ID}",""]
 for name in binary:
  digest=m.get("compiled_policies_sha256",{}).get(name,m.get("images_sha256",{}).get(name))
  lines.append(f"- {name}: SHA-256 {digest}")
 lines += ["","The schema-v2 manifest contains the complete hash inventory. This commit preserves the receipt, manifest, raw logs, and machine-readable completeness reports."]
 put(out,"BINARY_ARTIFACT_INDEX.md",("\\n".join(lines)+"\\n").encode())
 readme=f"""# QNX 8.0 live evidence — Run 46

- Workflow run: https://github.com/anshika-lamba/secpol-audit/actions/runs/{RUN_ID}
- Captured source commit: {SOURCE_COMMIT}
- Capture: QNX SDP 8.0 baseline, x86_64, QEMU TCG
- Provenance manifest: schema v2
- Oracle receipt: schema v1 (distinct schema from the manifest)
- Oracle result: PASS — 49 mkifs cases, 10 secpolcompile cases, 14 conservative rejections, zero silent disagreements, zero parser crashes, zero mkifs execution errors.

## Contents
- qnx8_oracle_receipt.json: differential-oracle cases and tool identities.
- PROVENANCE_MANIFEST.json: schema-v2 capture identity and SHA-256 inventory.
- M3_engine_fixed.log, M3_fixed.log, blast/, adas_blast/, secpolgen/: raw logs and completeness receipts. Every log named by evidence_logs_sha256 was checked before import.
- qemu_logs/: additional sentry serial logs from the same run.
- BINARY_ARTIFACT_INDEX.md: hashes of compiled policies and IFS images retained in the original workflow artifacts.

## Trust boundary
The schema-v2 manifest and oracle receipt are integrity records, not signatures. The receipt explicitly states it is unsigned and does not authenticate capture origin or time. SHA-256 hashes alone are not cryptographic attestation.

AArch64 evidence is not represented here: Run 46 live QEMU oracle is x86_64. AArch64 validation is a separate cross-compilation smoke check, not runtime parity.
"""
 put(out,"README.md",readme.encode())
 sums=[]
 for p in sorted(x for x in out.rglob("*") if x.is_file() and x.name!="SHA256SUMS.txt"):
  sums.append(f"{sha(p.read_bytes())}  {p.relative_to(out).as_posix()}")
 put(out,"SHA256SUMS.txt",("\\n".join(sums)+"\\n").encode())
 print(f"Imported Run {RUN_ID}: {len(sums)} files; manifest logs, binary hashes, and source-policy hashes verified.")
if __name__=="__main__": main()
