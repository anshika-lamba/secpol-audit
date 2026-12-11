PYTHON ?= python3
PYTEST ?= pytest
MUTANTS := M0_clean M1_no_connect M2_untyped_server M3_2hop_escalate M3_fixed
SENTRY_MUTANTS := M0_sentry_clean M3_sentry_escalate
BLAST_MUTANTS := M0_blast_clean M3_blast_escalate
ADAS_BLAST_MUTANTS := ADAS_12svc_blast ADAS_12svc_fixed_blast

.PHONY: test dashboard demo-report qemu-prudence-policy verify-evidence verify-run46-checksums verify-offline verify-fixtures qemu-mutants qemu-m3-fixed qemu-m3-engine-fixed qemu-codelab-resmgr bench sentry-binaries sentry-images qemu-sentry blast-binaries blast-images qemu-blast adas-blast-images qemu-adas-blast secpolgen-image qemu-secpolgen clean

test:
	$(PYTEST) -v

dashboard:
	$(PYTHON) harness/generate_dashboard.py

demo-report:
	@mkdir -p /tmp/secpol-audit-demo
	$(PYTHON) -m secpol_audit paths examples/adas_12svc.secpol \
		--ifs examples/adas_12svc.ifs \
		--html /tmp/secpol-audit-demo/adas_report.html || true
	@echo "Demo HTML workbench generated at /tmp/secpol-audit-demo/adas_report.html"

verify-evidence:
	$(PYTHON) scripts/verify_evidence_manifest.py

verify-offline:
	$(PYTHON) harness/verify_offline.py

verify-fixtures:
	$(PYTHON) harness/verify_offline.py --fixtures

qemu-mutants:
	$(MAKE) -C qnx_demo all
	@mkdir -p evidence/qemu_logs
	@for m in $(MUTANTS); do \
		echo "=== Running QEMU x86_64 TCG for mutant $$m ==="; \
		bash harness/run_qemu.sh qnx_demo/build/$$m.ifs evidence/qemu_logs/$$m.log 45 || exit $$?; \
	done
	$(PYTHON) harness/verify_offline.py

qemu-m3-fixed:
	$(MAKE) -C qnx_demo m3-fixed-image
	@mkdir -p evidence/qemu_logs
	bash harness/run_qemu.sh qnx_demo/build/M3_fixed.ifs evidence/qemu_logs/M3_fixed.log 60
	$(PYTHON) harness/verify_m3_fixed.py --policy qnx_demo/mutants/M3_fixed.secpol --log evidence/qemu_logs/M3_fixed.log

qemu-m3-engine-fixed:
	$(MAKE) -C qnx_demo m3-engine-fixed-image
	@mkdir -p evidence/qemu_logs
	bash harness/run_qemu.sh qnx_demo/build/M3_engine_fixed.ifs evidence/qemu_logs/M3_engine_fixed.log 60
	$(PYTHON) harness/verify_engine_fix.py --source qnx_demo/mutants/M3_2hop_escalate.secpol \
		--policy qnx_demo/build/M3_engine_fixed.secpol --log evidence/qemu_logs/M3_engine_fixed.log

# Live codelab: launch the actual minimal_resmgr service, open its allowed
# pathname from a separate process, then prove a second type is denied attach.
qemu-codelab-resmgr:
	$(MAKE) -C codelab/starter resmgr-demo-image
	@mkdir -p evidence/qemu_logs
	bash harness/run_qemu.sh codelab/starter/build/resmgr_demo.ifs evidence/qemu_logs/codelab_resmgr.log 60
	$(PYTHON) harness/verify_codelab_resmgr.py evidence/qemu_logs/codelab_resmgr.log

bench:
	$(PYTHON) -m secpol_audit bench --cases 1000 --fuzz-rounds 3000 --cli-rounds 300 --format json -o evidence/bench/bench_report.json
	$(PYTHON) -m secpol_audit bench --cases 1000 --fuzz-rounds 3000 --cli-rounds 300

sentry-binaries:
	$(MAKE) -C qnx_demo sentry-binaries

sentry-images:
	$(MAKE) -C qnx_demo sentry-images

qemu-sentry:
	$(MAKE) -C qnx_demo sentry-binaries sentry-images
	@mkdir -p evidence/qemu_logs
	@for m in $(SENTRY_MUTANTS); do \
		echo "=== Running QEMU x86_64 TCG for sentry mutant $$m ==="; \
		bash harness/run_qemu.sh --require-post-marker "SECPOLEV_STATS:" qnx_demo/build/$$m.ifs evidence/qemu_logs/$$m.log 60 || exit $$?; \
	done

blast-binaries:
	$(MAKE) -C qnx_demo blast-binaries

blast-images:
	$(MAKE) -C qnx_demo blast-images

qemu-blast:
	$(MAKE) -C qnx_demo blast-binaries blast-images
	@mkdir -p qnx_demo/build/blast
	@for m in $(BLAST_MUTANTS); do \
		echo "=== Running QEMU x86_64 TCG for blast verification $$m ==="; \
		bash harness/run_qemu.sh --require-post-marker "SECPOLEV_STATS:" qnx_demo/build/$$m.ifs qnx_demo/build/blast/$$m.log 60 || exit $$?; \
	done

adas-blast-images:
	$(MAKE) -C qnx_demo adas-blast-images

qemu-adas-blast:
	$(MAKE) -C qnx_demo blast-binaries adas-blast-images
	@mkdir -p qnx_demo/build/adas_blast
	@for m in $(ADAS_BLAST_MUTANTS); do \
		echo "=== Running QEMU x86_64 TCG for 12-service ADAS blast verification $$m ==="; \
		bash harness/run_qemu.sh --require-post-marker "SECPOLEV_STATS:" qnx_demo/build/$$m.ifs qnx_demo/build/adas_blast/$$m.log 60 || exit $$?; \
	done

secpolgen-image:
	$(MAKE) -C qnx_demo secpolgen-image

qemu-secpolgen:
	$(MAKE) -C qnx_demo secpolgen-image
	@mkdir -p qnx_demo/build/secpolgen
	bash harness/run_qemu.sh qnx_demo/build/secpolgen_capture.ifs qnx_demo/build/secpolgen/secpolgen_capture.log 60
	$(PYTHON) harness/extract_secpolgen.py qnx_demo/build/secpolgen/secpolgen_capture.log --out-dir qnx_demo/build/secpolgen

clean:
	$(MAKE) -C qnx_demo clean
	rm -rf /tmp/secpol-audit-demo

# Runtime-audit the immutable merged policy snapshot from the public PRUDENCE project.
qemu-prudence-policy:
	$(MAKE) -C qnx_demo prudence-policy-image
	@mkdir -p evidence/qemu_logs
	bash harness/run_qemu.sh --require-post-marker "PRUDENCE_POLICY_RUNTIME_AUDIT_DONE" qnx_demo/build/prudence_policy_runtime.ifs evidence/qemu_logs/PRUDENCE_policy_runtime.log 60
	$(PYTHON) harness/verify_prudence_policy_runtime.py evidence/qemu_logs/PRUDENCE_policy_runtime.log
