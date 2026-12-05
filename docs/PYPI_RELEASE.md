# PyPI release procedure

This repository is configured to build and validate both a wheel and source distribution, publish manual test runs to TestPyPI, and publish production releases to PyPI only from a published GitHub Release.

## Before the first upload

1. Confirm that the project name `secpol-audit` is available on PyPI and that the publishing account is controlled by the project maintainer. A GitHub workflow cannot reserve a project name.
2. Sign in to PyPI and enable account two-factor authentication.
3. Open [PyPI Trusted Publishers](https://pypi.org/manage/account/publishing/) and add a pending publisher with:
   - PyPI project name: `secpol-audit`
   - Owner: `anshika-lamba`
   - Repository: `secpol-audit`
   - Workflow: `publish.yml`
   - Environment: `pypi`
4. If using the TestPyPI rehearsal, create the corresponding pending publisher at [TestPyPI Trusted Publishers](https://test.pypi.org/manage/account/publishing/) with the same owner, repository and workflow, but environment `testpypi`.
5. In GitHub repository Settings → Environments, create environments named exactly `pypi` and `testpypi`. Require a reviewer for `pypi`; leave production publication gated by that approval. Restrict production deployments to release tags matching `v*` where the repository's environment settings support that rule.

Trusted Publishing uses GitHub's OIDC identity and short-lived credentials. Do not add a long-lived PyPI API token to repository secrets.

## Test the candidate distribution

After this workflow is merged and the pending TestPyPI publisher and GitHub `testpypi` environment are configured:

1. Open Actions → **Publish Python distributions**.
2. Run the workflow from `main`. A manual run builds both distributions, runs `twine check`, installs the wheel and sdist into clean virtual environments, and publishes only to TestPyPI.
3. Verify the release from TestPyPI in a clean environment:

```bash
python -m venv .venv-pypi-check
# Activate the environment using the command for your shell.
python -m pip install --no-deps --index-url https://test.pypi.org/simple/ secpol-audit==1.0.0
secpol-audit --version
secpol-audit --help
```

TestPyPI does not allow overwriting an existing version. Do not repeatedly dispatch the same version; increment `project.version` and `secpol_audit.__version__` together for a new candidate.

## Publish the production release

After the TestPyPI install check passes:

1. Confirm `project.version` in `pyproject.toml` matches `secpol_audit.__version__`.
2. Create a GitHub Release with tag `v1.0.0` for the current package version.
3. The workflow re-builds and validates that exact tagged source, then waits for approval in the `pypi` environment before uploading.
4. Verify the published files and provenance on [PyPI](https://pypi.org/project/secpol-audit/), then test a clean install:

```bash
python -m venv .venv-pypi-check
# Activate the environment using the command for your shell.
python -m pip install secpol-audit==1.0.0
secpol-audit --version
```

Only a published GitHub Release triggers the production PyPI job. A manual workflow run cannot publish to production PyPI.

## Scope of the distribution

The PyPI wheel contains the installable Python package, console entry points, and fallback dashboard asset. It does not contain the repository's QNX evidence archive, example policy corpus, harness, or QNX SDP/QEMU toolchain. Use the GitHub source repository for the complete codelab and reproducible QNX/QEMU evidence workflow.
