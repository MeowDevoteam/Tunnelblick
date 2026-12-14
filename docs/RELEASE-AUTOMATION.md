# Automated release builds

`.github/workflows/release-binary.yml` builds and attaches Tunnelblick disk images when a beta version tag is pushed. The tag must exactly match `tunnelblick/TBVersionString.txt`; for example, tag `10.1beta07` after the workflow is on `main`.

## Runner requirements

The workflow uses GitHub's hosted `macos-15` runner; no self-hosted Mac or runner registration is needed. It selects Xcode 26.0.1 and installs GNU autotools during the job. The hosted image must continue to provide Xcode 26.0.1 at `/Applications/Xcode_26.0.1.app`.

The source build guide requires Full Disk Access for Xcode when creating Release disk images. The hosted runner's ability to complete this step must be confirmed by a successful workflow run; if macOS privacy permissions block disk image creation, use a runner setup that supports the required permission.

In repository Actions settings, allow the workflow's `GITHUB_TOKEN` to have read/write contents access so it can create or update the draft release.

## Running a release

Push a tag whose name matches `TBVersionString.txt` after the workflow commit is on the tagged commit. The workflow runs `tests/run-tests.py`, builds the Release target, and creates or updates a **draft prerelease** containing both the unsigned and ad-hoc-signed DMGs plus `SHA256SUMS.txt`. Review the draft, then publish it from GitHub Releases. The disk images are not Developer ID signed or notarized.
