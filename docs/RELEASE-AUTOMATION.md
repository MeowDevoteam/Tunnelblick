# Automated release builds

`.github/workflows/release-binary.yml` builds and attaches Tunnelblick disk images and an app ZIP when a beta version tag is pushed. The tag version must match `tunnelblick/TBVersionString.txt`; for version `10.1beta09`, either `10.1beta09` or `v10.1beta09` is accepted.

## Runner requirements

The workflow uses GitHub's hosted Apple Silicon `macos-15` runner; no self-hosted Mac or runner registration is needed. It selects Xcode 26.0.1 and installs GNU autotools during the job. The hosted image must continue to provide Xcode 26.0.1 at `/Applications/Xcode_26.0.1.app`. Tunnelblick builds a universal binary on either Intel or Apple Silicon; the Apple Silicon build also requires Rosetta for the legacy Intel LZO build.

The source build guide requires Full Disk Access for Xcode when creating Release disk images. The hosted runner's ability to complete this step must be confirmed by a successful workflow run; if macOS privacy permissions block disk image creation, use a runner setup that supports the required permission.

In repository Actions settings, allow the workflow's `GITHUB_TOKEN` to have read/write contents access so it can create or update the draft release.

## Running a release

Push a matching beta tag after the workflow commit is on the tagged commit, or run **Build release binaries** manually from the Actions tab with the workflow branch set to `main` and `release_tag` set to the existing tag. The manual option lets you build a tag created before this workflow version without moving the tag. The workflow runs `tests/run-tests.py`, builds the Release target, and creates or updates a prerelease containing unsigned and ad-hoc-signed DMGs, an ad-hoc-signed app ZIP, and `SHA256SUMS.txt`. For ZIP installation, extract the archive first and open `Tunnelblick.app` from the extracted folder rather than from a mounted disk image. These packages are not Developer ID signed or notarized.

Ad-hoc signatures omit the hardened runtime: without a Developer ID Team ID, hardened-runtime library validation can block the bundled Sparkle framework. Developer ID signing retains the hardened runtime.

Run **TOTP regression tests** from the Actions tab to execute the authentication regression suite on GitHub-hosted Apple Silicon macOS without building or publishing a release.
