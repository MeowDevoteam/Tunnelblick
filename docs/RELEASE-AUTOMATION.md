# Automated release builds

`.github/workflows/release-binary.yml` builds and attaches Tunnelblick disk images when a beta version tag is pushed. The tag must exactly match `tunnelblick/TBVersionString.txt`; for example, tag `10.1beta07` after the workflow is on `main`.

## Runner requirements

The workflow uses a self-hosted macOS runner labeled `tunnelblick-release`. Configure a dedicated runner for this repository with:

- Xcode 26.0.1 selected and granted Full Disk Access (the Release build creates disk images).
- GNU autotools (`autoconf`, `automake`, and `libtool`), Xcode command-line tools, and Rosetta 2 on Apple Silicon.
- GitHub CLI (`gh`).
- The repository's supported legacy Xcode build location and enough disk space for the first third-party build.

Restrict creation of beta tags to trusted maintainers. This workflow executes tagged source code on the self-hosted machine. In repository Actions settings, allow the workflow's `GITHUB_TOKEN` to have read/write contents access so it can create or update the draft release.

## Running a release

Push a tag whose name matches `TBVersionString.txt` after the workflow commit is on the tagged commit. The workflow runs `tests/run-tests.py`, builds the Release target, and creates or updates a **draft prerelease** containing both the unsigned and ad-hoc-signed DMGs plus `SHA256SUMS.txt`. Review the draft, then publish it from GitHub Releases. The disk images are not Developer ID signed or notarized.
