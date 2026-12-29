# Verified GitHub Actions release pipeline

This CI-only workflow is the proposed durable process for future dual Ubuntu 22.04/24.04 releases. It does not publish on a push or a PR. The existing v0.3.14 tag and its five assets stay unchanged. No local/Windows computer participates in build, validation, artifact generation or publication.

## Build and qualification

1. The exact release source must have been merged to `main` by a merge commit, with identical tree to the qualified PR head. Package once in `stable-candidate-artifact.yml`; a separate main-push-only `attest-main` job in the same build workflow verifies the package from that exact build and signs its provenance using GitHub artifact attestations. This limits OIDC/attestation writes to main and keeps PR/package jobs read-only. Neither a rebuilt local archive nor a release-time provenance attestation is accepted.
2. Both native Ubuntu jobs (`native-ubuntu (22.04)` and `(24.04)`) and both native package-transaction jobs must succeed. Both unique `native-ubuntu-evidence-22.04`/`24.04` ZIPs must contain `native-validated-SHA256SUMS.txt` byte-identical to the single package ZIP manifest. Main package archive metadata digest, tar hash, embedded exact SOURCE_COMMIT and VERSION, and GitHub-hosted signed provenance (repo, workflow, source digest and main ref) are verified. Standalone reboot both distros, ordinary, Safe Apply, readiness, coverage, PR-only strict (Noble baseline/candidate plus Jammy candidate) and signed APT package-engine are required. The exact existing private hosted Docker cgroup startup blocker may be acknowledged explicitly only for the named failing steps and matching actual error output; it remains a failure in CI-GATES, not a pass. Other non-success jobs refuse qualification.
3. The source commit must contain versioned `docs/INSTALL_vX.Y.Z.en.md`, `docs/INSTALL_vX.Y.Z.fa.md`, `docs/RELEASE_NOTES_vX.Y.Z.md`, containing the version marker; maintain those documents during development. The release workflow copies the exact docs and qualified archive, deterministically creates CI-GATES.json from GitHub's verified job/artifact metadata, and SHA256SUMS covering four assets. No release-time build. Release notes come from exact main docs.

## Explicit workflow dispatch gates

Run `Verify, stage or publish qualified release` from `main` only. Inputs:
- `mode`: `verify` (read-only token), `stage` (create or complete draft only), `publish` (publish an existing complete draft only).
- `version`: stable semantic version without `v`; `source`: exact 40-character current main SHA; `pr`: exact merged qualification PR number.
- `gates`: JSON object with exact distinct run IDs for `ordinary`, `coverage`, `safe`, `readiness`, `reboot`, `artifact`, `strict`, `apt`. Six push runs must be exact current main; strict/APT must be exact merged PR head. Example shape (illustrative IDs, never use): `{"ordinary":1,"coverage":2,"safe":3,"readiness":4,"reboot":5,"artifact":6,"strict":7,"apt":8}`.
- `release_id`: `0` for verify or creation of a new draft when no tag/release exists, otherwise the precise existing numeric draft ID. Publish requires that existing ID.
- `allow_hosted_cgroup_blocker`: false by default; true only when the exact pre-application infrastructure limitation has been independently reviewed/acknowledged. Evidence is checked, never presumed.

First run `verify` and independently review successful logs. When explicitly approved, run `stage` with the identical source/version/run IDs; a unique absent release can be created as an unpublished draft, or the exact numeric existing draft reconciled. Never overwrite/delete/retry existing assets. New missing-only uploads are pinned to the numeric release ID with no credential-forwarding redirects; each uploaded asset is independently downloaded and hash-checked, all five must match exact bytes. A stage verifying a complete unchanged draft is idempotent. If a failed stage may have mutated a draft, inspect the release by ID; do not blindly retry or delete assets. A partially started/mismatched asset fails closed and is an explicit manual reconciliation blocker.

Only after independent complete stage verification and explicit publication authorization run `publish` with identical inputs and exact draft ID. The publish job rechecks the source, all qualification, native manifests, signed provenance, unique draft, existing tag (if any), all five downloaded asset bytes and main head. It cannot create or upload an asset. It publishes latest/non-prerelease and verifies the tag, exact latest release and all asset bytes again. No production installation or independent security audit is implied. Do not dispatch against older published release tags. No automatic publication.

## CI-only qualification

`Release publication contract (no mutation)` runs isolated tests on a PR, using fake GitHub API/transport and artifact fixtures; no token or release mutation. Real build attestation and manual release stages are required on future exact main, not claimed from mocks. This workflow does not replace the standard native, resource, security or recovery gates.
