# Release Process

Releases are produced by GitHub Actions from an immutable version tag and published to crates.io with trusted publishing. No long-lived registry token is involved. Automation normally proposes the version, tags the merge, and starts publication; see [Automated releases](#automated-releases).

## One-time repository setup

Repository administrators must configure:

1. a protected `crates-io` environment, limited to `v*` tags, for the publish job;
2. a crates.io trusted publisher bound to this repository, the `release.yml` workflow, and the `crates-io` environment;
3. protected `main` and `v*` tags with required CI and security checks;
4. least-privilege default Actions permissions and no workflow approval of pull requests;
5. GitHub Pages with “GitHub Actions” as its source if documentation deployment is enabled.

Every publication uses crates.io trusted publishing. Only a real release runs the publish job in the
`crates-io` environment; there, `rust-lang/crates-io-auth-action` exchanges the job's GitHub OIDC
identity for a short-lived token, and the action revokes that token when the job ends. The workflow
reads no registry secret and has no token fallback, so a failed exchange fails the release. Do not
add a crates.io API token as a repository, environment, or organization secret for this workflow.

## Prepare the release

These changes land on `main` through ordinary reviewed pull requests, before
automation opens the release proposal.

1. Check that the version automation will propose fits SemVer and the crate’s pre-1.0 compatibility policy. Do not bump `Cargo.toml` or `Cargo.lock` by hand outside a release proposal.
2. Keep the release’s entries under `Unreleased` in `CHANGELOG.md`; the release proposal moves them into a dated section for the version.
3. Ensure every changelog link targets an existing tag or release.
4. Update migration and behavior documentation for compatibility or semantic changes.

## Validate the release proposal

The version bump exists only on the release proposal (see
[Automated releases](#automated-releases)), so run these checks on the exact
proposal commit under review, not on `main`. Otherwise the package listing,
archive and dry run check the previous version.

1. Note the head commit of the release proposal pull request that is under review.
2. In a clean worktree, fetch it and check it out detached, for example
   `git fetch origin automation/release` and then `git switch --detach <commit>`.
   Confirm that `git status --short` prints nothing and that `Cargo.toml` shows the proposed version.
3. Run the full matrix in [TESTING.md](../TESTING.md).
4. Inspect the exact package contents and generated `.crate` archive:

```bash
cargo metadata --locked --no-deps --format-version 1
cargo package --list --locked
cargo package --locked
cargo publish --dry-run --locked
```

If the proposal head changes, for example because automation updated it after
`main` advanced, repeat these checks on the new head.

The `.crate` built here is a preview of the contents, not of the published
bytes. Cargo records the commit it was packaged from in `.cargo_vcs_info.json`,
and the release workflow packages the commit that lands on `main`, which has a
different ID whether the proposal is merged or squashed. Rebuilding the package
locally from that merge commit inspects the merged source and the expected
package contents (the file list and the sources); it does not prove which bytes
will be uploaded. The release job verifies byte identity only after it
publishes: it downloads the crate from crates.io and compares its checksum with
the archive that job built and uploaded. Automation tags the merge and starts
the publish job without waiting, and the tag limit on the `crates-io`
environment is not an approval step. To finish the content inspection first, add
a required reviewer to the `crates-io` environment (repository Settings,
Environments) before you merge, and approve the job only after the inspection
passes. The approval comes before the job builds its package, so no CI archive
or checksum exists to compare at that point. Checking bytes before publication
would need the workflow to make the package or its digest available before
approval, which it does not do today. Remove the reviewer afterwards if routine
releases should not wait.

The version must not already exist on crates.io when a routine release begins. The tagged workflow may observe an existing version when a prior run published successfully but failed later. It must then verify the locally rebuilt package against the canonical crates.io checksum before continuing.

## Publishing credentials

Never pass a crates.io token on a command line, store it in shell history, commit it, or add it as a long-lived secret. If the local rebuild does not match the canonical crates.io archive, stop and investigate; do not attach a different artifact under the same version.

## Automated releases

After CI and Security pass on the current `main` commit, `auto-release.yml`
uses the shared ThreatFlux reusable workflow to open or update a version-bump
pull request from `automation/release`. The proposal follows the same
code-owner review and merge rules as other changes. Automation tags only the
exact verified merge commit of the same-repository release proposal, after CI
and Security pass on that commit. `main` may have moved on by then. The
proposal head and its merge commit must both have verified signatures and the
same base commit and source tree. If `main` advances before the proposal
merges, wait for automation to update the proposal against the new head and
review the updated version. If CI or Security fails on the merge commit, Auto
Release names the version and fails, or only warns if both also started for a
newer commit. Rerun the failed check if the failure was temporary. If the
version still remains untagged, restore the last tagged manifest and lockfile
version through a reviewed PR so automation can propose the release again. In
the same PR, move the entries of the untagged version in `CHANGELOG.md` back
under `Unreleased`, remove its heading and its link at the end of the file, and
make the `[Unreleased]` link compare from the last tag again.
A maintainer listed in `REVIEWED_RELEASE_AUTHORS` in `auto-release.yml` may
instead open the proposal from `automation/release` themselves, with the same
title and signed commits. Automation tags its merge only when someone other
than its author who has write access to the repository approved the exact
proposal head, and the same signature, base and tree checks pass. Auto
Release runs `scripts/release_approval.py` from `main` as it stood before the
merge, so a proposal cannot change the rule that approves it.

Automation does not tag a merged version on a later commit. To recover one
whose own merge commit can't pass its checks, either restore the last tagged
version as described above, or have a listed maintainer open a proposal from
the current `main` that bumps the manifest and lockfile to the next version,
titled `chore(release): vX.Y.Z`. Every check requires the merge itself to
introduce the version, so the untagged version cannot be proposed again; it is
skipped and its changes ship in the next version. In that proposal,
rename its `CHANGELOG.md` section to the next version, and change its link and
the `[Unreleased]` link at the end of the file to that version too. Merge the
proposal against the same `main` commit.

The workflow uses an installation token from the ThreatFlux automation
GitHub App (organization variable `TF_AUTOMATION_APP_ID` and secret
`TF_AUTOMATION_APP_PRIVATE_KEY`) with repository-scoped contents and
pull request write permissions. The App's tag push starts `release.yml`
through its tag trigger. The reusable workflow explicitly dispatches
`release.yml` only on the `GITHUB_TOKEN` fallback path, where a tag push
cannot start another workflow.

The shared workflow infers a minor bump for breaking changes before 1.0.
Explicit manual bump inputs still apply. Automatic refresh retains a higher
version in an open release proposal and updates the proposal branch
without force-pushing.

The App creates the GitHub release with notes that list only breaking, feature, and fix commits.
When a release has none of those (for example a forced patch release of `ci:` and `docs:`
commits), the body is only its `## Release <tag>` heading, and `release.yml` replaces it with
GitHub's generated notes for the changes since the previous release.

## Rehearse a release

Both release workflows accept a `dry_run` dispatch input that never tags, releases, publishes, or
uploads anything:

```bash
gh workflow run auto-release.yml -f dry_run=true
gh workflow run release.yml -f dry_run=true -f version=X.Y.Z
```

The auto-release dry run logs the version and tag the next release would take and the files its
version-bump commit would rewrite. It analyzes only after CI and Security have passed on the
dispatched commit; otherwise the release job is skipped. Like a real run, it fails if the
`Cargo.toml` version is lower than the latest release tag. The `release.yml` dry run
builds the dispatch ref (add `--ref <branch>` to rehearse another branch), needs no tag, and stages
the same `Cargo.toml`/`Cargo.lock` version bump as the release proposal in a
local, unpushed commit. It then runs the full test matrix and the publish-job gates that apply before a tag
exists, through `cargo package` and `cargo publish --dry-run --locked`. It skips the
`Verify annotated tag is on main` and `Recheck immutable release tag` checks, the `crates-io`
environment, crates.io authentication and upload, the artifact upload, and the GitHub release. It
fails if the version is already on crates.io. A dispatch without `dry_run` rejects `version`.

## Tag by hand

Automation creates the tag. Tag by hand only when it cannot, on a reviewed commit on `main` that already carries the version. The tag must be annotated and its name must exactly match the package version. Name the merge commit explicitly, because a worktree left on the release proposal commit from the validation steps would otherwise tag that commit, which the release workflow rejects when it is not on `main`:

```bash
git fetch origin main
git tag -s vX.Y.Z <merge-commit-on-main> -m "threatflux-package-security X.Y.Z"
git push origin vX.Y.Z
```

If signed tags are not available under the project’s key policy, use an annotated tag and preserve the GitHub audit trail. Never reuse or move a published release tag.

For every tag, the release workflow verifies:

- the tag is a valid `vMAJOR.MINOR.PATCH` release tag;
- the tagged commit is on `main`;
- the tag and `Cargo.toml` versions agree;
- the crates.io state is valid: unpublished for a new release, or an exact package-checksum match for a recovery rerun;
- formatting, linting, tests, docs, security policy, and package dry-run pass;
- the published artifact is the same generated `.crate` archive that was verified;
- the GitHub release contains the canonical `.crate`, its checksum, and the package-content list;
- GitHub records build provenance for the canonical `.crate` through an artifact attestation.

## Verify after publication

After the workflow succeeds:

```bash
cargo search threatflux-package-security --limit 1
cargo info threatflux-package-security@X.Y.Z
```

Also verify:

- the crates.io version and docs.rs build;
- the GitHub release notes, canonical archive, checksum, and package-content list;
- the artifact attestation recorded by GitHub for that archive;
- a clean consumer can compile the documented quick start;
- release and documentation workflows are green.

## Failure recovery

### Failure before crates.io publication

Fix the release commit, choose a new tag if the old tag was pushed, and rerun through the normal workflow. Delete an unpublished erroneous tag only when repository policy allows it and the exact remote target has been verified.

### Crates.io succeeded, later steps failed

A crates.io version is immutable. Do not move the tag, rebuild a different archive with the same version, or republish.

Use the immutable release tag and the canonical crates.io archive/checksum to finish the GitHub release manually or through a narrowly scoped recovery workflow. If the published crate itself is defective, yank it when appropriate and publish a new patch version. Yanking is not deletion and should include an explanation.

The normal workflow supports rerunning the same immutable tag after a publish-stage partial failure. It rebuilds the package, requires the checksum to match crates.io, downloads and re-attests the canonical archive, and creates or updates the GitHub release without republishing. Existing release assets are replaced only with the checksum-verified canonical artifacts.

### Compromised or incorrect release

Stop the workflow, preserve logs and provenance, rotate any affected credentials, and follow [SECURITY.md](../SECURITY.md). Publish a corrective version and advisory; never conceal the incident by rewriting tags or assets.
