# Fork maintenance guide

Personal fork of Teleport. `origin` = `k3k8/teleport` (ours),
`upstream` = `gravitational/teleport`. Treat `upstream` as fetch-only.

`master` is an upstream release tag plus a short, linear series of our
commits. There are no other long-lived branches. Every released state is
also kept by its tag (`v<upstream>-k3k8.<n>`), so rewriting `master` loses
nothing.

## What this fork changes

| Area       | Files                                                                                             | Why                                                                                                          |
| ---------- | ------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| OIDC login | `lib/auth/oidc_service.go` (+ test), one line in `lib/auth/auth.go`, `lib/auth/auth_with_roles.go` | The open source build has the OIDC connector resource but no implementation behind it. Ours uses zitadel/oidc. |
| OIDC HTTP  | `lib/web/apiserver.go`, `lib/auth/apiserver.go`                                                   | `/webapi/oidc/*` on the proxy and `/oidc/requests/validate` on auth, which upstream registers elsewhere.      |
| CI         | `.github/workflows/`, `Dockerfile.buildbox`, `Dockerfile.oss`                                     | AGPL binaries and a container image from a prebuilt buildbox. Upstream's workflows are removed.              |

The OIDC code is written to the shape of upstream's GitHub login
(`lib/auth/github.go` and the `github*` handlers in the two `apiserver.go`
files). It does not implement SSO as an MFA method
(`CreateOIDCAuthRequestForMFA` returns an error).

## Tracking upstream

We follow **the latest patch release of the same minor** (18.11.x), by tag.

What upstream publishes changed in November 2026, and it matters here:

- The public repository is now an export of a private one. As of January 2027,
  v18.11.10 is the only 18.11 patch release after v18.11.1 with a public tag,
  and source arrives weeks after the binaries. Check the
  [changelog](https://goteleport.com/docs/changelog/) for releases that have
  no tag yet.
- Some releases are "private security releases", with no details and no
  source at first. GitHub advisories have not been published since June 2025.
  **No advisory does not mean no security fix**: read the commit subjects.
- The export has no Go tests, no test helpers, and a single workflow.
  v18.11.0 still had 2,044 test files.
- Each export ends with a "Normalize export dependencies" commit, so a tag is
  not an ancestor of `branch/v18`. Rebase tag to tag, not onto the branch.

```bash
git fetch upstream --tags
OLD=v18.11.0 NEW=v18.11.10

# 1. Did upstream touch what we copied or patched? Mirror login fixes into OIDC.
git diff $OLD $NEW -- lib/auth/github.go lib/auth/oidc.go lib/auth/sso_mfa.go \
  lib/auth/apiserver.go lib/client/sso
git diff $OLD $NEW -- lib/web/apiserver.go | grep -n -i -A30 'github\(Login\|Callback\)'
git log --oneline $OLD..$NEW | grep -iE 'secur|bypass|dos|panic|crash|leak|sso|oidc'

# 2. Replay our commits onto the new tag, in a worktree
git worktree add -b follow/$NEW ../teleport-follow origin/master
cd ../teleport-follow && git rebase --onto $NEW $OLD
git range-diff $OLD..origin/master $NEW..HEAD   # only expected differences?

# 3. Only our two workflows may remain (upstream ships its own build-oss.yaml)
git ls-tree -r --name-only HEAD .github/workflows

# 4. Test (see below), add a line to "History", open a draft PR to look at.
#    Do not merge the PR: a merge would leave two copies of every commit.

# 5. After approval, move master. It is rewritten, so this is a force push
git push --force-with-lease origin follow/$NEW:master
```

Fixes to commits that were already released are added as new commits, not
squashed into old ones.

## Testing

Upstream's tests are gone, so the fork carries its own for the part it owns.
They talk to a fake provider on loopback and need no network.

```bash
export GOTOOLCHAIN=$(make -s -C build.assets print-go-version)
go build ./lib/auth/ ./lib/web/
go test -run TestOSSOIDC ./lib/auth/
go vet ./lib/auth/ ./lib/web/
```

Then build everything once the way CI does (`Dockerfile.buildbox`, then the
steps of `build-oss.yaml`) and, with the old and the new binary on one data
directory, check: web login, `tsh login`, upgrade with a session open, and
going back to the old version.

## Building and releasing

1. Pushing `master` runs **Build Buildbox** when `Dockerfile.buildbox` or
   `build.assets/versions.mk` changed. Wait for it: the next step uses the
   image it publishes, and with the old one you get the old toolchain.
2. Push one tag, `v<upstream>-k3k8.<n>` (`n` goes up with each rebuild):

   ```bash
   git tag v18.11.10-k3k8.1 && git push origin refs/tags/v18.11.10-k3k8.1
   ```

   **Build OSS Binaries** then publishes the image
   `ghcr.io/k3k8/teleport:<tag>` (and `latest`), Linux and macOS tarballs on
   GitHub Pages, and a Windows zip on the release. Pages holds only the
   newest tag.

The workflow regenerates `api/version.go` from the tag, because upstream's
tags do not always carry the right version (v18.11.0 said 18.10.7). Do not
commit version files.

## History

| Date       | Base      | Notes                                                                                                                                                                                                                                   |
| ---------- | --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 2026-08-05 | v18.10.3  | clang and llvm added to the buildbox for the IronRDP wasm build.                                                                                                                                                                        |
| 2026-10-22 | v18.11.0  | All 49 upstream workflow files removed by one commit. `k3k8.2` publishes the macOS tarball, `k3k8.3` stamps the version.                                                                                                                                  |
| 2027-01-01 | v18.11.10 | Our "disable upstream workflows" commit is gone, upstream removed them itself. Mirrored upstream `a37feeeb9ff` into the OIDC login: a short `tsh login` no longer signs the user out of the web UI. Added tests and this file. |
