# Methodology

## Approach

- **Manual source review** of Echo's routing (`echo.go`, `group.go`, `router.go`), static file handling
  (`echo_fs.go`, `group_fs.go`, `middleware/static.go`) and `middleware/proxy.go`. No fuzzing was used.
- Focus question: *where can the path that Echo authorizes differ from the path that is served or
  forwarded?* Authorization in Echo is attached to routes and groups, so any later rewriting or a wildcard
  that matches more than intended can bypass it.
- Existing security tests in the repository (`static_path_security_test.go`) were used as the baseline:
  they describe the intended guarantees, and the PoCs probe aliases they do not try.

## Verification

- One `git worktree` per version (v4 and v5, vulnerable and released fixes) so results are comparable.
- Each issue became a small Go test that sets up an app guarding `/…/admin/*` and requests the protected
  resource through an alias. The test logs `BYPASS` or `blocked`.
- An extra test added to the repository's static path security test showed the leak across 8 option
  combinations of the static handlers (16 leaking cases in total before the fixes).
- After the fixes, the PoCs were re-run on v5.4.7 and v4.16.6: issues #1 and #2 are blocked.
  Issue #3 was still reachable when I checked (15 December 2026), matching the advisory's
  "no patched version" status.

## Impact survey

- Started from public Go repositories with 4,000+ stars (1,247 repositories), found 28 that depend on Echo,
  and reviewed 20 that use Echo v4 or v5 directly.
- None combined the vulnerable pattern with access control in a way that was exploitable, so I describe the
  real-world impact as limited.

## Tools

| Tool | Use |
|------|-----|
| Go toolchain (`go test`) | PoC tests and fix verification |
| git, `git worktree` | Parallel checkouts of v4/v5 and fixed releases |
| GitHub CLI (`gh`) | Reading advisories and repository metadata |
| GitHub Security Advisories | Private reporting and coordination |
| AI coding assistant | Code review help and report drafting; results reproduced manually |

## Timeline (2026)

| Date | Event |
|------|-------|
| 20 Nov | Reported the three issues; maintainer accepted and published the advisories the same day |
| 21 Nov | Reviewed the proposed fixes and re-ran the PoCs against them |
| Later | v5.4.7 and v4.16.6 released with the fixes for #1 and #2 |
| 15 Dec | Advisory status re-checked: #1 and #2 fixed, #3 without a patched version, no CVE IDs assigned |
