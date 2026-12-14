# Access-control bypasses in the Echo Go web framework

Research notes, proof-of-concept tests and references for three access-control
vulnerabilities I reported in [labstack/echo](https://github.com/labstack/echo)
(Go web framework, v4 and v5 lines), November 2026.

All three were reported through GitHub Security Advisories. The maintainer
accepted and published them on 20 November 2026. **No CVE ID has been assigned
yet**, and the advisories carry no CVSS vector (the maintainer set only a severity).

## Advisories

| # | Advisory | Component | CWE | Severity | Status |
|---|----------|-----------|-----|----------|--------|
| 1 | [GHSA-w5j2-g3fc-pwr6](https://github.com/labstack/echo/security/advisories/GHSA-w5j2-g3fc-pwr6) | Proxy middleware `Rewrite` resolves `../` after routing | CWE-22, CWE-863 | High | Fixed in v5.4.7 / v4.16.6 |
| 2 | [GHSA-76qj-xf66-r429](https://github.com/labstack/echo/security/advisories/GHSA-76qj-xf66-r429) | Static prefix without a trailing `/` matches sibling paths | CWE-863 | High | Fixed in v5.4.7 / v4.16.6 |
| 3 | [GHSA-5hp7-4fcm-57f9](https://github.com/labstack/echo/security/advisories/GHSA-5hp7-4fcm-57f9) | `Static` middleware on a group serves the matched route's wildcard before sub-group auth | CWE-863 | Medium | No patched version listed in the advisory |

Affected before the fixes: `echo/v5 <= 5.4.6` and `echo/v4 <= 4.16.5`.

## What each issue is

1. **Proxy rewrite (GHSA-w5j2-g3fc-pwr6).** With `Rewrite`/`RegexRewrite`, Echo resolves `.` and `..`
   segments *after* the router has chosen the route and its middleware. A request to
   `/api/x/../admin/users` matches the unprotected `/api/*` proxy route, but the upstream receives
   `/admin/users`, so access control attached to `/api/admin` is skipped.
2. **Static prefix (GHSA-76qj-xf66-r429).** `e.Static("/assets", root)` registers `/assets*`, which also
   matches `/assetsadmin/private.txt`. A guard on `/assets/admin/*` does not cover that alias.
3. **Group static middleware (GHSA-5hp7-4fcm-57f9).** `middleware.Static` builds the file path from the
   wildcard of the route that matched, before that route's own middleware runs, so access control on a
   sub-group can be skipped. For this one I publish only a summary and the advisory link; the advisory
   lists no patched version, so there is no proof-of-concept here.

## Repository contents

```
poc/echo-v5/poc_test.go   PoC tests for #1 and #2 against Echo v5
poc/echo-v4/poc_test.go   PoC tests for #1 and #2 against Echo v4
poc/RESULTS.md            Output on vulnerable and patched releases
reports/                  The original reports for #1 and #2 as sent to the maintainer
docs/METHODOLOGY.md       How the bugs were found, tools used, impact survey
REFERENCES.md             Citations (advisories, repository, related Echo advisories)
```

## Reproducing (issues #1 and #2 only)

```bash
git clone https://github.com/labstack/echo && cd echo
git checkout v5.4.6                       # or v4.16.5 for the v4 line
cp /path/to/this-repo/poc/echo-v5/poc_test.go ./zz_poc_test.go
go test -run TestPoC -v .                 # BYPASS lines = vulnerable
git checkout v5.4.7 && go test -run TestPoC -v .   # blocked lines = fixed
```

Run this only against your own checkout. Do not point it at systems you do not own.

## AI assistance

I used an AI coding assistant to help review the code and draft the reports, and I reproduced every
result myself with the tests in this repository. The GitHub advisories carry the "submitted with AI
assistance" label for the same reason.

## Scope and limits

- Real-world impact looks small: I reviewed 20 public Go projects that use Echo v4 or v5 directly and
  found none that was exploitable. See `docs/METHODOLOGY.md`.
- Findings are about default behaviour of the framework when route or group level access control is
  combined with static files or the proxy rewrite. They are not remote code execution.

## Author

Ho Viet Anh, [github.com/AndyAnh174](https://github.com/AndyAnh174). Reporter credit on all three
advisories.

## License

My original material (notes and tests) is released under the MIT License, see `LICENSE`.
Echo itself is MIT-licensed by LabStack.
