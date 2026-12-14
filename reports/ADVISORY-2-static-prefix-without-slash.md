> Original report text sent to the maintainers (Nov 2026). The severity shown here is the severity I suggested; the severity on the published GitHub advisory was set by the maintainers (see the README table).

# Static prefix without a trailing slash matches sibling paths, bypassing guards on static sub-trees

**Packages:** `github.com/labstack/echo/v5` <= 5.4.6, `github.com/labstack/echo/v4` <= 4.16.5 (Go)
**CWE:** CWE-863 (Incorrect Authorization) / CWE-706 (Use of Incorrectly-Resolved Name)
**Suggested severity:** High. CVSS 3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` (7.5), the same impact class as GHSA-375p-5qhx-8wq4.

## Impact

`e.Static(prefix, root)`, `e.StaticFS`, `Group.Static` and `Group.StaticFS` register the route `prefix+"*"`. With a prefix such as `/assets`, which is how the README and the repository's own security test write it, the route also matches `/assetsadmin/private.txt`. The wildcard is then `admin/private.txt`, and Echo serves `<root>/admin/private.txt`.

An application that protects a static sub-tree with a guard route (`e.GET("/assets/admin/*", guard)`) or an auth group (`e.Group("/assets/admin", auth)`) is bypassed by dropping the slash after the prefix. This works in the default configuration, on every OS.

## Details

- Route registration with `pathPrefix+"*"`:
  - v5: echo.go [L634](https://github.com/labstack/echo/blob/f275a6b/echo.go#L634) and [L648](https://github.com/labstack/echo/blob/f275a6b/echo.go#L648), group.go [L159](https://github.com/labstack/echo/blob/f275a6b/group.go#L159)
  - v4: echo_fs.go [L38](https://github.com/labstack/echo/blob/1a99655/echo_fs.go#L38) and [L51](https://github.com/labstack/echo/blob/1a99655/echo_fs.go#L51), group_fs.go [L25](https://github.com/labstack/echo/blob/1a99655/group_fs.go#L25)
- `hasUncleanWildcardPath` checks the boundary only for routes ending in `/*`, so the wildcard `admin/private.txt` under `/assets*` counts as clean.
- `echo_test.go` describes the intended semantics: "no trailing slash shall match /folder and /folder/*", not `/folderX`.
- `static_path_security_test.go` (added with GHSA-v97q-3xf5-rj74) covers this exact setup in its "prefix" mode: `e.Static("/assets", "public")` plus `e.GET("/assets/admin/*", guard)`. It asserts that `PRIVATE_MARKER` is never served, but does not try the slashless alias.

## Proof of concept

Apply this patch to `static_path_security_test.go` (v5 at f275a6b) and run:

```diff
diff --git a/static_path_security_test.go b/static_path_security_test.go
index d84bfd3..8be50ef 100644
--- a/static_path_security_test.go
+++ b/static_path_security_test.go
@@ -102,6 +102,19 @@ func TestStaticRejectsEncodedEmptySegments(t *testing.T) {
 								}
 							})
 						}
+						// PoC (added): other aliases of prefix+"/admin/private.txt" for the same guard.
+						for _, alias := range map[string][]string{
+							"prefix":           {"admin/private.txt"},        // "/assets" + "admin/private.txt"
+							"group middleware": {"/admin/admin/private.txt"}, // matched route /assets/admin/*, param "admin/private.txt"
+						}[mode] {
+							t.Run("poc"+alias, func(t *testing.T) {
+								rec := httptest.NewRecorder()
+								e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, prefix+alias, nil))
+								if strings.Contains(rec.Body.String(), "PRIVATE_MARKER") {
+									t.Errorf("protected content leaked via %s: status=%d body=%q", prefix+alias, rec.Code, rec.Body.String())
+								}
+							})
+						}
 						// Literal percent sequences remain usable with the default static-file decoding policy.
 						if !unescapeFiles {
 							for path, want := range map[string]string{
```


```
go test -run TestStaticRejectsEncodedEmptySegments .
protected content leaked via /assetsadmin/private.txt: status=200 body="PRIVATE_MARKER"
```

The leak appears in all 8 option combinations, including the defaults.

Standalone tests that run on both lines: `zz_poc_test_v5.go` / `zz_poc_test_v4.go`, test `TestPoC_A1_StaticPrefixWithoutSlash`:

```
[A1 e.Static + auth group]  GET /assets/admin/private.txt -> 401 | GET /assetsadmin/private.txt -> 200 "PRIVATE_MARKER" => BYPASS
[A1 e.Static + guard route] GET /assets/admin/private.txt -> 403 | GET /assetsadmin/private.txt -> 200 "PRIVATE_MARKER" => BYPASS
```

## Suggested fix

When the prefix does not end in `/`, register `prefix` and `prefix+"/*"` (redirecting `prefix` to `prefix/` as today) instead of `prefix+"*"`. Alternatively, reject a wildcard that does not start at a segment boundary for static routes.

## AI disclosure

AI tools were used to help find this and to draft this report. I reproduced every result above myself with the attached tests.
