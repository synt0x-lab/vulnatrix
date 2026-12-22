# SysReptor

Schema version 1.0.0. Target: finding templates, format `templates/v2`, checked with SysReptor 2026.123. Part of a release.

| Vulnatrix | Target | Note |
|---|---|---|
| `title`, `summary`, `description`, `impact` | fields of the same name | Markdown |
| `remediation` | `recommendation` |  |
| `references` | `references` | URLs only, the titles are lost |
| `id`, `cwe`, `owasp` | `tags` | `owasp_top10_2021` is not filled, it is another edition |
| `review.status` | `status` | approved: `finished`, draft: `in-progress` |
| `typicalCvss.vector` | `cvss` | **left out by default**, see below |
| `asvs`, `gobreakx`, `variantOf`, `cwe.rationale`, `changelog` | – | lost |

Retired findings are not exported.

The CWE of some findings depends on the case. The export cannot say so, see
[Findings whose CWE you must check](cwe-check.md).

## Typical CVSS vector

`typicalCvss` is **left out by default**, also in the release file. It describes a typical
case, but SysReptor computes a risk level from a vector and would present it as the rating of the finding. To fill the field, export the file
yourself:

```sh
vulnatrix export --in vulnatrix.json --format sysreptor --include-typical-cvss
```

The command lists the findings that got a vector. Review each of them. A finding without a
typical vector keeps an empty field. The vector is never written into a text field.

## Importing again

SysReptor adds the templates again instead of updating them. Delete the old ones first,
for example by the tag `vulnatrix`.
