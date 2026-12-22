# PwnDoc and PwnDoc-NG

Schema version 1.0.0. Target: the vulnerability import, checked with PwnDoc 1.7.0 and PwnDoc-NG `3e52fa6`. Part of a release; one file for both.

| Vulnatrix | Target | Note |
|---|---|---|
| `title` | `details[].title` | locale `en` |
| `summary`, `description`, `impact` | `details[].description` | HTML; there is no impact field, so the impact follows under its own label |
| `remediation` | `details[].remediation` | HTML |
| `references` | `details[].references` | URLs only, the titles are lost |
| `typicalCvss.vector` | `cvssv4` | **left out by default**, see below |
| `id`, `cwe`, `owasp`, `asvs`, `gobreakx`, `variantOf`, `changelog`, `review` | – | lost |
| – | `observation`, `vulnType`, `category`, `priority`, `remediationComplexity` | left to you |

Retired findings are not exported.

The CWE of some findings depends on the case. The export cannot say so, see
[Findings whose CWE you must check](cwe-check.md).

## Typical CVSS vector

`typicalCvss` is **left out by default**, also in the release file. It describes a typical
case, but PwnDoc would present it as the rating of the finding. To fill the field, export the file
yourself:

```sh
vulnatrix export --in vulnatrix.json --format pwndoc --include-typical-cvss
```

The command lists the findings that got a vector. Review each of them. A finding without a
typical vector keeps an empty field. The vector is never written into a text field.

PwnDoc shows CVSS 4.0 only if it is switched on in its settings; the default is off.
**PwnDoc-NG has no CVSS 4.0 field**: with `--format pwndoc-ng` the option is an error. The
vector is not converted to CVSS 3.1.

## Importing again

A title that exists is refused; the stored text does not change.
