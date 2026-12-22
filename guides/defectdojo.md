# DefectDojo

Schema version 1.0.0. Target: Generic Findings Import (JSON), checked with the parser of DefectDojo 3.6.200. Command line only.

| Vulnatrix | Target | Note |
|---|---|---|
| `title`, `impact` | fields of the same name | Markdown |
| `summary`, `description` | `description` |  |
| `remediation` | `mitigation` |  |
| `references` | `references` | Markdown list |
| `cwe` | `cwe`, `cwes` |  |
| `id` | `vuln_id_from_tool`, `tags` |  |
| `owasp` | `tags` |  |
| your answer | `severity` | Info, Low, Medium, High, Critical |
| `typicalCvss`, `asvs`, `gobreakx`, `variantOf`, `cwe.rationale`, `changelog`, `review` | – | lost |

Retired findings are not exported.

The CWE of some findings depends on the case. The export cannot say so, see
[Findings whose CWE you must check](cwe-check.md).

## Severity

DefectDojo requires a severity, and Vulnatrix does not rate findings. Therefore there is no ready
file in a release: run `vulnatrix export --format defectdojo` and give the severities in the dialog,
with `--severity-file` or with `--severity-default`. Without an answer the export fails.

The typical CVSS vector is not exported. The dialog offers its rating; you have to confirm it.

## Findings, not templates

DefectDojo has no import for templates. The texts arrive as findings with `active: false` and
`verified: false`. Use an engagement of their own for them.
