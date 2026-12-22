# Ghostwriter

Schema version 1.0.0. Target: the CSV of the findings library, checked with Ghostwriter 7.3.9. Command line only.

| Vulnatrix | Target | Note |
|---|---|---|
| `title` | `title` |  |
| `summary`, `description` | `description` | HTML |
| `impact` | `impact` | HTML |
| `remediation` | `mitigation` | HTML |
| `references` | `references` | HTML list |
| `id` | `finding_guidance`, `tags` |  |
| `cwe`, `owasp` | `tags` |  |
| `cwe.rationale` | `finding_guidance` | an internal note, see below |
| your answer | `severity` | Informational, Low, Medium, High, Critical; these must exist in your installation |
| – | `finding_type` | always `Web` |
| – | `replication_steps`, `host_detection_techniques`, `network_detection_techniques` | empty, left to you |
| `typicalCvss`, `asvs`, `gobreakx`, `variantOf`, `changelog`, `review` | – | lost |

Retired findings are not exported.

## Finding guidance

Ghostwriter describes `finding_guidance` as notes for your team, and the report templates that
come with it do not print the field. It is available to templates, however: do not use it in a
template of your own. For findings whose CWE depends on the case, the note says which CWE fits.

## Severity

Ghostwriter requires a severity, and Vulnatrix does not rate findings. Therefore there is no ready
file in a release: run `vulnatrix export --format ghostwriter` and give the severities in the dialog,
with `--severity-file` or with `--severity-default`. Without an answer the export fails.

The typical CVSS vector is not exported. The dialog offers its rating; you have to confirm it.

## Importing again

The Ghostwriter documentation says that a finding with the same title is updated. Version
7.3.9 adds it again. Delete the old ones first, for example by the tag `vulnatrix`.
