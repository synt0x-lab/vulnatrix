# SARIF

Schema version 1.0.0. Target: SARIF 2.1.0. Part of a release.

| Vulnatrix | Target | Note |
|---|---|---|
| `id` | `rules[].id` | `guid` is derived from it |
| `title` | `name`, `shortDescription` |  |
| `summary` | `fullDescription` |  |
| `description`, `impact`, `remediation`, `references` | `help.markdown`, `help.text` and `properties` | `text` holds the same Markdown |
| `cwe.primary`, `cwe.related` | `relationships` to the taxonomy `CWE` | `properties.primaryCwe` names the primary one; no CWE tags |
| `owasp`, `asvs`, `gobreakx`, `review.status` | `properties` |  |
| `typicalCvss` | `properties.typicalCvss`, vector and rationale | see below |
| `cwe.rationale`, `variantOf`, `changelog`, reviewer | – | lost |

Retired findings are not exported.

The CWE of some findings depends on the case. The export cannot say so, see
[Findings whose CWE you must check](cwe-check.md).

## What the file is for

It is a rule catalog without results: tools can look up a text by rule ID. DefectDojo
3.6.200 and TriageX read it without an error and create no findings from it. It is not
meant for an upload to GitHub code scanning, which requires `results`.

## Severity

No rule has a `level` or a `security-severity`, because tools read them as a severity.
`typicalCvss` describes a typical case and is not a rating.
