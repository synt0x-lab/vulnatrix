# Findings whose CWE you must check

A few findings cover several closely related cases for which CWE has no common entry. Their
primary CWE fits only one of the cases. Check it before you use it in a report.

| Finding | Primary CWE | Use instead |
|---|---|---|
| `VX-MISC-02` Missing or Ineffective Cookie Security Attributes | CWE-1004, if `HttpOnly` is missing | CWE-614 if only `Secure` is affected, CWE-1275 if only `SameSite` is affected |
| `VX-CRYPT-02` HTTPS Not Enforced | CWE-319, if data is transmitted without encryption | CWE-1428 if only HSTS is missing |
| `VX-INCL-01` Local File Inclusion | CWE-98, if the application is written in PHP | CWE-829 for other languages |

The reason is in `cwe.rationale` of `vulnatrix.json`. Only the Ghostwriter export contains it, in
the internal field `finding_guidance`; no other target has a field that is certain to stay out of
the client report.
