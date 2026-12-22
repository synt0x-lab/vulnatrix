# Findings whose CWE you must check

A few findings cover several closely related cases for which CWE has no common entry. Their
primary CWE fits only one of the cases. Check it before you use it in a report.

| Finding | Primary CWE | Use instead |
|---|---|---|
| `VX-MISC-02` Missing or Ineffective Cookie Security Attributes | CWE-1004, if `HttpOnly` is missing | CWE-614 if only `Secure` is affected, CWE-1275 if only `SameSite` is affected |
| `VX-CRYPT-02` HTTPS Not Enforced | CWE-319, if data is transmitted without encryption | CWE-1428 if only HSTS is missing |
| `VX-INCL-01` Local File Inclusion | CWE-98, if the application is written in PHP | CWE-829 for other languages |
| `VX-INFO-03` Sensitive Files Accessible on the Web Server | CWE-552, if files can be retrieved | CWE-548 if only a directory listing is visible |
| `VX-INFO-05` Sensitive Responses Can Be Cached | CWE-525, if the browser stores the response | CWE-524 if only a shared cache is affected |
| `VX-LOGIC-01` Server Trusts Client-Controlled Business Values | CWE-472, if the server should determine the value itself | CWE-1284 if the user may enter the value and only its range is not checked |
| `VX-JWT-01` JWT Signature Not Verified Correctly | CWE-347, if the signature is not checked or is checked incorrectly | CWE-1391 if only the key can be guessed |
| `VX-AUTH-13` Password or E-Mail Change Without Reauthentication | CWE-620, if the password can be changed | CWE-306 if only the e-mail address or other recovery information is affected |
| `VX-EXC-02` Unbounded Resource Consumption by a Single Request | CWE-770, if an upper limit is missing | CWE-1333 if the only cause is a regular expression, CWE-409 if it is only a compressed file |

The reason is in `cwe.rationale` of `vulnatrix.json`. Only the Ghostwriter export contains it, in
the internal field `finding_guidance`; no other target has a field that is certain to stay out of
the client report.
