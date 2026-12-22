# Choosing between similar findings

Some cases fit two findings. This table shows which one to use. Report both only if both
weaknesses are present independently of each other.

| Case | Use | Instead of |
|---|---|---|
| The code for resetting a password can be guessed because the number of attempts is not limited | `VX-AUTH-08` Weak Password Reset Process, if this is the only place without a limit | `VX-AUTH-03` Missing Protection Against Password Guessing |
| A function can be called without a login | `VX-MISC-01` Debug Functionality Enabled in Production, if it is intended for development or diagnosis; `VX-AUTH-10` Missing Authentication for a Critical Function, if it belongs to the application itself | |
| A debug mode is active | `VX-EXC-01` Error Messages Reveal Internal Details, if only detailed error pages are visible; `VX-MISC-01` Debug Functionality Enabled in Production, if debug functions can be used | |
| An upload has no maximum size | `VX-EXC-02` Unbounded Resource Consumption by a Single Request, if only the size is not limited | `VX-UPLOAD-01` Unrestricted File Upload |
| Client-side code inserts a stored value into the page in an unsafe way | `VX-XSS-01` Stored Cross-Site Scripting (XSS), because the value is stored | `VX-XSS-03` DOM-Based Cross-Site Scripting (XSS) |
| An attacker knows the key for signing tokens | `VX-SECRET-01` Hard-Coded Credentials in Code or Client-Side Files, if the key was found in code or in a delivered file; `VX-JWT-01` JWT Signature Not Verified Correctly, if the key can be guessed | |
