package finding

import (
	"maps"
	"regexp"
	"slices"
)

// classes are the CLASS part of an ID. Where gobreakx has a class for the same
// weakness, the code is the same. A code is never renamed; new ones are added
// here together with their first finding.
var classes = map[string]string{
	"AUTH":   "authentication and sessions",
	"AUTHZ":  "missing or incorrect authorization of a function",
	"CMDI":   "OS command injection",
	"CODE":   "code injection",
	"CORS":   "cross-origin resource sharing",
	"CRYPT":  "cryptographic failure, TLS included",
	"CSRF":   "cross-site request forgery",
	"DEP":    "third-party components",
	"DESER":  "deserialization of untrusted data",
	"EXC":    "error handling and resource limits",
	"IDOR":   "missing authorization of a single object",
	"INCL":   "file inclusion",
	"INFO":   "disclosure of information",
	"JWT":    "JSON Web Tokens",
	"LOGIC":  "business logic",
	"MASS":   "mass assignment",
	"MISC":   "misconfiguration",
	"NOSQL":  "NoSQL injection",
	"RACE":   "simultaneous requests",
	"RATE":   "missing limit on repeated calls",
	"REDIR":  "redirects",
	"SECRET": "credentials in code or delivered files",
	"SQLI":   "SQL injection",
	"SSRF":   "server-side request forgery",
	"SSTI":   "server-side template injection",
	"TRAV":   "path traversal",
	"UPLOAD": "file upload",
	"XSS":    "cross-site scripting",
	"XXE":    "XML external entities",
}

// Classes returns the known class codes in order.
func Classes() []string { return slices.Sorted(maps.Keys(classes)) }

var idPattern = regexp.MustCompile(`^VX-([A-Z][A-Z0-9]*)-([0-9]{2})$`)
