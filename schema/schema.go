// Package schema embeds the published JSON Schema.
package schema

import _ "embed"

// JSON is the schema of vulnatrix.json. A source file under findings/ is
// validated against its $defs/finding.
//
//go:embed vulnatrix.schema.json
var JSON []byte
