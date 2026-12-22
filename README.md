# Vulnatrix

Ready-to-use pentest finding texts, bound to CWE, in one canonical format with
exports for reporting tools. The texts are CC0-1.0 ([CONTENT-LICENSE](CONTENT-LICENSE)),
the code is Apache-2.0 ([LICENSE](LICENSE)).

Not released yet.

## Choosing a finding

Some cases fit two findings. [Choosing between similar findings](guides/choosing-a-finding.md)
shows which one to use.

## Validating the data

Every release contains `vulnatrix.json` and the schema it was built with,
`vulnatrix.schema.json`. **Validate the data with the schema of the same release,
not with an earlier one.** The schema refuses unknown fields, so an earlier schema
rejects data that uses a newer optional field.

`schemaVersion` follows semantic versioning: a new optional field raises the minor
version, a breaking change the major version.

A finding with `retired` was withdrawn. It stays in the data because IDs are never
reused, and it is left out of all exports.
