# Vulnatrix

Ready-to-use finding texts for pentest reports: title, summary, description,
impact, remediation and references for 56 common weaknesses of web
applications. Every finding is bound to a CWE and was reviewed before its
release. The texts are kept in one canonical format, with exports for the
reporting tools you already use.

The texts are in the public domain (CC0): copy them into a client report and
change them as you like, without naming the source.

The files are on the [releases page](https://github.com/synt0x-lab/vulnatrix/releases),
signed. The newest dataset always has the same address:

```sh
curl -LO https://github.com/synt0x-lab/vulnatrix/releases/latest/download/vulnatrix.json
```

## Importing into your tool

| Tool | File | Where to import it | Details |
|---|---|---|---|
| SysReptor | `vulnatrix-sysreptor.tar.gz` | Templates, import | [guide](guides/sysreptor.md) |
| PwnDoc, PwnDoc-NG | `vulnatrix-pwndoc.json` | Data, Import / Export | [guide](guides/pwndoc.md) |
| Tools that read SARIF rules | `vulnatrix.sarif` | a rule catalog without results | [guide](guides/sarif.md) |
| Ghostwriter | made with the command below | admin panel, Reporting, Findings, Import | [guide](guides/ghostwriter.md) |
| DefectDojo | made with the command below | Import Scan Results, scan type `Generic Findings Import` | [guide](guides/defectdojo.md) |

Each guide says which field goes where, what is lost, which version was tested
and what happens if you import again.

**Ghostwriter and DefectDojo require a severity.** Vulnatrix does not rate
findings, because the severity depends on the environment. So there is no ready
file for them; you make it with the `vulnatrix` command, which asks for the
severities:

```sh
vulnatrix export --in vulnatrix.json --format ghostwriter
```

## The command

Download the binary of your system from the release, for example on Linux:

```sh
curl -L -o vulnatrix https://github.com/synt0x-lab/vulnatrix/releases/latest/download/vulnatrix-linux-amd64
chmod +x vulnatrix
./vulnatrix version
```

There are binaries for `linux`, `darwin` (macOS) and `windows`, each for `amd64`
and `arm64`. They are not signed with an Apple or a Microsoft certificate, so the
system may warn before the first start. [Verify the download](#verifying-a-release)
instead. With Go 1.27 you can also build it yourself:

```sh
go install github.com/synt0x-lab/vulnatrix/cmd/vulnatrix@latest
```

`vulnatrix help` lists all commands. Only `links` uses the network.

## Using a finding

The texts describe a weakness in general. Add what only you know: the affected
endpoint, the evidence and the severity.

- Some cases fit two findings. [Choosing between similar findings](guides/choosing-a-finding.md)
  shows which one to use.
- For a few findings the CWE depends on the case.
  [Findings whose CWE you must check](guides/cwe-check.md) lists them.
- `typicalCvss` is the CVSS 4.0 vector of a typical case, with its assumptions. It
  is not a rating of your case.

## Fields

| Field | Content |
|---|---|
| `id` | `VX-<CLASS>-<nn>`, stable, never reused |
| `title`, `summary` | plain text |
| `description`, `impact`, `remediation` | Markdown |
| `references` | title and URL of each source |
| `cwe` | `primary`, `related` and, where the choice needs a reason, `rationale` |
| `owasp`, `asvs` | OWASP Top 10:2025 categories and ASVS 5.0.0 requirements |
| `typicalCvss` | a typical CVSS 4.0 vector and its rationale |
| `variantOf` | the more general finding |
| `gobreakx` | cases of [gobreakx](https://github.com/synt0x-lab/gobreakx-vulnerable-go-web-app) in which you can try the weakness |
| `retired` | since when and why the finding is withdrawn, and what replaces it |
| `review` | who approved the text and when, with a hash of the approved content |
| `changelog` | changes of the text after its publication |

The contract is [`schema/vulnatrix.schema.json`](schema/vulnatrix.schema.json).

## Validating the data

Every release contains `vulnatrix.json` and the schema it was built with,
`vulnatrix.schema.json`. **Validate the data with the schema of the same release,
not with an earlier one.** The schema refuses unknown fields, so an earlier schema
rejects data that uses a newer optional field.

`schemaVersion` follows semantic versioning: a new optional field raises the minor
version, a breaking change the major version.

A finding with `retired` was withdrawn. It stays in the data because IDs are never
reused, and it is left out of all exports.

## Maintenance

- **Only reviewed texts are released.** The release build stops if a finding is
  not approved or its text changed after the approval.
- **Published findings do not disappear.** A finding can be withdrawn, but its ID
  and text stay in the data.
- **Changes are listed** in the [changelog](CHANGELOG.md).
- **An error in a text, or a missing finding?**
  [Open an issue](https://github.com/synt0x-lab/vulnatrix/issues) with the ID and, if
  possible, a source.

## Verifying a release

The examples use the version `v0.1.0`. In every command, write the version of the
release that you downloaded instead.

Download the files of the release into one directory, then:

```sh
sha256sum --check SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity="https://github.com/synt0x-lab/vulnatrix/.github/workflows/release.yml@refs/tags/v0.1.0" \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com SHA256SUMS
```

With only some of the files, use `sha256sum --check --ignore-missing SHA256SUMS`.

The files can also be built again from the tag, byte for byte, with the official
Go 1.27.5. The Go package of a Linux distribution can be patched and then gives
other binaries:

```sh
git switch --detach v0.1.0
tools/release-assets.sh v0.1.0 /tmp/vulnatrix-0.1.0
```

## Building

Needs Go 1.27; the tasks need [Task](https://taskfile.dev).

```sh
task validate      # check the findings
task build         # dataset and exports into dist/
task lint test
```

## Citing

[CITATION.cff](CITATION.cff) has the citation. You do not have to cite Vulnatrix in
a client report.

## Licenses

The finding texts and the dataset are dedicated to the public domain under CC0-1.0
([CONTENT-LICENSE](CONTENT-LICENSE)). The code, including the schema, is licensed
under Apache-2.0 ([LICENSE](LICENSE)). CWE is a trademark of The MITRE Corporation.
Vulnatrix is not affiliated with the tools it exports to.
