# redfish-profile-lint

A static linter for [Redfish Interoperability Profiles](https://www.dmtf.org/standards/redfish) (DSP0272). It checks profile JSON against the DMTF Redfish schemas and reports problems such as unknown properties, write requirements on read-only properties, invalid enumeration values and malformed URI patterns.

## Install

Requires Python 3.12 or later.

```bash
uv tool install git+https://github.com/sknrao/redfish-profile-lint@v0.1.0
```

## Usage

```bash
redfish-profile-lint profiles/ --fetch-redfish --format markdown
redfish-profile-lint profiles/ --redfish ~/Redfish-Publications --fail-on error
redfish-profile-lint profiles/ --redfish ~/Redfish-Publications --format sarif -o lint.sarif
redfish-profile-lint --list-rules
```

The linter needs the `json-schema`, `csdl` and `profiles` directories of [DMTF/Redfish-Publications](https://github.com/DMTF/Redfish-Publications). `--fetch-redfish` downloads a pinned commit into `~/.cache/redfish-profile-lint`; pass a commit or tag to use another release. You can also set `REDFISH_PUBLICATIONS` to an existing checkout.

Output formats are `json`, `markdown`, `sarif` and `github` (GitHub Actions annotations). The exit status is 0 on success, 1 when a diagnostic reaches `--fail-on`, and 2 for usage or configuration errors.

## Adopting on an existing repository

Record the diagnostics you already have, then fail only on new ones:

```bash
redfish-profile-lint . --fetch-redfish --write-baseline .redfish-profile-lint-baseline.json
redfish-profile-lint . --fetch-redfish --baseline .redfish-profile-lint-baseline.json --fail-on error
```

A baseline entry matches on rule, severity, file, JSON Pointer and offending value. Paths are stored relative to the baseline file. If an entry moves to a new JSON Pointer, for example after inserting an array element before it, it is reported again.

## Configuration

`.redfish-profile-lint.toml` in the working directory is loaded automatically. See [`examples/redfish-profile-lint.toml`](examples/redfish-profile-lint.toml).

```toml
fail_on = "error"
baseline = ".redfish-profile-lint-baseline.json"
exclude = ["archive/**"]
disable = ["UNSCOPED_RESOURCE_OVERREACH"]

[[suppress]]
rule = "METADATA_MISMATCH"
file = "profiles/Legacy.json"
pointer = "/ProfileVersion"
reason = "This file name is referenced by released tooling."
```

Every suppression needs a `reason`. `file` is a glob and `pointer` matches that JSON Pointer and anything below it. Suppressed and baselined diagnostics stay visible in the JSON and Markdown reports.

## GitHub Actions

Copy [`examples/redfish-profile-lint.yml`](examples/redfish-profile-lint.yml) to `.github/workflows/`.

```yaml
name: Redfish profile lint
on: [pull_request]
permissions:
  contents: read
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: sknrao/redfish-profile-lint@v0.1.0
        with:
          path: .
          fail-on: error
```

The action fetches and caches the Redfish schemas, annotates the pull request and writes a SARIF file. Set `upload-sarif: "true"` and grant `security-events: write` to send it to GitHub code scanning.

## Rules

| Rule | Checks |
|---|---|
| `JSON_SYNTAX_ERROR` | The file is valid JSON without duplicate keys. |
| `METADATA_MISMATCH` | The file name agrees with `ProfileName` and `ProfileVersion`. |
| `STALE_SCHEMA_DEFINITION` | The declared `SchemaDefinition` supports the features used. |
| `UNKNOWN_SCHEMA_OR_PROPERTY` | Resources, properties, actions and parameters exist in the Redfish schemas. |
| `WRITE_ON_READONLY_PROPERTY` | Write requirements are not placed on read-only properties. |
| `INVALID_ENUM_OR_COMPARE_VALUE` | Values belong to the property's enumeration. |
| `INVALID_ACTION_PARAMETER_KEYWORD` | Action parameters use parameter keywords. |
| `INVALID_PROFILE_STRUCTURE` | The profile follows the RedfishInteroperabilityProfile schema. |
| `URI_PATTERN_DEFECT` | URI patterns are well formed, match a schema URI and require Redfish 1.6. |
| `UNSCOPED_RESOURCE_OVERREACH` | Device-specific profiles scope generic resources. |
| `REPLACES_PROPERTY_MANDATORY_TRAP` | Resources behind either-or replacement links state a `ReadRequirement`. |
| `RESOURCE_LINK_LEVEL_CONFLICT` | Mandatory links and child resources do not depend on recommended resources. |

## Limitations

- `UNSCOPED_RESOURCE_OVERREACH` recognises device-specific profiles by name (network adapter, cooling and sustainability profiles).
- Profiles directly under the scanned directory are labelled `approved` and those in subdirectories `working`, following the OCP HWMgmt-OCP-Profiles layout. Use `--maturity` to override this.
- The linter inspects one profile at a time and does not compare profiles with their prose documentation.

## Development

```bash
uv run pytest
```

## License

Apache-2.0. The Redfish schemas are downloaded separately from DMTF and are covered by their own license.
