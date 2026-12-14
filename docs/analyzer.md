# Deterministic configuration analyzer

The `analyze` command performs a small set of transparent defensive checks on one local configuration file. It does not call an AI service, access the network, execute the configuration, or modify the input.

Inspect the complete machine-readable catalog before configuring integrations:

```bash
da-config-audit rules
```

The catalog is versioned and sorted deterministically. It exposes each stable rule ID, domain, severity, description, and remediation guidance, and remains advisory-only.

## Usage

```bash
da-config-audit analyze path/to/config --domain docker
da-config-audit analyze path/to/nginx.conf --domain nginx
da-config-audit analyze path/to/sshd_config --domain linux
```

Run only an explicitly reviewed rule allowlist by repeating `--rule`:

```bash
da-config-audit scan services --domain docker --pattern "**/compose*.yaml" --rule privileged-container --rule writable-docker-socket
```

Unknown, duplicate, empty, and cross-domain selections fail closed. JSON reports record `ruleset_version` and the sorted `enabled_rules`; baseline comparison rejects a different enabled set. Omitting `--rule` enables every cataloged rule for the selected domain.

Analyze an explicitly selected, bounded set of files below a directory:

```bash
da-config-audit scan services --domain docker --pattern "**/compose*.yaml"
da-config-audit scan nginx --domain nginx --pattern "**/*.conf" --max-files 250
```

`scan` requires both a domain and a relative glob instead of guessing file types. It sorts matches for reproducible output, rejects parent traversal and symlink roots, limits a run to 100 files by default (1,000 maximum), and applies the per-file 1 MB limit. Invalid matched files are reported alongside successful results; nothing is modified.

With the Docker test environment, explicitly mount only the file being reviewed:

```bash
docker compose run --rm --build \
  --volume "./compose.yaml:/input/config.yaml:ro" \
  test da-config-audit analyze /input/config.yaml --domain docker
```

## CI and SARIF output

JSON remains the default. Both `analyze` and `scan` can emit SARIF 2.1.0 for code-scanning systems:

```bash
da-config-audit analyze compose.yaml --domain docker --format sarif
da-config-audit scan services --domain docker --pattern "**/compose*.yaml" --format sarif
```

Finding policy is opt-in, keeping interactive analysis advisory-only by default:

```bash
da-config-audit analyze compose.yaml --domain docker --fail-on high
da-config-audit scan services --domain docker --pattern "**/compose*.yaml" --fail-on medium
```

Exit codes are stable for CI:

- `0`: analysis completed and no enabled policy threshold was met;
- `1`: input, parsing, or scan error (the scan report is still printed when individual files fail);
- `2`: a finding met the explicit `--fail-on` severity threshold.

JSON findings include sorted, deduplicated one-based source line numbers. SARIF locations carry the same `startLine` values so code-scanning interfaces can navigate directly to each matched directive or service setting. SARIF output and exit policy never modify configurations or apply remediations.

## Reviewed suppressions

Both commands accept `--suppressions path/to/suppressions.json`. Each entry identifies an exact output `file`, `finding_id` and any reported `target`, and requires a non-empty review reason plus an ISO `expires_on` date. See `examples/suppressions.json`.

Suppressed findings remain in JSON and SARIF output with their justification and expiry; they are excluded only from `--fail-on`. Expired entries remain active findings, while the report marks the expired exception. The summary also exposes configured, applied, expired, and unmatched entry counts. This keeps exceptions reviewable and prevents an old waiver from silently hiding risk.

## Baseline comparison

Pass a previous JSON analyzer report with `--baseline previous-report.json`. Current findings are marked `new` or `unchanged`, and the report lists baseline findings that are now resolved. Identity uses domain, exact output file, finding ID and target; line movement alone does not create a new finding. The command rejects a different domain, report type, scan pattern, or single-file target instead of comparing unrelated scopes.

When a baseline is present, `--fail-on` applies only to new, unsuppressed findings. This lets CI adopt the auditor without accepting new risk while existing findings are remediated. The baseline is bounded to 10 MB and 10,000 findings, parsed as data only, and never modifies either configuration.

## Rule catalog and scope

| Domain | Count | Input |
| --- | ---: | --- |
| docker | 15 | One Compose document with a services mapping |
| nginx | 15 | Directives and nested blocks |
| linux | 10 | OpenSSH daemon settings, scoped by Match |
| systemd | 10 | A system unit containing a Service section |
| permissions | 10 | YAML metadata describing a regular configuration file, with three or four octal mode digits |
| kubernetes | 3 | One Pod, Deployment, StatefulSet, DaemonSet, Job or ReplicaSet |
| dockerfile | 3 | Final stage instructions |
| postgresql | 3 | Explicit postgresql.conf settings |
| redis | 3 | Explicit redis.conf settings |

Run `da-config-audit rules` for descriptions, applicability conditions, recommendations, links and translations. These are review policies. A finding can be justified by operational requirements. Each entry links to its reference material, including [Compose](https://docs.docker.com/reference/compose-file/services/), [Nginx](https://nginx.org/en/docs/http/ngx_http_core_module.html), [OpenSSH](https://man.openbsd.org/sshd_config), [systemd](https://man7.org/linux/man-pages/man5/systemd.exec.5.html) and [file permissions](https://man7.org/linux/man-pages/man1/chmod.1.html).

To add an equality check for an existing parsed field, edit a version-controlled JSON pack in `src/defensive_ai_config_auditor/policies/`. Define a stable ID, severity, field, comma-separated match tokens, three titles and recommendations. Packs are read from the installed package only. Equality checks compare normalized field values or directive tokens. Complex @ conditions need a reviewed predicate in engine.py. Update RULESET_VERSION, paired benchmark fixtures, catalog counts, documentation and tests. Restart the dashboard after installation.

## Limitations and migration

Only supplied text is analyzed. There is no filesystem inspection of paths in a configuration, expansion of includes, image inspection, interpolation, effective systemd/SSH configuration or cluster query. The parsers support common excerpts rather than full native grammars. The Nginx upload review is a heuristic for proxied location names containing upload. A missing explicit value is a prompt to inspect defaults and inheritance. Block identities can change if repeated identical blocks are reordered. Verify native syntax independently.

Version 2 reports include report_version, ruleset_version, enabled_rules and optional per-finding target. Baselines with explicit incompatible versions or severity settings are rejected. Regenerate baselines after upgrading from the initial seven-rule release. Old unversioned reports can only match the same identity. Copy the target from an actual report into the matching suppression. Omitting target matches only unscoped findings. A file with an analysis error contributes unknown findings instead of resolved ones. A file removed from the selected set is considered removed. HTML export uses `--format html`. PDF uses the dashboard print dialog.

## Finding summary

JSON CLI reports include a `summary` computed after suppressions and baseline
comparison: `total`, `active` (unsuppressed), `suppressed`, `by_severity`, and
`policy_eligible_by_severity`. Severity maps always include low, medium, and high.
Policy-eligible counts exclude suppressed findings and, with a baseline, unchanged
findings. Counts represent findings, not source lines; resolved baseline items are
not current findings. Consult `failed_files` and exit status before treating a scan
as complete. Existing report fields and baseline compatibility are preserved.

## Terminal output

Use `--format text` with `analyze` or `scan` for a readable report with severity
counts, policy-eligible counts, source locations, evidence, remediation, exception
reasons and expiry dates, baseline states, resolved items, and per-file errors.
Control characters in input-derived text are escaped for terminal display.
Exit codes and rule selection behave identically across all output formats.
JSON remains the default and is the required input format for baselines.

```bash
da-config-audit analyze nginx.conf --domain nginx --format text --fail-on high
```
