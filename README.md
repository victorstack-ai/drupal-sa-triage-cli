# Drupal SA Triage CLI

`drupal-sa-triage` maps Drupal `SA-CORE-*` and `SA-CONTRIB-*` advisories to packages that are currently installed in your `composer.lock`.

It uses Drupal's advisory feed (`packages.drupal.org`) and is useful when triaging security notices across Drupal 10.4/11 codebases where teams need a package-first impact view.

## Why this exists

Existing workflows like `composer audit` surface vulnerabilities by package and version, but incident response often starts from an SA notice list. This CLI inverts the lookup:

- input: installed Composer packages
- output: SA notices that affect those packages

## Install

```bash
python -m pip install -e .
```

## Usage

```bash
drupal-sa-triage --lock-file /path/to/composer.lock
drupal-sa-triage --format json
drupal-sa-triage --no-dev
```

## Example output

```text
+--------------------+---------------------------+
| ADVISORY           | INSTALLED PACKAGES        |
+--------------------+---------------------------+
| SA-CONTRIB-2025-01 | drupal/pathauto           |
| SA-CORE-2025-01    | drupal/core               |
+--------------------+---------------------------+
```

## Data source

- Advisory API: `https://packages.drupal.org/8/security-advisories`

## Notes on freshness and scope

- Built on February 18, 2026.
- Drupal 10.5 is current stable; this tool still supports Drupal 10.4 and 11 advisory triage workflows.
- This CLI maps SA notices to installed package names. Version-range exploitability analysis can be layered on top later.

## Development

```bash
python -m pip install -e . pytest ruff
python -m ruff check .
python -m pytest
```

