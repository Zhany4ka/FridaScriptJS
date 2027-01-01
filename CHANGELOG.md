# Changelog

## Unreleased

### Added

- Configurable CLI options: `--target`, `--redirect` (IPv4 or hex),
  `--length`, `--bytes`, `--dry-run`, `--version`/`-v`, `--help`/`-h`; both
  `--flag value` and `--flag=value` forms.
- Pure `buildScript`/`normalizeOptions` API with validation of target names,
  addresses, lengths (1–65535) and replacement bytes (0–255, count ≤ length).
- Programmatic `run(options, deps)`, `parseArgs` and `main(argv, deps)` exports.
- Injectable `frida`, `log` and `error` dependencies for testing.
- Lazy `frida` loading: dry-run and tests work without the native package.
- `package.json` scripts: `check`, `test`, `dry-run`; `.gitignore`.
- 31 `node:test` cases (unit + process-level CLI) and this documentation.

### Changed

- `script.js` is now a reusable module instead of a top-level require of
  `frida` and hard-coded target/options.
- Generated script keeps the original two hooks but uses validated values and
  an explanatory header.
- README rewritten with safety guidance, CLI reference, generated-script
  caveats, programmatic API, tests and privacy notes.

### Fixed

- Missing `frida` package reports an actionable error instead of a raw
  `MODULE_NOT_FOUND`.
- Failed `load()` detaches an attached session before rethrowing.
- Invalid options exit with code 2 and usage text; attach/load failures exit
  with code 1.
- Windows/Unix line-ending noise is avoided in JSON fixtures; no generated
  binary or `node_modules` is committed.
