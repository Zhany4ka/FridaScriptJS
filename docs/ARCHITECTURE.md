# Architecture

The project is a single JavaScript module (`script.js`) plus process-level
tests. It deliberately keeps the pure parts separate from the native Frida
dependency so everything except the final attach can run on plain Node.js.

## Layers

| Part | Responsibility |
| --- | --- |
| `parseRedirect` | Validates dotted IPv4 or `0x`-hex input and returns canonical `0x` hex |
| `parseReplacementBytes` | Parses comma/space-separated byte values 0–255 |
| `validateTarget` / `validateObservedLength` | Reject empty/control-character targets and out-of-range lengths |
| `normalizeOptions` | Merges defaults, validates every option and cross-checks byte count vs length |
| `parseArgs` | CLI flag parsing (`--flag value` and `--flag=value`, `--dry-run`, help, version) |
| `buildScript` | Generates the self-contained Frida script with validated literals |
| `loadFrida` | Requires `frida` lazily, only when attaching |
| `run` | Attach → createScript → load, with detach on failure and Promise/sync support |
| `main` | CLI exit codes, logging and help/version/dry-run modes |

## Control flow

1. `main(argv, deps)` parses arguments. A `UsageError` prints the message and
   usage and returns exit code 2.
2. `--help`, `--version` and `--dry-run` return 0 without touching the native
   `frida` module.
3. Otherwise `run()` normalises options, builds the script source, loads
   `frida` (or uses the injected `deps.frida`), then awaits
   `attach` → `createScript` → `load` through `Promise.resolve`, so both
   synchronous and promise-returning implementations work.
4. On any failure after attach, `session.detach()` is attempted (best effort)
   and the original error is rethrown. `main` converts it to exit code 1.
5. A successful CLI run logs the target and leaves the session alive for the
   lifetime of the process; programmatic callers receive `{ session, script,
   source, options }` and can detach themselves.

## Generated script

`buildScript` interpolates only validated values: a canonical `0x` address, an
integer length and integer byte values. It attaches to `getaddrinfo` and
`read` from `libc.so` and is intentionally a small demonstration, not a
networking interception library. The code comments state the limits.

## Testing strategy

- `test/script.test.js` unit-tests parsing, validation, generated-source
  content, syntax (`new Function`), argument handling and the full
  attach/create/load lifecycle with a fake Frida object (including failure and
  detach paths), plus injected `log`/`error` channels for `main`.
- `test/cli.test.js` spawns the real CLI with `node`, checks dry-run output,
  help, usage exit code 2, invalid values and the missing-`frida` message
  (skipped automatically when the `frida` package is installed).
- No test attaches to a real process or opens a network connection.

## Dependencies and privacy

There are no runtime dependencies for the tests or `--dry-run`. The optional
`frida` package is required only to attach. No credentials or personal data
are stored; examples use documentation addresses (`192.0.2.x`) and placeholder
target names.
