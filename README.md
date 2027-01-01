# FridaScriptJS

A small, configurable Frida example written in JavaScript. It attaches to a
process you own and installs two demonstration hooks:

- `getaddrinfo` — replaces the address argument with a chosen IPv4 address;
- `read` — replaces the buffer with chosen bytes when the requested length
  matches a configured value.

The original two-hook example is preserved, but its parameters are no longer
hard-coded and the generated script can be inspected without installing
Frida.

## Safety

This project is for learning and for instrumenting processes you own or have
explicit permission to test. Do not attach it to other people's processes.
Only run it in a disposable test environment.

## Requirements

- Node.js 18 or newer (Node 24 is tested)
- The [`frida`](https://www.npmjs.com/package/frida) package only when actually
  attaching: `npm install frida`
- Permission to attach to the target process

`npm test` and `--dry-run` need no native packages.

## Install

```sh
npm install          # nothing to install for dry-run; installs the project metadata
npm install frida    # optional, required only for attaching
```

## Usage

Show the generated Frida script without attaching:

```sh
node script.js --dry-run
```

Attach to a target process:

```sh
node script.js --target com.example.app
```

Customise the generated hooks:

```sh
node script.js --dry-run \
  --target com.example.app \
  --redirect 192.0.2.10 \
  --length 16 \
  --bytes 5,6,7
```

Every option:

| Option | Default | Meaning |
| --- | --- | --- |
| `--target <name>` | `my_executable` | Process name or PID passed to `frida.attach` |
| `--redirect <addr>` | `127.0.0.1` | IPv4 address or `0x`-hex value written to `getaddrinfo` |
| `--length <n>` | `32` | Observed `read` length that triggers the buffer overwrite (1–65535) |
| `--bytes <list>` | `1,2,3,4,5` | Replacement bytes, comma/space separated, each 0–255 |
| `--dry-run` | off | Print the generated script and exit |
| `-v`, `--version` | — | Print the package version |
| `-h`, `--help` | — | Print usage |

Both `--flag value` and `--flag=value` forms are accepted. Invalid options,
addresses, lengths and byte values exit with code `2` and a clear message.
Attach/load failures exit with code `1`.

## Generated script

`buildScript()` validates the options and emits a self-contained Frida script:

```js
Interceptor.attach(Module.findExportByName("libc.so", "getaddrinfo"), {
  onEnter: function (args) {
    args[0] = ptr("0x7f000001"); // redirect
  }
});

Interceptor.attach(Module.findExportByName("libc.so", "read"), {
  onEnter: function (args) {
    if (args[2].toInt32() === 32) {
      Memory.writeByteArray(args[1], [1, 2, 3, 4, 5]);
    }
  }
});
```

This is an illustrative example, not a reliable networking interception
library:

- `getaddrinfo` receives a node name string, not an IPv4 address; the pointer
  replacement only demonstrates how argument modification works.
- `read` may be called with different lengths; the hook matches one exact
  value.
- Export names and libraries differ by platform (`libc.so` on Linux/Android,
  `libSystem.B.dylib` on macOS) and may be stripped or inlined.
- The attached session is returned to the caller; the CLI process keeps the
  session alive. Detach explicitly in your own code when finished.

## Programmatic API

```js
const { buildScript, run, parseArgs } = require('./script.js');

const source = buildScript({ observedLength: 16, replacementBytes: [9, 8, 7] });

// Inject a frida-like object in tests or when you manage the dependency yourself.
const { session, script } = await run(
  { target: 'com.example.app' },
  { frida: myFridaImplementation },
);
```

Exports: `DEFAULT_OPTIONS`, `UsageError`, `parseRedirect`,
`parseReplacementBytes`, `normalizeOptions`, `buildScript`, `parseArgs`,
`formatUsage`, `run`, `main`.

`run()` awaits both synchronous and promise-returning `attach`, `createScript`
and `load` implementations. If loading fails, an already attached session is
detached before the error is rethrown. `main(argv, deps)` accepts injectable
`frida`, `log` and `error` dependencies for testing.

## Tests

```sh
npm test          # node --test
npm run check     # node --check script.js
```

The suite covers address and byte parsing, option validation, generated script
content, argument parsing, the attach/create/load lifecycle with a fake Frida
object, error handling and process-level CLI exit codes. It never attaches to
a real process or opens a network connection.

## Privacy

Do not commit real process names, device identifiers, tokens or personal data.
Examples use reserved documentation addresses (`192.0.2.x`) and placeholder
target names such as `com.example.app`. There are no credentials in this
project.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — module layers, attach
  lifecycle and testing strategy
- [CHANGELOG.md](CHANGELOG.md) — changes in this fork
