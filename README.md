# FridaScriptJS

An archived example of native instrumentation with Frida.

The script depends on a native process and can modify application behavior.
Keep experiments inside a disposable test process you own or have permission to instrument.

To check JavaScript syntax without attaching to a process, use Node.js.

```sh
node --check script.js
```
