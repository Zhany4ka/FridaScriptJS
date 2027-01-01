'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  DEFAULT_OPTIONS,
  PACKAGE_VERSION,
  UsageError,
  buildScript,
  formatUsage,
  main,
  normalizeOptions,
  parseArgs,
  parseRedirect,
  parseReplacementBytes,
  run,
} = require('../script.js');

test('parseRedirect accepts dotted IPv4 addresses', () => {
  assert.equal(parseRedirect('127.0.0.1'), '0x7f000001');
  assert.equal(parseRedirect('192.0.2.10'), '0xc000020a');
  assert.equal(parseRedirect('0.0.0.0'), '0x00000000');
  assert.equal(parseRedirect('255.255.255.255'), '0xffffffff');
});

test('parseRedirect accepts and normalizes hex addresses', () => {
  assert.equal(parseRedirect('0x7f000001'), '0x7f000001');
  assert.equal(parseRedirect('0x1'), '0x00000001');
});

test('parseRedirect rejects invalid values', () => {
  for (const value of ['', 'localhost', '256.0.0.1', '1.2.3', '0x100000000', '0xzz', null]) {
    assert.throws(() => parseRedirect(value), UsageError, `expected ${String(value)} to fail`);
  }
});

test('parseReplacementBytes accepts comma and whitespace separated integers', () => {
  assert.deepEqual(parseReplacementBytes('1,2,3'), [1, 2, 3]);
  assert.deepEqual(parseReplacementBytes('5 6\t7'), [5, 6, 7]);
  assert.deepEqual(parseReplacementBytes([0, 255]), [0, 255]);
});

test('parseReplacementBytes rejects invalid input', () => {
  for (const value of ['', '1,256', '-1', '1,abc', [1.5], [300], null]) {
    assert.throws(
      () => parseReplacementBytes(value),
      UsageError,
      `expected ${JSON.stringify(value)} to fail`,
    );
  }
});

test('buildScript uses configurable values', () => {
  const source = buildScript({
    redirectAddress: '192.0.2.10',
    observedLength: 16,
    replacementBytes: [9, 8, 7],
  });
  assert.match(source, /ptr\("0xc000020a"\)/);
  assert.match(source, /args\[2\]\.toInt32\(\) === 16/);
  assert.match(source, /Memory\.writeByteArray\(args\[1\], \[9, 8, 7\]\)/);
  assert.match(source, /getaddrinfo/);
  assert.match(source, /"read"/);
});

test('buildScript starts from documented defaults', () => {
  const source = buildScript();
  assert.match(source, /ptr\("0x7f000001"\)/);
  assert.match(source, /=== 32/);
  assert.match(source, /\[1, 2, 3, 4, 5\]/);
});

test('buildScript always emits syntactically valid JavaScript', () => {
  for (const options of [
    {},
    { redirectAddress: '192.0.2.10', observedLength: 16, replacementBytes: [9, 8, 7] },
    { observedLength: 1, replacementBytes: [255] },
  ]) {
    assert.doesNotThrow(() => new Function(buildScript(options)));
  }
});

test('normalizeOptions rejects unsafe or nonsensical values', () => {
  for (const overrides of [
    { target: '' },
    { target: 'bad\nname' },
    { observedLength: 0 },
    { observedLength: 70000 },
    { observedLength: 1.5 },
    { observedLength: '16' },
    { observedLength: 2, replacementBytes: [1, 2, 3] },
    { replacementBytes: [] },
  ]) {
    assert.throws(
      () => normalizeOptions(overrides),
      UsageError,
      `expected ${JSON.stringify(overrides)} to fail`,
    );
  }
});

test('parseArgs returns defaults', () => {
  const parsed = parseArgs([]);
  assert.equal(parsed.dryRun, false);
  assert.equal(parsed.help, false);
  assert.deepEqual(parsed.options, {
    target: DEFAULT_OPTIONS.target,
    redirectAddress: DEFAULT_OPTIONS.redirectAddress,
    observedLength: DEFAULT_OPTIONS.observedLength,
    replacementBytes: [...DEFAULT_OPTIONS.replacementBytes],
  });
});

test('parseArgs accepts separate and equals forms', () => {
  const parsed = parseArgs([
    '--target',
    'com.example.app',
    '--redirect=127.0.0.1',
    '--length',
    '16',
    '--bytes=5,6',
    '--dry-run',
  ]);
  assert.equal(parsed.dryRun, true);
  assert.equal(parsed.options.target, 'com.example.app');
  assert.equal(parsed.options.redirectAddress, '0x7f000001');
  assert.equal(parsed.options.observedLength, 16);
  assert.deepEqual(parsed.options.replacementBytes, [5, 6]);
});

test('parseArgs rejects unknown options and missing values', () => {
  assert.throws(() => parseArgs(['--bogus']), UsageError);
  assert.throws(() => parseArgs(['--target']), UsageError);
  assert.throws(() => parseArgs(['extra']), UsageError);
  assert.throws(() => parseArgs(['--length', 'abc']), UsageError);
  assert.throws(() => parseArgs(['--length', '0']), UsageError);
});

test('parseArgs recognises help flags', () => {
  assert.equal(parseArgs(['-h']).help, true);
  assert.equal(parseArgs(['--help']).help, true);
});

test('parseArgs recognises version flags', () => {
  assert.equal(parseArgs(['-v']).version, true);
  assert.equal(parseArgs(['--version']).version, true);
  assert.equal(parseArgs([]).version, false);
});

test('formatUsage mentions options, defaults and dry-run', () => {
  const usage = formatUsage();
  for (const token of [
    '--target',
    '--redirect',
    '--length',
    '--bytes',
    '--dry-run',
    '--version',
  ]) {
    assert.ok(usage.includes(token), `usage should mention ${token}`);
  }
});

function makeFakeFrida({ attachError, loadError } = {}) {
  const calls = [];
  const session = {
    createScript(source) {
      calls.push(['createScript', source]);
      return {
        load() {
          calls.push(['load']);
          if (loadError) {
            return Promise.reject(loadError);
          }
          return Promise.resolve();
        },
      };
    },
    detach() {
      calls.push(['detach']);
      return Promise.resolve();
    },
  };
  return {
    calls,
    attach(target) {
      calls.push(['attach', target]);
      if (attachError) {
        return Promise.reject(attachError);
      }
      return Promise.resolve(session);
    },
  };
}

test('run attaches, creates and loads the generated script', async () => {
  const frida = makeFakeFrida();
  const result = await run({ target: 'com.example.app' }, { frida });

  assert.equal(result.options.target, 'com.example.app');
  assert.equal(result.source, buildScript({ target: 'com.example.app' }));
  assert.deepEqual(frida.calls[0], ['attach', 'com.example.app']);
  assert.deepEqual(frida.calls[1], ['createScript', result.source]);
  assert.deepEqual(frida.calls[2], ['load']);
  assert.equal(frida.calls.length, 3);
});

test('run supports synchronous frida-like sessions', async () => {
  const calls = [];
  const frida = {
    attach(target) {
      calls.push(['attach', target]);
      return {
        createScript() {
          calls.push(['createScript']);
          return { load() { calls.push(['load']); } };
        },
      };
    },
  };
  const result = await run({}, { frida });
  assert.equal(result.options.target, DEFAULT_OPTIONS.target);
  assert.deepEqual(calls, [['attach', 'my_executable'], ['createScript'], ['load']]);
});

test('run rethrows attach failures and does not detach', async () => {
  const frida = makeFakeFrida({ attachError: new Error('process not found') });
  await assert.rejects(() => run({}, { frida }), /process not found/);
  assert.deepEqual(frida.calls, [['attach', 'my_executable']]);
});

test('run detaches the session when loading fails', async () => {
  const frida = makeFakeFrida({ loadError: new Error('load failed') });
  await assert.rejects(() => run({}, { frida }), /load failed/);
  assert.deepEqual(frida.calls.at(-1), ['detach']);
});

test('run validates options before contacting frida', async () => {
  const frida = makeFakeFrida();
  await assert.rejects(() => run({ observedLength: 0 }, { frida }), UsageError);
  await assert.rejects(() => run({ target: '' }, { frida }), UsageError);
  assert.deepEqual(frida.calls, []);
});

test('main dry-run prints the script without loading frida', async () => {
  const lines = [];
  const code = await main(['--dry-run', '--target', 'com.example.app', '--length', '16'], {
    log: (line) => lines.push(line),
    error: (line) => lines.push(`ERR:${line}`),
  });
  assert.equal(code, 0);
  assert.match(lines.join('\n'), /args\[2\]\.toInt32\(\) === 16/);
});

test('main prints help and succeeds', async () => {
  const lines = [];
  const code = await main(['--help'], {
    log: (line) => lines.push(line),
    error: (line) => lines.push(`ERR:${line}`),
  });
  assert.equal(code, 0);
  assert.match(lines.join('\n'), /Usage: node script\.js/);
});

test('main prints the package version and succeeds', async () => {
  const lines = [];
  const code = await main(['--version'], {
    log: (line) => lines.push(line),
    error: (line) => lines.push(`ERR:${line}`),
  });
  assert.equal(code, 0);
  assert.deepEqual(lines, [PACKAGE_VERSION]);
  assert.equal(PACKAGE_VERSION, require('../package.json').version);
});

test('main reports usage errors with exit code 2', async () => {
  const lines = [];
  const code = await main(['--unknown'], {
    log: (line) => lines.push(line),
    error: (line) => lines.push(`ERR:${line}`),
  });
  assert.equal(code, 2);
  assert.match(lines.join('\n'), /Unknown option/);
});

test('main reports instrument failures with exit code 1', async () => {
  const lines = [];
  const frida = makeFakeFrida({ attachError: new Error('access denied') });
  const code = await main(['--target', 'com.example.app'], {
    frida,
    log: (line) => lines.push(line),
    error: (line) => lines.push(`ERR:${line}`),
  });
  assert.equal(code, 1);
  assert.match(lines.join('\n'), /Failed to instrument com\.example\.app: access denied/);
});

test('main logs success after loading into the target', async () => {
  const lines = [];
  const frida = makeFakeFrida();
  const code = await main(['--target', 'com.example.app'], {
    frida,
    log: (line) => lines.push(line),
    error: (line) => lines.push(`ERR:${line}`),
  });
  assert.equal(code, 0);
  assert.match(lines.join('\n'), /Instrumentation loaded into process: com\.example\.app/);
});
