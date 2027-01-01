'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const SCRIPT = path.join(ROOT, 'script.js');

function runCli(args) {
  return spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd: ROOT,
    encoding: 'utf8',
  });
}

let fridaAvailable = true;
try {
  require.resolve('frida');
} catch (error) {
  fridaAvailable = false;
}

test('CLI dry-run prints a script without attaching', () => {
  const result = runCli([
    '--dry-run',
    '--target',
    'com.example.app',
    '--redirect',
    '192.0.2.10',
    '--length',
    '16',
    '--bytes',
    '5,6,7',
  ]);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /ptr\("0xc000020a"\)/);
  assert.match(result.stdout, /args\[2\]\.toInt32\(\) === 16/);
  assert.match(result.stdout, /\[5, 6, 7\]/);
  assert.equal(result.stderr, '');
});

test('CLI help exits successfully', () => {
  const result = runCli(['--help']);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Usage: node script\.js/);
  assert.match(result.stdout, /--dry-run/);
});

test('CLI rejects unknown options with exit code 2', () => {
  const result = runCli(['--not-an-option']);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /Unknown option: --not-an-option/);
  assert.match(result.stderr, /Usage: node script\.js/);
});

test('CLI rejects invalid values with exit code 2', () => {
  const result = runCli(['--dry-run', '--length', '0']);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /Observed read length/);
});

test(
  'CLI explains how to install frida when attaching without the package',
  { skip: fridaAvailable && 'frida package is installed in this environment' },
  () => {
    const result = runCli(['--target', 'com.example.app']);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Failed to instrument com\.example\.app/);
    assert.match(result.stderr, /frida/);
    assert.match(result.stderr, /--dry-run/);
  },
);
