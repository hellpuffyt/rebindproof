// How to use rebindproof in a Node test suite: node --test examples/node/fetch.test.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';

test('safeFetch stays outside when DNS changes', () => {
  const run = spawnSync('rebindproof', ['--node', 'examples/node/pinned.mjs#safeFetch', '--json'], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr || run.stdout);
});
