import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { Journal } from './state.mjs';
import { mirrorRace, witnessRace } from './witness-race-fixtures.mjs';

function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'certconcord-witness-race-')),
    path = join(directory, 'state.sqlite'),
    journal = new Journal(path);
  t.after(() => {
    journal.close();
    rmSync(directory, { recursive: true, force: true });
  });
  const child = (mode, argument) =>
    new Promise((resolve, reject) => {
      const process_ = spawn(process.execPath, ['storage/concurrency-worker.mjs', mode, argument], {
        cwd: import.meta.dirname,
        env: { ...process.env, CERTCONCORD_TEST_DB: JSON.stringify({ path }) },
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
      });
      let output = '',
        diagnostics = '';
      process_.stdout.on('data', (chunk) => (output += chunk));
      process_.stderr.on('data', (chunk) => (diagnostics += chunk));
      process_.on('error', reject);
      process_.on('close', (code) =>
        code === 0 ? resolve(output) : reject(Error('Worker failed: ' + diagnostics)),
      );
    });
  return { journal, child };
}

test('two processes that extend the same checkpoint: one is signed, the other gets 409', async (t) => {
  const { journal, child } = fixture(t);
  await witnessRace(journal, child);
});

for (const sizes of [
  [2, 2],
  [2, 3],
])
  test('SQLite mirror processes upload targets ' + sizes.join(' and '), async (t) => {
    const { journal, child } = fixture(t);
    await mirrorRace(journal, child, sizes);
  });
