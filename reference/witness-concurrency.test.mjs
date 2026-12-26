import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { Journal } from './state.mjs';
import { witnessRace } from './witness-race-fixtures.mjs';

test('two processes that extend the same checkpoint: one is signed, the other gets 409', async (t) => {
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
  await witnessRace(journal, child);
});
