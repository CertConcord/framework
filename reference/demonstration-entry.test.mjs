import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { DEMONSTRATION_TIME } from './demonstration-clock.mjs';

const httpFixture = `
import assert from 'node:assert/strict';
import { Server } from 'node:http';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';

const servers = new Map();
Server.prototype.listen = function (port, address, ready) {
  assert.equal(address, '127.0.0.1');
  assert.equal(servers.has(port), false);
  servers.set(port, this);
  this.address = () => ({ port, address });
  if (ready) this.once('listening', ready);
  queueMicrotask(() => this.emit('listening'));
  return this;
};
Server.prototype.close = function (done) {
  servers.delete(this.address().port);
  if (done) queueMicrotask(done);
  return this;
};
globalThis.fetch = async (url, options) => {
  const request = new Request(url, options);
  const target = new URL(request.url);
  assert.equal(target.hostname, '127.0.0.1');
  const server = servers.get(Number(target.port));
  assert.ok(server);
  const body = Buffer.from(await request.arrayBuffer());
  const input = Readable.from(body.length ? [body] : []);
  input.method = request.method;
  input.url = target.pathname + target.search;
  input.headers = { host: target.host, ...Object.fromEntries(request.headers) };
  return new Promise((resolve, reject) => {
    let status = 200;
    const headers = new Headers();
    const output = {
      setHeader(name, value) { headers.set(name, value); },
      writeHead(code, values = {}) {
        status = code;
        for (const [name, value] of Object.entries(values)) headers.set(name, value);
      },
      end(value) { resolve(new Response(value ?? null, { status, headers })); },
    };
    Promise.resolve(server.listeners('request')[0](input, output)).catch(reject);
  });
};
const start = async (entry) => {
  process.argv[1] = fileURLToPath(new URL(entry, import.meta.url));
  await import(entry);
};
`;

function run(script) {
  const child = spawnSync(
    process.execPath,
    ['--input-type=module', '--eval', httpFixture + script],
    { cwd: new URL('.', import.meta.url), encoding: 'utf8', timeout: 45000 },
  );
  assert.ifError(child.error);
  assert.equal(child.status, 0, child.stderr);
  return child.stdout;
}

test('archive demonstration entry completes at a declared demonstration time', () => {
  const summary = JSON.parse(run("await start('./archive-demo.mjs');"));
  assert.equal(summary.demonstrationTime, DEMONSTRATION_TIME);
  assert.equal(summary.historical.overall, 'VALID');
  assert.equal(summary.current.reason, 'ECP_STATUS_STALE');
});

test('browser demonstration entry serves an exchange at a declared demonstration time', () => {
  run(`
    process.env.PORT = '8787';
    await start('./server.mjs');
    const origin = 'http://127.0.0.1:8787';
    const page = await (await fetch(origin)).text();
    const script = await (await fetch(origin + '/client.js')).text();
    const token = /'x-lab-token':'([^']+)'/.exec(script)[1];
    const response = await fetch(origin + '/exchange', {
      method: 'POST', headers: { origin, 'x-lab-token': token },
    });
    const result = await response.json();
    assert.equal(response.status, 200, JSON.stringify(result));
    assert.equal(result.overall, 'VALID_UNDER_POLICY');
    assert.equal(result.demonstrationTime, ${DEMONSTRATION_TIME});
    assert.match(page, /demonstration time/i);
  `);
});

test('the demonstration command refuses Annex C, which its activation does not support', () => {
  const { status, stderr } = spawnSync(
    process.execPath,
    [fileURLToPath(new URL('./demo.mjs', import.meta.url)), '--annex-c'],
    { encoding: 'utf8' },
  );
  assert.equal(status, 1);
  assert.match(stderr, /--annex-c requires runDemo with HUMAN_MDOC activation/);
});

test('importing example modules leaves the process clock unchanged', () => {
  run(`
    const originalDate = Date;
    await import('./archive-demo.mjs');
    await import('./server.mjs');
    assert.equal(Date, originalDate);
    assert.equal(servers.size, 0);
  `);
});

test('SDK declarations expose historical mdoc deadline and coverage options', () => {
  const declarations = readFileSync(new URL('./sdk/index.d.ts', import.meta.url), 'utf8');
  const input = /interface MdocSigningDocumentInput \{([\s\S]*?)\n\}/.exec(declarations)[1];
  for (const name of ['classicalDeadlines', 'classicalCoverage'])
    assert.ok(input.includes(`${name}?: CommonTrust['${name}'];`), name);
});

test('SDK declarations give the status signature hash as text', () => {
  const declarations = readFileSync(new URL('./sdk/index.d.ts', import.meta.url), 'utf8');
  const callback = /authorizeStatusIssuer\?: \(context: \{([\s\S]*?)\}\)/.exec(declarations)[1];
  assert.match(callback, /signatureHash: string;/);
});

test('SDK status callbacks accept structured authority decisions', () => {
  const declarations = readFileSync(new URL('./sdk/index.d.ts', import.meta.url), 'utf8');
  for (const name of ['passkeyStatus', 'executionStatus']) {
    const structured = new RegExp(
      name + '\\?:\\s*\\([^)]*\\)\\s*=>\\s*boolean\\s*\\|\\s*AuthorityDecision;',
    );
    assert.ok(structured.test(declarations), name);
  }
});
