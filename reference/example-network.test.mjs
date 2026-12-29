import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { createServer } from 'node:http';
import { listenLoopback } from './example-network.mjs';

/** The ports of this many servers. No socket is opened. */
async function drawn(count) {
  const ports = [];
  class Recorder extends EventEmitter {
    listen(port) {
      ports.push(port);
      this.emit('listening');
    }
  }
  for (let i = 0; i < count; i++) await listenLoopback(new Recorder());
  return ports;
}
test('a process does not get the same loopback port twice', async () => {
  // Of 1000 free draws among 16384 ports some would be equal.
  const ports = await drawn(1000);
  assert.equal(new Set(ports).size, 1000);
  assert(ports.every((port) => port >= 49152 && port <= 65535));
});

test('a process that has used every loopback port begins again', { timeout: 60_000 }, async () => {
  const ports = await drawn(2 * 16384);
  assert.equal(new Set(ports).size, 16384);
  // The ports are left out again until each of them had its next turn.
  assert.equal(new Set(ports.slice(-1000)).size, 1000);
});

test('a port in use is left for another one, and another error is reported', async () => {
  const server = createServer((request, response) => response.end('answer')),
    listen = server.listen.bind(server),
    refused = [];
  server.listen = (port, host) => {
    if (refused.length === 2) return listen(port, host);
    refused.push(port);
    server.emit('error', Object.assign(Error('in use'), { code: 'EADDRINUSE' }));
  };
  await listenLoopback(server);
  try {
    const { port } = server.address();
    assert(!refused.includes(port));
    assert.equal(await (await fetch(`http://127.0.0.1:${port}`)).text(), 'answer');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
  const broken = new EventEmitter();
  broken.listen = () =>
    broken.emit('error', Object.assign(Error('no network'), { code: 'ENETDOWN' }));
  await assert.rejects(listenLoopback(broken), { code: 'ENETDOWN' });
});
