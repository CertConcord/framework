import { randomInt } from 'node:crypto';

// fetch can keep a connection to a server that has closed. A later server of this process on the
// same port would then get a request on that dead connection, and the request fails.
const used = new Set(),
  first = 49152,
  last = 65535;

export async function listenLoopback(server) {
  // Some OS ephemeral ranges include ports rejected by Fetch. Use the private range.
  for (let attempt = 0; attempt < 32; attempt++) {
    // Every port of the range had a server, so begin again.
    if (used.size > last - first) used.clear();
    let port;
    do port = randomInt(first, last + 1);
    while (used.has(port));
    used.add(port);
    try {
      await new Promise((resolve, reject) => {
        const failed = (error) => {
          server.off('listening', ready);
          reject(error);
        };
        const ready = () => {
          server.off('error', failed);
          resolve();
        };
        server.once('error', failed);
        server.once('listening', ready);
        server.listen(port, '127.0.0.1');
      });
      return;
    } catch (error) {
      // Windows may reserve individual ports in this range for another service.
      if (!['EADDRINUSE', 'EACCES'].includes(error.code) || attempt === 31) throw error;
    }
  }
}
