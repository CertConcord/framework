// Synthetic packed attestations for tests, made from recipes. All private keys are generated in memory.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import * as c from './core.mjs';
import { encode } from './cose.mjs';
import { mlDSACredentialKey } from './example-passkey.mjs';

const curves = new Set(['P-256', 'P-384', 'P-521', 'secp256k1']);
const generated = (type) =>
  curves.has(type)
    ? generateKeyPairSync('ec', { namedCurve: type })
    : generateKeyPairSync(type, type === 'rsa' ? { modulusLength: 2048 } : {});
const signatureAlgorithms = {
  ec: '1.2.840.10045.4.3.2',
  'ml-dsa-44': '2.16.840.1.101.3.4.3.17',
  'ml-dsa-65': '2.16.840.1.101.3.4.3.18',
  'ml-dsa-87': '2.16.840.1.101.3.4.3.19',
};
const isMLDSA = (key) => key.asymmetricKeyType.startsWith('ml-dsa-');
const hex = (value) => Buffer.from(value, 'hex');
const evidenceHash = c.H('SyntheticAttestationStatus', {});
const statuses = {
  good: {},
  revoked: { status: 'REVOKED' },
  'revoked-stale': { status: 'REVOKED', checkedAt: -90000, nextUpdate: -80000 },
  unknown: { status: 'UNKNOWN' },
  suspended: { status: 'SUSPENDED' },
  'checked-86400-seconds-ago': { checkedAt: -86400 },
  'checked-86401-seconds-ago': { checkedAt: -86401 },
  'checked-in-one-second': { checkedAt: 1 },
  'next-update-now': { nextUpdate: 0 },
  'next-update-in-one-second': { nextUpdate: 1 },
  'without-evidence-hash': { evidenceHash: undefined },
  'short-evidence-hash': { evidenceHash: evidenceHash.subarray(1) },
  'text-evidence-hash': { evidenceHash: 'x'.repeat(64) },
};

/**
 * The results in an older file of signing key attestations that no longer hold, by case. `results`
 * are the recorded ones. An entry that names no case, or whose result is not another one, fails.
 */
export function supersededResults(file, results) {
  const read = (name) => readFileSync(new URL('./vectors/' + name, import.meta.url)),
    entries = JSON.parse(read('signing-key-attestation.json')).superseded.filter(
      (entry) => entry.file === file,
    );
  assert(entries.length > 0);
  for (const { sha256, case: id, before, after } of entries) {
    assert.equal(c.sha256(read(file)).toString('hex'), sha256);
    assert.equal(results.get(id), before.accepted, id);
    assert.notEqual(after.accepted, before.accepted, id);
  }
  return new Map(entries.map((entry) => [entry.case, entry.after.error]));
}

/** Turns the recipes of a file of packed attestations into inputs of the verifiers. */
export function packedAttestations(corpus, { rpID, origin }) {
  const { at } = corpus,
    aaguid = hex(corpus.aaguid),
    keys = new Map(),
    certificates = new Map();
  const key = (id) => {
    if (!keys.has(id)) keys.set(id, generated(corpus.keys[id]));
    return keys.get(id);
  };
  // Node has no composite keys, so such a certificate has a key of the right form that never signs.
  const subjectKey = (id) => {
    const { algorithm, octets } = corpus.keys[id];
    return algorithm
      ? c.seq(c.seq(c.oid(algorithm)), c.der(3, Buffer.alloc(octets + 1)))
      : c.spki(key(id).publicKey);
  };
  const name = (id) =>
    c.seq(
      ...corpus.names[id].map((rdn) => {
        const attributes = rdn.map(([oid, tag, text]) =>
          c.seq(c.oid(oid), c.der(tag, text.hex ? hex(text.hex) : Buffer.from(text))),
        );
        return c.der(0x31, Buffer.concat(attributes.sort(Buffer.compare)));
      }),
    );
  const time = (offset) =>
    c.der(
      23,
      Buffer.from(
        new Date((at + offset) * 1000).toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z',
      ),
    );
  const extension = (id) => {
    const { oid, critical, value } = corpus.extensions[id];
    return c.seq(
      c.oid(oid),
      ...(critical ? [hex('0101ff')] : []),
      c.octet(value.octets ? c.octet(Buffer.alloc(value.octets)) : hex(value)),
    );
  };
  const recipe = (id) => {
    const { base, ...own } = corpus.certificates[id];
    return base ? { ...recipe(base), ...own } : own;
  };
  function certificate(id) {
    if (certificates.has(id)) return certificates.get(id);
    const r = { version: 2, notBefore: -3600, notAfter: 3600, ...recipe(id) },
      signer = key(r.signer).privateKey,
      algorithm = c.seq(c.oid(signatureAlgorithms[signer.asymmetricKeyType])),
      tbs = c.seq(
        ...(r.version === null ? [] : [c.der(0xa0, c.integer(r.version))]),
        c.integer(Object.keys(corpus.certificates).indexOf(id) + 1),
        algorithm,
        name(r.issuer),
        c.seq(time(r.notBefore), time(r.notAfter)),
        name(r.subject),
        subjectKey(r.key),
        ...(r.extensions.length ? [c.der(0xa3, c.seq(...r.extensions.map(extension)))] : []),
      ),
      signature = sign(isMLDSA(signer) ? null : 'sha256', tbs, signer),
      raw = c.seq(tbs, algorithm, c.der(3, Buffer.concat([Buffer.alloc(1), signature])));
    const result =
      r.form === 'trailing-byte'
        ? Buffer.concat([raw, Buffer.alloc(1)])
        : r.form === 'pem'
          ? Buffer.from(new X509Certificate(raw).toString())
          : r.form === 'text'
            ? Buffer.from('not a certificate')
            : raw;
    certificates.set(id, result);
    return result;
  }
  const roots = (row) => (row.roots ?? ['root']).map(certificate);
  /** The status adapter of a case, with the certificates that it was asked for. */
  function statusAdapter(row) {
    const calls = [];
    if (row.statusFunction === false) return { calls };
    const status = (cert, input) => {
      const id = [...certificates].find(([, raw]) => raw.equals(cert.raw))[0],
        mode = row.status?.[id] ?? 'good';
      calls.push({ id, at: input.at, issuer: input.issuer });
      if (mode === 'throws') throw Error('SYNTHETIC_STATUS_FAILURE');
      if (mode === 'null') return null;
      const good = { status: 'GOOD', checkedAt: 0, nextUpdate: 60, evidenceHash },
        result = { ...good, ...statuses[mode === 'promise' ? 'good' : mode] };
      result.checkedAt += input.at;
      result.nextUpdate += input.at;
      return mode === 'promise' ? Promise.resolve(result) : result;
    };
    return { calls, status };
  }
  const client = (challenge) =>
    Buffer.from(
      JSON.stringify({
        type: 'webauthn.create',
        challenge: c.b64u(challenge),
        origin,
        crossOrigin: false,
      }),
    );
  function coseKey(publicKey, algorithm) {
    if (isMLDSA(publicKey)) return mlDSACredentialKey(publicKey);
    const jwk = publicKey.export({ format: 'jwk' });
    return new Map(
      jwk.kty === 'OKP'
        ? [
            [1, 1],
            [3, -8],
            [-1, 6],
            [-2, c.unb64u(jwk.x)],
          ]
        : [
            [1, 2],
            [3, algorithm],
            [-1, 1],
            [-2, c.unb64u(jwk.x)],
            [-3, c.unb64u(jwk.y)],
          ],
    );
  }
  function authenticatorData(flags, id, cose, extensions) {
    const head = Buffer.alloc(5),
      length = Buffer.alloc(2);
    head[0] = flags;
    length.writeUInt16BE(id.length);
    return Buffer.concat([
      c.sha256(Buffer.from(rpID)),
      head,
      aaguid,
      length,
      id,
      encode(cose),
      ...(extensions ? [encode(extensions)] : []),
    ]);
  }
  function statement(row, auth, clientDataJSON) {
    if (row.fmt === 'none') return new Map();
    const changes = row.statement ?? {},
      signer = key(
        row.signature === 'other-key' ? 'second' : (row.signer ?? row.key ?? 'attestation'),
      ),
      hash =
        row.hash === undefined && row.alg !== -8 && !isMLDSA(signer.publicKey)
          ? 'sha256'
          : (row.hash ?? null),
      data = Buffer.concat([auth, c.sha256(clientDataJSON)]);
    if (changes.form) return { array: [], null: null, 'empty-map': new Map() }[changes.form];
    const members = {
      alg: changes.alg ?? row.alg ?? -7,
      sig:
        changes.sig ??
        sign(
          row.signature ? 'sha256' : hash,
          data,
          row.context ? { key: signer.privateKey, context: hex(row.context) } : signer.privateKey,
        ),
      ...(row.chain ? { x5c: row.chain.map(certificate) } : {}),
      ...(Object.hasOwn(changes, 'x5c') ? { x5c: changes.x5c } : {}),
      ...changes.extra,
    };
    for (const member of changes.omit ?? []) delete members[member];
    return new Map(Object.entries(members));
  }
  const credential = (id, clientDataJSON, row, authData) => ({
    type: 'public-key',
    id: c.b64u(id),
    rawId: c.b64u(id),
    response: {
      clientDataJSON: c.b64u(clientDataJSON),
      attestationObject: c.b64u(
        encode(
          new Map([
            ['fmt', row.fmt ?? 'packed'],
            ['attStmt', statement(row, authData, clientDataJSON)],
            ['authData', authData],
          ]),
        ),
      ),
    },
  });
  function registration(row, challenge) {
    const id = randomBytes(32),
      own = row.credential ?? (row.key?.startsWith('credential') ? row.key : 'credential');
    return credential(
      id,
      client(challenge),
      row,
      authenticatorData(0x45, id, coseKey(key(own).publicKey, -7)),
    );
  }
  /** The registration of a parent credential that also generates a signing key, and its policy. */
  function creation(row, challenge, version, extensionID) {
    const id = randomBytes(32),
      handle = randomBytes(32),
      clientDataJSON = client(challenge),
      parentAuth = authenticatorData(
        0xc5,
        id,
        coseKey(key(row.credential ?? 'credential').publicKey, -7),
        new Map([[extensionID, new Map([[3, -9]])]]),
      ),
      parent = { statement: row.statement, chain: row.parent && [row.parent].flat() },
      child = { statement: row.childStatement, chain: [row.child].flat() };
    if (!row.parent) parent.key = 'credential';
    const made = row.generated ? key(row.generated) : generated('P-256'),
      cose = coseKey(made.publicKey, -9),
      childAuth = authenticatorData(
        0xc5,
        handle,
        cose,
        new Map([[extensionID, new Map([[4, 5]])]]),
      );
    const root = certificate(row.root ?? 'root'),
      { calls, status } = statusAdapter({ status: row.status });
    return {
      calls,
      input: {
        ceremony: credential(id, clientDataJSON, parent, parentAuth),
        generatedKey: {
          algorithm: -9,
          keyHandle: handle,
          publicKey: encode(cose),
          attestationObject: encode(
            new Map([
              ['fmt', 'packed'],
              ['attStmt', statement(child, childAuth, clientDataJSON)],
              ['authData', childAuth],
            ]),
          ),
        },
      },
      attestationPolicy: {
        roots: [root],
        status,
        models: [
          {
            aaguid,
            rootHash: c.sha256(root),
            versions: [version],
            algorithms: [-9],
            custody: 'SECURE_ELEMENT',
            nonExportable: true,
            status: 'APPROVED',
            expiresAt: at + 3600,
          },
        ],
      },
    };
  }
  return { key, coseKey, certificate, roots, statusAdapter, registration, creation };
}
