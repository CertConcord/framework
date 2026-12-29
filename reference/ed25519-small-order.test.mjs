import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify, X509Certificate } from 'node:crypto';
import * as c from './core.mjs';
import { encode } from './cose.mjs';
import { validateCAdESMaterial } from './cades-validation.mjs';
import { checkClassicalSignature } from './cms-signature.mjs';
import { hasSmallOrderPoint, isSmallOrder, isSmallOrderKey } from './ed25519-order.mjs';
import { importPublicJWK, verifyJWS } from './jose.mjs';
import { attestationPathReason, verifiedChain } from './key-attestation.mjs';
import { verifyX5C } from './openid.mjs';
import { createVerifier } from './sdk/index.mjs';
import { createEvidencePackage } from './evidence-plan.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { withIssuerCertificate } from './mdoc-issuer-fixtures.mjs';
import { generalizedTime, parseCertificate } from './pki.mjs';
import { issueOCSP, ocspRequest, verifyCRL, verifyOCSP } from './revocation.mjs';
import { checkSignature } from './signature-algorithms.mjs';
import { verifyExternalTimestampToken } from './timestamp.mjs';
import {
  rewriteSigner,
  rfc5035Token,
  selectedTimestampAuthority,
} from './timestamp-pq-subset-fixtures.mjs';
import { noteKeyID, verifyNote, verifyPublishedCheckpoint } from './transparency.mjs';
import { cosePublicKey, readRegistration } from './webauthn-registration.mjs';
import { verifyAssertionBytes } from './webauthn.mjs';

// The arithmetic of RFC 8032 on integers, separate from the table in the code. The scalars are public
// and fixed, and the signatures stay in memory.
const p = 2n ** 255n - 19n,
  L = 2n ** 252n + 27742317777372353535851937790883648493n;
const m = (v) => ((v % p) + p) % p;
function power(base, exponent) {
  let result = 1n;
  for (base = m(base); exponent > 0n; exponent >>= 1n, base = m(base * base))
    if (exponent & 1n) result = m(result * base);
  return result;
}
const inverse = (v) => power(v, p - 2n),
  d = m(-121665n * inverse(121666n)),
  rootOfMinusOne = power(2n, (p - 1n) / 4n);
// Projective coordinates, complete addition.
function add([x1, y1, z1], [x2, y2, z2]) {
  const a = m(z1 * z2),
    b = m(a * a),
    x = m(x1 * x2),
    y = m(y1 * y2),
    e = m(d * x * y),
    f = m(b - e),
    g = m(b + e);
  return [m(a * f * ((x1 + y1) * (x2 + y2) - x - y)), m(a * g * (y + x)), m(f * g)];
}
function multiply(k, point) {
  let result = [0n, 1n, 1n];
  for (; k > 0n; k >>= 1n, point = add(point, point)) if (k & 1n) result = add(result, point);
  return result;
}
const affine = ([x, y, z]) => [m(x * inverse(z)), m(y * inverse(z))];
const bytes = (v) => Buffer.from(v.toString(16).padStart(64, '0'), 'hex').reverse();
const integer = (b) => BigInt('0x' + Buffer.from(b).reverse().toString('hex'));
const encodePoint = (point) => {
  const [x, y] = affine(point);
  return bytes(y | ((x & 1n) << 255n));
};
function pointWithY(y) {
  const square = m((y * y - 1n) * inverse(d * y * y + 1n));
  let x = power(square, (p + 3n) / 8n);
  if (m(x * x) !== square) x = m(x * rootOfMinusOne);
  return m(x * x) === square ? [x, y, 1n] : undefined;
}
const base = (() => {
  const [x, y] = pointWithY(m(4n * inverse(5n)));
  return [x & 1n ? m(-x) : x, y, 1n];
})();
// A point of order 8 is L times a point outside the subgroup of the base point.
const orderEight = (() => {
  for (let y = 2n; ; y++) {
    const point = pointWithY(y),
      candidate = point && multiply(L, point);
    if (candidate && affine(multiply(4n, candidate))[1] !== 1n) return candidate;
  }
})();
const smallPoints = Array.from({ length: 8 }, (_, i) => multiply(BigInt(i), orderEight));
// Every y of these points, reduced or not where it fits in 255 bits, with both signs of x.
const smallEncodings = [...new Set(smallPoints.map((point) => affine(point)[1]))].flatMap((y) =>
  [y, y + p]
    .filter((value) => value < 2n ** 255n)
    .flatMap((value) => [bytes(value), bytes(value | (1n << 255n))]),
);

const sha512 = (...parts) => createHash('sha512').update(Buffer.concat(parts)).digest();
const scalar = (label) => integer(sha512(Buffer.from(label))) % L;
const secret = scalar('public test scalar a'),
  ordinary = encodePoint(multiply(secret, base)),
  mixed = encodePoint(add(multiply(secret, base), orderEight)),
  identity = encodePoint([0n, 1n, 1n]);
const nonces = [];
const nonce = (i) => {
  const r = scalar('public test scalar r' + i);
  return (nonces[i] ??= { r, point: encodePoint(multiply(r, base)) });
};
// k is a multiple of 8, so the part of small order in a key drops out of the equation
// S B = R + k A, which does not multiply by the cofactor.
function signFor(raw, a) {
  return (tbs) => {
    for (let i = 0; ; i++) {
      const { r, point } = nonce(i),
        k = integer(sha512(point, raw, tbs)) % L;
      if (k % 8n === 0n) return Buffer.concat([point, bytes((r + k * a) % L)]);
    }
  };
}
const keyOf = (raw) => importPublicJWK({ kty: 'OKP', crv: 'Ed25519', x: c.b64u(raw) });
const input = (raw, sign) => ({ raw, key: keyOf(raw), sign });
const inputs = {
  'the identity as key, with a fixed signature': input(identity, () =>
    Buffer.concat([identity, Buffer.alloc(32)]),
  ),
  'the identity as key, with an ordinary R': input(identity, signFor(identity, 0n)),
  'an ordinary key, with the identity as R': input(ordinary, (tbs) =>
    Buffer.concat([identity, bytes(((integer(sha512(identity, ordinary, tbs)) % L) * secret) % L)]),
  ),
  'a key of mixed order': input(mixed, signFor(mixed, secret)),
  'an ordinary key': input(ordinary, signFor(ordinary, secret)),
  // An ordinary signature of other bytes.
  'a wrong signature': input(ordinary, (tbs) =>
    signFor(ordinary, secret)(Buffer.concat([tbs, Buffer.alloc(1)])),
  ),
};
const [fixedSignature, onlyKey, onlyR, mixedKey, normal, wrong] = Object.keys(inputs);

const { der, seq, oid, octet, bit, b64u, sha256 } = c;
const algorithm = seq(oid('1.3.101.112')),
  at = 1796000000,
  spkiOf = (raw) => seq(algorithm, bit(raw)),
  name = (cn, tag = 0x0c) => seq(der(0x31, seq(oid('2.5.4.3'), der(tag, Buffer.from(cn))))),
  time = (s) =>
    der(
      0x17,
      Buffer.from(new Date(s * 1000).toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'),
    ),
  extension = (id, value) => seq(oid(id), der(1, Buffer.from([255])), octet(value));
let serial = 1;
function certificate({ subject, issuer, spki, ca = false, sign, extra = [] }) {
  const tbs = seq(
    der(0xa0, c.integer(2)),
    c.integer(++serial),
    algorithm,
    name(issuer),
    seq(time(at - 1000), time(at + 100000)),
    name(subject),
    spki,
    der(
      0xa3,
      seq(
        extension('2.5.29.19', ca ? seq(der(1, Buffer.from([255]))) : seq()),
        extension('2.5.29.15', der(3, Buffer.from(ca ? [1, 6] : [7, 128]))),
        ...extra,
      ),
    ),
  );
  return seq(tbs, algorithm, bit(sign(tbs)));
}
const { sign: signNormal } = inputs[normal],
  leafSPKI = spkiOf(encodePoint(multiply(scalar('public leaf scalar'), base))),
  rootOf = (x, extra) =>
    certificate({
      subject: 'root',
      issuer: 'root',
      spki: spkiOf(x.raw),
      ca: true,
      sign: x.sign,
      extra,
    }),
  leafOf = (x) => certificate({ subject: 'leaf', issuer: 'root', spki: leafSPKI, sign: x.sign }),
  goodStatus = () => ({
    status: 'GOOD',
    checkedAt: at,
    nextUpdate: at + 60,
    evidenceHash: Buffer.alloc(64),
  });
const checkpoint = (lines = '') =>
  'log.test\n1\n' + Buffer.alloc(32, 3).toString('base64') + '\n' + lines;
function note(x, scheme, body = checkpoint()) {
  const cosigned = scheme === 'ed25519-cosign',
    stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(at));
  const value = Buffer.concat([
    noteKeyID('log.test', x.key, scheme),
    ...(cosigned ? [stamp] : []),
    x.sign(Buffer.from((cosigned ? `cosignature/v1\ntime ${at}\n` : '') + body)),
  ]);
  return `${body}\n\u2014 log.test ${value.toString('base64')}\n`;
}
const signer = (x, scheme) => ({ name: 'log.test', scheme, publicKey: x.key });
const ceremony = { challenge: Buffer.alloc(32, 1), origin: 'https://rp.test', rpID: 'rp.test' },
  credentialID = Buffer.alloc(16, 9),
  client = (type) =>
    Buffer.from(
      JSON.stringify({ type, challenge: b64u(ceremony.challenge), origin: ceremony.origin }),
    );
function registration(x, format) {
  const clientDataJSON = client('webauthn.create'),
    authData = Buffer.concat([
      sha256(Buffer.from(ceremony.rpID)),
      Buffer.from([0x45]),
      Buffer.alloc(4),
      Buffer.alloc(16),
      Buffer.from([0, credentialID.length]),
      credentialID,
      encode(
        new Map([
          [1, 1],
          [3, -8],
          [-1, 6],
          [-2, x.raw],
        ]),
      ),
    ]),
    signature = x.sign(Buffer.concat([authData, sha256(clientDataJSON)])),
    statement =
      format === 'none'
        ? new Map()
        : new Map([
            ['alg', -8],
            ['sig', signature],
          ]);
  return readRegistration(
    {
      type: 'public-key',
      id: b64u(credentialID),
      rawId: b64u(credentialID),
      response: {
        clientDataJSON: b64u(clientDataJSON),
        attestationObject: b64u(
          encode(
            new Map([
              ['fmt', format],
              ['attStmt', statement],
              ['authData', authData],
            ]),
          ),
        ),
      },
    },
    ceremony,
    () => assert.fail('the algorithm is supported'),
  );
}
const tsaTime = c.now() - 5,
  tsa = selectedTimestampAuthority({ at: tsaTime }),
  imprint = c.sha512(Buffer.from('imprint'));
function externalTimestamp(x) {
  const fields = c.parseDER(parseCertificate(tsa.certificate).tbs).children.map((n) => n.raw);
  fields[2] = algorithm;
  const tbs = seq(...fields),
    issued = seq(tbs, algorithm, bit(x.sign(tbs))),
    { issuer, serial: number } = parseCertificate(issued);
  const token = rewriteSigner(
    tsa.issue(imprint),
    (signerInfo) => {
      signerInfo[1] = seq(issuer, c.integer(number));
    },
    { certificates: [issued] },
  );
  return verifyExternalTimestampToken(
    rfc5035Token(token, issued, (value) => c.sign(value, tsa.key.privateKey)),
    {
      imprint,
      policy: tsa.policy,
      certificate: issued,
      issuerKey: x.key,
      trustedIssuerName: Buffer.from(issuer),
      at: tsaTime + 5,
    },
  );
}
function crl(x, revoked = []) {
  const entries = revoked.map((number) => seq(c.integer(number), time(at - 100))),
    tbs = seq(
      c.integer(1),
      algorithm,
      name('root'),
      time(at - 10),
      time(at + 300),
      ...(entries.length ? [seq(...entries)] : []),
      der(0xa0, seq(seq(oid('2.5.29.20'), octet(c.integer(1))))),
    );
  return seq(tbs, algorithm, bit(x.sign(tbs)));
}
const crlOptions = (x) => ({ issuer: name('root'), publicKey: x.key, serial: 7n, at });
const otherKey = c.generate('ml-dsa-65').privateKey;
function ocsp(x, revoked) {
  const issuer = { issuer: name('root'), issuerPublicKey: x.key },
    { raw } = ocspRequest({ ...issuer, serial: 7n }),
    record = revoked ? { status: 'REVOKED', revokedAt: at - 100 } : { status: 'GOOD' },
    issued = issueOCSP(raw, {
      ...issuer,
      privateKey: otherKey,
      records: new Map([['7', record]]),
      thisUpdate: at - 10,
    }),
    // The same response data with the signature of the input.
    [type, value] = c.parseDER(issued).children[1].children[0].children,
    tbs = c.parseDER(value.value).children[0].raw,
    basic = seq(tbs, algorithm, bit(x.sign(tbs))),
    response = seq(der(10, Buffer.from([0])), der(0xa0, seq(type.raw, octet(basic))));
  return verifyOCSP(response, { request: raw, issuerPublicKey: x.key, at });
}
const message = Buffer.from('message');

// Each entry returns true when it takes the signature as verified, and otherwise throws or returns
// what it gives for a wrong one. `key` is the refusal of a key of small order where it differs.
const entries = {
  'core.verify': { run: (x) => c.verify(message, x.sign(message), x.key), refused: false },
  'a CMS signer': {
    run: (x) =>
      checkClassicalSignature({
        algorithm: '1.3.101.112',
        params: undefined,
        key: x.key,
        signerDigest: { id: '2.16.840.1.101.3.4.2.3', hash: 'sha512', name: 'sha512' },
        tbs: message,
        signatureValue: c.parseDER(octet(x.sign(message))),
      }).keyType === 'ed25519',
    refused: 'CMS_SIGNATURE',
  },
  'CRL and OCSP signatures': {
    run: (x) => checkSignature(c.parseDER(algorithm), message, x.sign(message), x.key),
    accepted: 'SOUND',
    refused: 'WRONG',
  },
  'a CRL that lists the certificate': {
    run: (x) => verifyCRL(crl(x, [7]), crlOptions(x)).reason,
    accepted: 'CRL_REVOKED',
    refused: 'CRL_SIGNATURE',
  },
  'a CRL that does not list it': {
    run: (x) => verifyCRL(crl(x), crlOptions(x)).overall,
    accepted: 'VALID',
    refused: 'INVALID',
  },
  'an OCSP response that revokes the certificate': {
    run: (x) => ocsp(x, true).reason,
    accepted: 'OCSP_REVOKED',
    refused: 'OCSP_SIGNATURE',
  },
  'an OCSP response with the status good': {
    run: (x) => ocsp(x, false).overall,
    accepted: 'VALID',
    refused: 'INVALID',
  },
  'a JWS': {
    run: (x) => {
      const signed = b64u(Buffer.from('{"alg":"Ed25519"}')) + '.' + b64u(Buffer.from('{}'));
      return !!verifyJWS(signed + '.' + b64u(x.sign(Buffer.from(signed))), x.key);
    },
    refused: 'JWS_SIGNATURE',
  },
  'a log signature on a checkpoint': {
    run: (x) =>
      !!verifyNote(note(x, 'ed25519-log'), signer(x, 'ed25519-log'), { knowledgeTime: at }),
    refused: 'NOTE_UNTRUSTED_SIGNATURE',
    key: 'NOTE_KEY_SCHEME',
  },
  'a cosignature on a checkpoint': {
    run: (x) =>
      !!verifyNote(note(x, 'ed25519-cosign'), signer(x, 'ed25519-cosign'), { knowledgeTime: at }),
    refused: 'NOTE_UNTRUSTED_SIGNATURE',
    key: 'NOTE_KEY_SCHEME',
  },
  // An authentic checkpoint with extension lines is unsupported, a forged one is not authentic.
  'a log signature on a checkpoint with extension lines': {
    run: (x) =>
      verifyPublishedCheckpoint(
        note(x, 'ed25519-log', checkpoint('extension\n')),
        signer(x, 'ed25519-log'),
      ),
    accepted: 'CHECKPOINT_EXTENSIONS_UNSUPPORTED',
    refused: 'NOTE_UNTRUSTED_SIGNATURE',
    key: 'NOTE_KEY_SCHEME',
  },
  'a WebAuthn registration with self attestation': {
    run: (x) => !!registration(x, 'packed'),
    refused: 'ATTESTATION_SIGNATURE',
    key: 'COSE_OKP',
  },
  'a WebAuthn assertion': {
    run: (x) => {
      const clientDataJSON = client('webauthn.get'),
        authenticatorData = Buffer.concat([
          sha256(Buffer.from(ceremony.rpID)),
          Buffer.from([5]),
          Buffer.alloc(4),
        ]),
        signature = x.sign(Buffer.concat([authenticatorData, sha256(clientDataJSON)]));
      return !!verifyAssertionBytes(
        { credentialID, clientDataJSON, authenticatorData, signature },
        { publicKey: x.key, backupEligible: false },
        ceremony,
      );
    },
    refused: 'ASSERTION_SIGNATURE',
  },
  'a key attestation path to a root that is not sent': {
    run: (x) => !!verifiedChain([leafOf(x)], { roots: [rootOf(x)], status: goodStatus }, at),
    refused: 'KEY_ATTESTATION_UNTRUSTED_ROOT',
  },
  'a key attestation path with its root': {
    run: (x) => {
      const root = rootOf(x);
      return !!verifiedChain([leafOf(x), root], { roots: [root], status: goodStatus }, at);
    },
    refused: 'KEY_ATTESTATION_CHAIN_SIGNATURE',
  },
  'the attestation path of a registration': {
    run: (x) =>
      attestationPathReason([leafOf(x)], { roots: [rootOf(x)], status: goodStatus }, at) === null,
    refused: 'KEY_ATTESTATION_UNTRUSTED_ROOT',
  },
  'an x5c path, signed by the root': {
    run: (x) =>
      !!verifyX5C({ x5c: [leafOf(x).toString('base64')] }, [new X509Certificate(rootOf(x))], {
        at,
      }),
    refused: 'X5C_TRUST',
  },
  'an x5c path, signed by an intermediate CA': {
    run: (x) => {
      const root = { subject: 'top', issuer: 'top', spki: spkiOf(ordinary), ca: true },
        intermediate = { subject: 'root', issuer: 'top', spki: spkiOf(x.raw), ca: true };
      return !!verifyX5C(
        {
          x5c: [leafOf(x), certificate({ ...intermediate, sign: signNormal })].map((v) =>
            v.toString('base64'),
          ),
        },
        [new X509Certificate(certificate({ ...root, sign: signNormal }))],
        { at },
      );
    },
    refused: 'X5C_TRUST',
  },
  'an external timestamp, signed by the issuer of the TSA': {
    run: (x) => !!externalTimestamp(x),
    refused: 'TSA_TRUST_OR_EKU',
  },
};
const outcome = (run) => {
  try {
    return run();
  } catch (error) {
    return error.code ?? error.message;
  }
};

for (const [label, { run, accepted = true, refused, key = refused }] of Object.entries(entries))
  test(`${label}: no signature with a point of small order verifies`, () => {
    assert.equal(
      outcome(() => run(inputs[normal])),
      accepted,
      normal,
    );
    assert.equal(
      outcome(() => run(inputs[mixedKey])),
      accepted,
      mixedKey,
    );
    for (const small of [fixedSignature, onlyKey])
      assert.equal(
        outcome(() => run(inputs[small])),
        key,
        small,
      );
    for (const other of [onlyR, wrong])
      assert.equal(
        outcome(() => run(inputs[other])),
        refused,
        other,
      );
  });

test('CAdES material: the signature of the root and of the certificate', () => {
  const reasons = (root, leaf) =>
    validateCAdESMaterial({
      certificate: leafOf(leaf),
      certificates: [],
      crls: [],
      purpose: 'SIGNER',
      stateTime: at,
      knowledgeTime: at,
      policy: {
        scope: { trustDomainID: Buffer.alloc(32, 1), issuerID: 'issuer', representation: 'X509' },
        trustedRoots: [rootOf(root)],
      },
    })
      .checks.map((check) => check.reason)
      .filter((reason) => reason.endsWith('_SIGNATURE'));
  // The profile selects P-256, so an Ed25519 root is unsupported also when its signatures are right.
  for (const right of [normal, mixedKey])
    assert.deepEqual(reasons(inputs[right], inputs[right]), [], right);
  for (const small of [fixedSignature, onlyKey])
    assert.deepEqual(
      reasons(inputs[small], inputs[small]),
      ['CADES_ROOT_SIGNATURE', 'CADES_CERTIFICATE_SIGNATURE'],
      small,
    );
  for (const other of [onlyR, wrong]) {
    assert.deepEqual(reasons(inputs[other], inputs[normal]), ['CADES_ROOT_SIGNATURE']);
    assert.deepEqual(reasons(inputs[normal], inputs[other]), ['CADES_CERTIFICATE_SIGNATURE']);
  }
});

test('mdoc package: such a signature does not hide a root that contradicts itself', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: at * 1000 });
  let bundle, trust;
  await runFoundationDemo({ onComplete: (value) => ({ bundle, trust } = value) });
  // RFC 9608 forbids noRevAvail in a CA certificate. The root is the relying party's own.
  const noRevocation = seq(oid('2.5.29.56'), octet(der(5, Buffer.alloc(0)))),
    withoutStatus = bundle.objects.filter(({ type }) => type !== 'CredentialStatusList'),
    incomplete = (objects) => createEvidencePackage(bundle.plan.profile, objects),
    carried = (certificate) => incomplete(withIssuerCertificate(withoutStatus, certificate)),
    judge = (packageWith, x, extra) => {
      const issuerCertificate = leafOf(x);
      const { overall, reason } = createVerifier({
        format: 'MDOC',
        trust: {
          ...trust,
          issuerCertificate,
          issuerRoots: [new X509Certificate(rootOf(x, extra))],
        },
      }).verify(c.dcbor(packageWith(issuerCertificate)));
      return `${overall}/${reason}`;
    };
  // Without the contradiction the Ed25519 key of the issuer decides, so nothing else is INVALID.
  for (const x of [fixedSignature, onlyKey, onlyR, normal])
    assert.equal(judge(carried, inputs[x], []), 'UNSUPPORTED/MDOC_ISSUER_KEY_UNSUPPORTED', x);
  for (const x of [fixedSignature, onlyKey, onlyR, normal])
    assert.equal(
      judge(carried, inputs[x], [noRevocation]),
      'INVALID/X5C_NO_REVOCATION_CONFLICT',
      x,
    );
  // A credential that carries another certificate than the configured one is wrong in any case.
  assert.equal(
    judge(() => incomplete(withoutStatus), inputs[normal], []),
    'INVALID/MDOC_ISSUER_PIN',
  );
  assert.equal(
    judge(() => incomplete(withoutStatus), inputs[normal], [noRevocation]),
    'INVALID/MDOC_ISSUER_PIN',
  );
  for (const small of [fixedSignature, onlyKey, onlyR])
    assert.equal(judge(() => bundle, inputs[small], [noRevocation]), 'INVALID/X5C_TRUST', small);
});

test('the 14 encodings of the points of small order, and only those, are refused', () => {
  assert.equal(smallEncodings.length, 14);
  assert.equal(new Set(smallEncodings.map((b) => b.toString('hex'))).size, 14);
  for (const point of smallPoints) {
    const encoded = encodePoint(point);
    assert(smallEncodings.some((b) => b.equals(encoded)));
  }
  for (const encoded of smallEncodings) {
    const hex = encoded.toString('hex');
    assert.equal(isSmallOrder(encoded), true, hex);
    // The equation holds for this key, so only a check of the key refuses the signature.
    assert.equal(c.verify(message, signFor(encoded, 0n)(message), keyOf(encoded)), false, hex);
  }
  const known = new Set(smallEncodings.map((b) => b.toString('hex')));
  const near = [
    ...smallEncodings.flatMap((b) => [integer(b) + 1n, integer(b) - 1n]),
    // Values of y that are not reduced, other than those of 0 and 1.
    ...Array.from({ length: 17 }, (_, i) => p + 2n + BigInt(i)),
    integer(ordinary),
    integer(mixed),
  ].filter((v) => v >= 0n && v < 2n ** 256n && !known.has(bytes(v).toString('hex')));
  assert(near.length > 30);
  for (const value of near)
    assert.equal(isSmallOrder(bytes(value)), false, bytes(value).toString('hex'));
});

test('a registration refuses a key of small order without an attestation too', () => {
  assert.equal(registration(inputs[normal], 'none').registration.attestationReason, 'NONE');
  for (const encoded of smallEncodings)
    assert.throws(
      () => registration({ raw: encoded, sign: () => Buffer.alloc(64) }, 'none'),
      { code: 'COSE_OKP' },
      encoded.toString('hex'),
    );
});

test('a key of small order can still be read, so a record that names one stays readable', () => {
  for (const encoded of smallEncodings) {
    const expected = createPublicKey({ key: spkiOf(encoded), type: 'spki', format: 'der' });
    assert(keyOf(encoded).equals(expected));
    const cose = new Map([
      [1, 1],
      [3, -8],
      [-1, 6],
      [-2, encoded],
    ]);
    assert(cosePublicKey(cose).equals(expected));
    const { publicKey } = parseCertificate(
      certificate({ subject: 'leaf', issuer: 'root', spki: spkiOf(encoded), sign: signNormal }),
    );
    assert(publicKey.equals(expected));
  }
});

test('the point R is read from every form of bytes that verify takes', () => {
  const { key, sign } = inputs[onlyR],
    tbs = Buffer.from('signed bytes'),
    small = sign(tbs),
    good = inputs[normal].sign(tbs);
  const forms = {
    Buffer: (value) => Buffer.from(value),
    Uint8Array: (value) => new Uint8Array(value),
    'a view that starts inside its buffer': (value) =>
      Buffer.concat([Buffer.alloc(3, 7), value]).subarray(3),
    ArrayBuffer: (value) => new Uint8Array(value).buffer,
    SharedArrayBuffer: (value) => {
      const shared = new SharedArrayBuffer(value.length);
      new Uint8Array(shared).set(value);
      return shared;
    },
    DataView: (value) => new DataView(new Uint8Array(value).buffer),
    'a DataView that starts inside its buffer': (value) =>
      new DataView(new Uint8Array([7, 7, 7, ...value]).buffer, 3),
    Uint16Array: (value) => new Uint16Array(new Uint8Array(value).buffer),
  };
  for (const [label, form] of Object.entries(forms)) {
    // Node.js 24.15.0 does not take the two array buffers.
    const taken = outcome(() => verify(null, tbs, key, form(good)));
    assert(
      taken === true || (/^(Shared)?ArrayBuffer$/.test(label) && taken === 'ERR_INVALID_ARG_TYPE'),
    );
    assert.equal(hasSmallOrderPoint(key, form(small)), true, label);
    assert.equal(hasSmallOrderPoint(key, form(good)), false, label);
  }
  // Neither is a signature.
  for (const value of [undefined, 'text', Buffer.alloc(0), Buffer.alloc(31)])
    assert.equal(hasSmallOrderPoint(key, value), false);
});

test('an x5c path finds its root beside one of the same name with a key of small order', (t) => {
  const [small, issuer] = [onlyKey, normal].map((label) => inputs[label]),
    roots = [small, issuer].map((x) => new X509Certificate(rootOf(x))),
    header = { x5c: [leafOf(issuer).toString('base64')] };
  assert.equal(roots[0].subject, roots[1].subject);
  // No signature verifies under both keys. Node.js versions differ in what they accept under a key of
  // small order, so here `verify` accepts everything under it.
  const own = X509Certificate.prototype.verify;
  t.mock.method(X509Certificate.prototype, 'verify', function (key) {
    return isSmallOrderKey(key) || own.call(this, key);
  });
  for (const order of [roots, roots.toReversed()])
    assert.equal(verifyX5C(header, order, { at }).subject, 'CN=leaf');
  assert.throws(() => verifyX5C(header, roots.slice(0, 1), { at }), { code: 'X5C_TRUST' });
});
