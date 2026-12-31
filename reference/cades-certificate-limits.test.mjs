import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import test from 'node:test';
import * as c from './core.mjs';
import { extension } from './pki.mjs';
import { verifyCAdES } from './cades.mjs';
import { verifyPAdES } from './pades.mjs';
import {
  O,
  attr,
  cmsView,
  epoch,
  fixture,
  independentArchiveImprint,
  independentIndex,
  pem,
  replaceUnsigned,
  rewriteCMS,
} from './cades-fixtures.mjs';
import {
  fillContainer,
  independentApproval,
  independentCMS,
  independentDSS,
  independentTimestamp,
  signatureContainer,
} from './pades-fixtures.mjs';

const KU = '2.5.29.15',
  BASIC = '2.5.29.19',
  AKI = '2.5.29.35',
  EKU = '2.5.29.37',
  TIMESTAMPING = '1.3.6.1.5.5.7.3.8',
  SERVER_AUTH = '1.3.6.1.5.5.7.3.1';
const good = ['VALID'];
const invalid = (reason) => ['INVALID', 'CADES_' + reason];
const unsupported = (reason) => ['UNSUPPORTED', 'CADES_' + reason + '_UNSUPPORTED'];

function usage(bits, critical = true) {
  const value = bits > 255 ? Buffer.from([bits >> 8, bits & 255]) : Buffer.from([bits]);
  const last = value.at(-1);
  let unused = 0;
  while (!(last & (1 << unused))) unused++;
  return extension(KU, c.der(3, Buffer.concat([Buffer.from([unused]), value])), critical);
}
const ca = (critical = true, ...more) =>
  extension(BASIC, c.seq(c.der(1, Buffer.from([255])), ...more), critical);
const eku = (critical, ...purposes) => extension(EKU, c.seq(...purposes.map(c.oid)), critical);
const issuerSerial = (root) =>
  extension(
    AKI,
    c.seq(
      c.der(0xa1, c.der(0xa4, root.cert.issuer)),
      c.der(0x82, c.parseDER(c.integer(root.cert.serial)).value),
    ),
  );

function reissue(entry, issuer, ...changes) {
  const [original, algorithm] = c.parseDER(entry.der).children;
  const fields = original.children.slice(0, -1).map(({ raw }) => raw);
  const extensions = new Map(
    original.children
      .at(-1)
      .children[0].children.map((node) => [c.oidText(node.children[0]), node.raw]),
  );
  for (const change of changes) {
    if (typeof change === 'string') extensions.delete(change);
    else extensions.set(c.oidText(c.parseDER(change).children[0]), change);
  }
  const tbs = c.seq(...fields, c.der(0xa3, c.seq(...extensions.values())));
  return { ...entry, der: c.seq(tbs, algorithm.raw, c.bit(c.sign(tbs, issuer.privateKey))) };
}

function cases(f) {
  const missingKU = unsupported('CERTIFICATE_KEY_USAGE_MISSING');
  const withoutDS = unsupported('LEAF_NON_REPUDIATION_ONLY');
  const leafCRLSign = unsupported('LEAF_CRL_SIGN');
  const leafCA = unsupported('LEAF_CA');
  const missingAKI = unsupported('CERTIFICATE_AUTHORITY_KEY_IDENTIFIER_MISSING');
  const badUsage = invalid('SIGNER_KEY_USAGE');
  const badRoot = invalid('ROOT_CONSTRAINTS');
  const badTSA = invalid('TSA_EKU');
  const rows = [];
  const add = (role, name, expected, ...changes) => rows.push({ role, name, expected, changes });
  for (const role of ['signer', 'tsa', 'root']) {
    add(role, 'selected certificate', good);
    add(role, 'no keyUsage', missingKU, KU);
    add(role, 'noncritical keyUsage', good, usage(role === 'root' ? 6 : 0x80, false));
  }
  for (const role of ['signer', 'tsa']) {
    add(role, 'nonRepudiation only', withoutDS, usage(0x40));
    add(role, 'digitalSignature and cRLSign', leafCRLSign, usage(0x82));
    add(role, 'CA with keyCertSign', leafCA, ca(), usage(0x84));
    add(role, 'CA without keyCertSign', leafCA, ca());
    add(role, 'noncritical CA without keyCertSign', leafCA, ca(false));
    add(role, 'CA with a path length', leafCA, ca(true, c.integer(0)), usage(0x84));
    const badCA = invalid('END_ENTITY_CONSTRAINTS');
    add(role, 'path length without keyCertSign', badCA, ca(true, c.integer(0)));
    add(role, 'path length without keyUsage', badCA, ca(true, c.integer(0)), KU);
    add(role, 'noncritical CA with keyCertSign', badCA, ca(false), usage(0x84));
    add(role, 'keyCertSign without CA', badUsage, usage(0x84));
    add(role, 'no authorityKeyIdentifier', missingAKI, AKI);
    add(
      role,
      'another authority key',
      invalid('AUTHORITY_KEY_BINDING'),
      extension(AKI, c.seq(c.der(0x80, Buffer.alloc(20, 0x55)))),
    );
    add(
      role,
      'authority issuer and serial',
      unsupported('AUTHORITY_KEY_IDENTIFIER'),
      issuerSerial(f.root),
    );
    add(role, 'keyAgreement only', badUsage, usage(8));
    const directions = role === 'signer' ? unsupported('SIGNER_EC_KEY_USAGE') : good;
    add(role, 'encipherOnly without keyAgreement', directions, usage(0x81));
    add(role, 'decipherOnly without keyAgreement', directions, usage(0x8080));
    add(role, 'both direction bits', directions, usage(0x8980));
    add(role, 'encipherOnly with keyAgreement', good, usage(0x89));
    add(role, 'decipherOnly with keyAgreement', good, usage(0x8880));
    add(
      role,
      'keyEncipherment',
      invalid(role === 'signer' ? 'SIGNER_EC_KEY_USAGE' : 'TSA_KEY_USAGE'),
      usage(0xa0),
    );
    add(
      role,
      'dataEncipherment',
      invalid(role === 'signer' ? 'SIGNER_EC_KEY_USAGE' : 'TSA_KEY_USAGE'),
      usage(0x90),
    );
  }
  add('signer', 'present EKU', unsupported('SIGNER_EKU'), eku(false, SERVER_AUTH));
  add('signer', 'keyEncipherment and cRLSign', invalid('SIGNER_EC_KEY_USAGE'), usage(0xa2));
  add('tsa', 'no EKU', badTSA, EKU);
  add('tsa', 'noncritical EKU', badTSA, eku(false, TIMESTAMPING));
  add('tsa', 'second EKU purpose', badTSA, eku(true, TIMESTAMPING, SERVER_AUTH));
  add('tsa', 'no keyUsage and no EKU', badTSA, KU, EKU);
  add('root', 'no cRLSign', unsupported('ROOT_CRL_SIGN_REQUIRED'), usage(4));
  add('root', 'no keyCertSign', badRoot, usage(2));
  add('root', 'no basicConstraints', badRoot, BASIC);
  add('root', 'noncritical basicConstraints', badRoot, ca(false));
  add('root', 'basicConstraints without CA', badRoot, extension(BASIC, c.seq(), true));
  add('root', 'path length without keyUsage', badRoot, ca(true, c.integer(0)), KU);
  add('root', 'path length zero', good, ca(true, c.integer(0)));
  add(
    'root',
    'negative path length',
    ['INVALID', 'EXPECTED_UINT'],
    ca(true, c.der(2, Buffer.from([255]))),
  );
  add('root', 'path length of another type', badRoot, ca(true, c.der(4, Buffer.from([0]))));
  add('root', 'third basicConstraints value', badRoot, ca(true, c.integer(0), c.integer(0)));
  add('root', 'present EKU', unsupported('ROOT_EKU'), eku(false, SERVER_AUTH));
  add('root', 'keyEncipherment', badRoot, usage(0x26));
  add('root', 'dataEncipherment', badRoot, usage(0x16));
  add('root', 'keyEncipherment without cRLSign', badRoot, usage(0x24));
  for (const [name, bit] of [
    ['digitalSignature', 0x80],
    ['nonRepudiation', 0x40],
    ['keyAgreement', 8],
    ['encipherOnly', 1],
  ])
    add('root', name, good, usage(6 | bit));
  return rows;
}

const request = (imprint) => ({ hashOID: O.sha256, imprint, policy: O.policy, nonce: 701n });
const signingTime = attr(O.signingTime, c.der(23, Buffer.from('270115080010Z')));
const times = { validationTime: epoch + 40, knowledgeTime: epoch + 40 };
const wrongSignature = (key) => c.sign(Buffer.from('different signed bytes'), key);
const reason = ({ overall, reason }) => (overall === 'VALID' ? [overall] : [overall, reason]);

function signatureTimestamp(f, cms, token) {
  return replaceUnsigned(cms, O.signatureTimestamp, [token(c.sha256(cmsView(cms).signature))]);
}

async function checkCase(f, { role, changes }, fault, more, at = times) {
  const entry = changes.length ? reissue(f[role], f.root, ...changes) : f[role];
  const selected = { ...f, [role]: entry };
  const certificates = [selected.signer.der, selected.tsa.der, selected.root.der, f.successor.der];
  const crl =
    fault === 'revoked' && role !== 'root'
      ? f.crl({
          thisUpdate: epoch + 12,
          entries: [{ serial: entry.cert.serial, revokedAt: epoch + 10 }],
        })
      : f.crl();
  const resolver = f.authorities();
  const policy = f.policy({
    ...more,
    trustedRoots: [selected.root.der],
    currentMaterial: { certificates, crls: [crl] },
    authorityResolver(query) {
      if (query.certificate.equals(entry.der)) {
        if (fault === 'revoked' && role === 'root')
          return { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' };
        query = { ...query, certificate: f[role].der };
      }
      return resolver(query);
    },
  });
  const options = { additionalSigned: [signingTime] };
  if (fault === 'wrong signature' && role !== 'tsa')
    options.signature = wrongSignature(selected.signer.privateKey);
  let cms = independentCMS(selected, f.content, options);
  let { pdf } = independentApproval(selected, { cmsOptions: options });
  if (role === 'tsa') {
    const authority = { ...entry, pemFile: f.file('selected-tsa.pem') };
    writeFileSync(authority.pemFile, pem('CERTIFICATE', entry.der));
    const token = (imprint) => {
      const raw = f.token(request(imprint), { authority });
      return fault === 'wrong signature'
        ? rewriteCMS(raw, { signature: wrongSignature(entry.privateKey) })
        : raw;
    };
    cms = signatureTimestamp(f, cms, token);
    const container = signatureContainer(pdf, { kind: 'TIMESTAMP' });
    pdf = fillContainer(container, token(c.sha256(container.content)));
  }
  const minimumLevel = role === 'tsa' ? 'T' : 'B';
  return [
    reason(verifyCAdES(cms, { ...at, content: f.content, policy, minimumLevel })),
    reason(await verifyPAdES(pdf, { ...at, policy, minimumLevel })),
  ];
}

// Between the validation time and the knowledge time the protection of the signature ends, and
// nothing shows that the signature existed before.
export async function endedProtectionResults() {
  const f = fixture();
  try {
    const rows = [];
    for (const [name, ...changes] of [
      ['selected certificate'],
      ['no keyUsage', KU],
      ['nonRepudiation only', usage(0x40)],
      ['CA with keyCertSign', ca(), usage(0x84)],
    ])
      for (const ended of [40, 41])
        rows.push({
          name,
          ended,
          results: await checkCase(
            f,
            { role: 'signer', changes },
            'alone',
            { algorithmDeadlines: { [O.es256]: epoch + ended } },
            { validationTime: epoch + 20, knowledgeTime: epoch + 40 },
          ),
        });
    return rows;
  } finally {
    f.close();
  }
}

async function historicalCase(f, change, currentRelease) {
  const selected = { ...f, signer: reissue(f.signer, f.root, change) };
  const certificates = [selected.signer.der, f.tsa.der, f.root.der, f.successor.der];
  const held = f.crl({
    thisUpdate: epoch - 4,
    nextUpdate: epoch + 35,
    entries: [{ revokedAt: epoch - 5, reason: 6 }],
  });
  const release = f.crl({
    thisUpdate: epoch + 5,
    nextUpdate: epoch + (currentRelease ? 60 : 35),
    number: 2,
  });
  const fresh = f.crl({ thisUpdate: epoch + 35, number: 3 });
  const currentMaterial = { certificates, crls: [held, release, fresh] };
  const policy = f.policy({ currentMaterial });
  const options = { additionalSigned: [signingTime] };
  const lt = rewriteCMS(
    signatureTimestamp(f, independentCMS(selected, f.content, options), (imprint) =>
      f.token(request(imprint)),
    ),
    { certificates, crls: [held, release] },
  );
  const index = independentIndex(lt);
  const archive = replaceUnsigned(
    f.token(request(independentArchiveImprint(lt, f.content, index)), {
      authority: f.successor,
      genTime: epoch + 30,
    }),
    O.index,
    [index],
  );
  const cms = replaceUnsigned(lt, O.archiveTimestamp, [archive]);
  const approval = independentApproval(selected, { cmsOptions: options }).pdf;
  const dss = independentDSS(approval, { certificates, crls: [held, release] });
  const t = independentTimestamp(f, dss).pdf;
  const pdf = independentTimestamp(f, t, {
    at: epoch + 30,
    tokenOptions: { authority: f.successor },
  }).pdf;
  return [
    reason(verifyCAdES(cms, { ...times, content: f.content, policy, minimumLevel: 'LTA' })),
    reason(await verifyPAdES(pdf, { ...times, policy, minimumLevel: 'LTA' })),
  ];
}

export async function certificateLimitResults() {
  const f = fixture();
  try {
    const rows = [];
    for (const { role, name, expected, changes } of cases(f)) {
      for (const fault of ['alone', 'revoked', 'wrong signature']) {
        const results = await checkCase(f, { role, changes }, fault);
        let wanted = expected;
        if (fault === 'wrong signature') wanted = invalid('SIGNATURE_INVALID');
        if (fault === 'revoked' && expected[0] !== 'INVALID')
          wanted =
            role === 'root' ? ['INVALID', 'AUTHORITY_REVOKED'] : invalid('CERTIFICATE_REVOKED');
        rows.push({ role, name, fault, results, wanted });
      }
    }
    for (const [name, change, expected] of [
      ['no keyUsage', KU, unsupported('CERTIFICATE_KEY_USAGE_MISSING')],
      ['present EKU', eku(false, SERVER_AUTH), unsupported('SIGNER_EKU')],
    ]) {
      for (const currentRelease of [true, false]) {
        const results = await historicalCase(f, change, currentRelease);
        rows.push({
          role: 'signer',
          name,
          fault: currentRelease ? 'historical and current release' : 'historical release only',
          results,
          wanted: currentRelease ? expected : invalid('CERTIFICATE_REVOKED'),
        });
      }
    }
    return rows;
  } finally {
    f.close();
  }
}

if (process.env.NODE_TEST_CONTEXT) {
  test('CAdES and PAdES certificate limits preserve known invalidity', async (t) => {
    for (const { role, name, fault, results, wanted } of await certificateLimitResults()) {
      await t.test(`${role}: ${name}, ${fault}`, () => {
        assert.deepEqual(results, [wanted, wanted], 'CAdES, PAdES');
      });
    }
  });

  test('an ended protection is reported for an unsupported signer certificate too', async () => {
    for (const { name, ended, results } of await endedProtectionResults())
      results.forEach(([overall, reason], index) => {
        const label = `${name}, ${ended}, ${index ? 'PAdES' : 'CAdES'}`;
        if (ended > 40)
          assert.equal(overall, name === 'selected certificate' ? 'VALID' : 'UNSUPPORTED', label);
        else
          assert.deepEqual(
            [overall, reason],
            ['INVALID', `${index ? 'PADES' : 'CADES'}_SIGNER_PROTECTION_GAP`],
            label,
          );
      });
  });
}

test('a policy without a scope does not hide what the certificates show', async () => {
  const f = fixture();
  try {
    for (const [role, expected, ...changes] of [
      ['signer', ['INDETERMINATE', 'CADES_AUTHORITY_SCOPE_REQUIRED']],
      ['signer', unsupported('CERTIFICATE_KEY_USAGE_MISSING'), KU],
      ['signer', invalid('SIGNER_EC_KEY_USAGE'), usage(0xa0)],
      ['tsa', invalid('TSA_KEY_USAGE'), usage(0xa0)],
      ['root', unsupported('ROOT_CRL_SIGN_REQUIRED'), usage(4)],
      ['root', invalid('ROOT_CONSTRAINTS'), usage(0x26)],
    ])
      assert.deepEqual(
        await checkCase(f, { role, changes }, 'alone', { scope: undefined }),
        [expected, expected],
        role + '/' + expected,
      );
  } finally {
    f.close();
  }
});
