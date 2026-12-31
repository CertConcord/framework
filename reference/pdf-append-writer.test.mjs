import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import test from 'node:test';
import vm from 'node:vm';
import threads from 'node:worker_threads';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as pdf from './pdf.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { verifyPAdES } from './pades.mjs';
import { appendPAdESDSS, inspectPAdESContainer, preparePAdESContainer } from './pades-io.mjs';
import {
  O,
  epoch,
  fillContainer,
  independentApproval,
  padesFixture,
  plainPDF,
} from './pades-fixtures.mjs';

const f = padesFixture();
const kindOf = (error) => ({ overall: error.overall, code: error.code });
const material = { certificates: [f.signer.der, f.root.der], crls: f.material().crls };
const appended = {
  DSS: (input) => appendPAdESDSS(input, material),
  timestamp: async (input) => {
    const prepared = await preparePAdESContainer(input, {
      kind: 'TIMESTAMP',
      signatureBytes: 8192,
    });
    const imprint = createHash('sha256').update(prepared.content).digest();
    const token = f.token(
      { hashOID: O.sha256, imprint, policy: O.policy, nonce: 701n },
      { genTime: epoch + 20 },
    );
    return fillContainer(prepared, token);
  },
};
const withID = (input, id) => {
  const text = input.toString('latin1');
  return Buffer.from(text.replace(/( \/Root 1 0 R)( >>\nstartxref)/, `$1 /ID [${id}]$2`), 'latin1');
};
const identifiers = (output) =>
  [
    ...output
      .toString('latin1')
      .matchAll(/\/ID \[\s*(\([^)]*\)|<[^>]*>)\s*(\([^)]*\)|<[^>]*>)\s*\]/g),
  ].map(([, first, second]) => [first, second]);

test('a parser that cannot start says nothing about the document', async () => {
  const signed = independentApproval(f).pdf;
  const parameters = { validationTime: epoch + 40, knowledgeTime: epoch + 40, policy: f.policy() };
  const { Worker } = threads;
  threads.Worker = class {
    constructor() {
      throw Object.assign(new Error('no thread'), { code: 'ERR_WORKER_INIT_FAILED' });
    }
  };
  syncBuiltinESMExports();
  try {
    await assert.rejects(inspectPAdESContainer(signed), (error) => {
      assert.deepEqual(kindOf(error), {
        overall: 'INDETERMINATE',
        code: 'PADES_WORKER_UNAVAILABLE',
      });
      assert.equal(verificationOutcome(error).overall, 'INDETERMINATE');
      return true;
    });
    const { overall, reason } = await verifyPAdES(signed, parameters);
    assert.deepEqual([overall, reason], ['INDETERMINATE', 'PADES_WORKER_UNAVAILABLE']);
    for (const work of [() => pdf.preparePDF(plainPDF()), () => pdf.examplePDF()])
      await assert.rejects(work, { overall: 'INDETERMINATE', code: 'PDF_WORKER_UNAVAILABLE' });
  } finally {
    threads.Worker = Worker;
    syncBuiltinESMExports();
  }
  assert.equal((await inspectPAdESContainer(signed)).signatures.length, 1);
  // An option that no thread can receive is a mistake of the caller.
  await assert.rejects(
    preparePAdESContainer(plainPDF(), { kind: 'TIMESTAMP', fieldName: Symbol('field') }),
    { overall: 'INVALID', code: 'PADES_WORKER_OPTIONS' },
  );
  await assert.rejects(pdf.preparePDF(plainPDF(), { fieldName: Symbol('field') }), {
    name: 'DataCloneError',
  });
  const failing = {
    get fieldName() {
      throw new TypeError('synthetic option');
    },
  };
  await assert.rejects(pdf.preparePDF(plainPDF(), failing), { message: 'synthetic option' });
});

const vectors = JSON.parse(
  readFileSync(new URL('./vectors/pades-page-indirect-null-admission.json', import.meta.url)),
);
for (const { id, positive } of vectors.signedPDF)
  for (const [name, append] of Object.entries(appended))
    test(`a ${name} revision follows an admitted null entry: ${id}`, async () => {
      const input = Buffer.from(positive.pdf.base64, 'base64');
      await accepted(input, await append(input));
    });

async function accepted(input, output) {
  assert.ok(output.subarray(0, input.length).equals(input));
  assert.equal((await inspectPAdESContainer(output)).modificationPolicy.overall, 'VALID');
}

for (const [name, append] of Object.entries(appended))
  test(`a ${name} revision defines no object that an earlier one names`, async () => {
    // The page names the next free number. An absent object is null.
    const before = independentApproval(f).pdf.toString('latin1');
    const free = Number([...before.matchAll(/\/Size (\d+)/g)].at(-1)[1]);
    const input = independentApproval(f, {
      pdf: pageWith(' /Contents 5 0 R', ` /Rotate ${free} 0 R`),
    }).pdf;
    const output = await append(input);
    const added = output.subarray(input.length).toString('latin1');
    assert.ok(!new RegExp(`(?:^|\\n)${free} 0 obj`).test(added));
    assert.ok(new RegExp(`(?:^|\\n)${free + 1} 0 obj`).test(added));
  });

test('a later revision cannot define an object that the signed one names without a definition', async () => {
  const before = independentApproval(f).pdf.toString('latin1');
  const free = Number([...before.matchAll(/\/Size (\d+)/g)].at(-1)[1]);
  const reference = `${free} 0 R`;
  const [named, plain] = [reference, 'null'.padEnd(reference.length)].map(
    (value) =>
      independentApproval(f, { pdf: pageWith(' /Font <<', ` /XObject << /Unused ${value} >>`) })
        .pdf,
  );
  assert.equal(named.length, plain.length);
  // The writer takes the number for its DSS, because the plain page does not name it.
  const revised = await appended.DSS(plain),
    revision = revised.subarray(plain.length);
  assert.match(revision.toString('latin1'), new RegExp(`(?:^|\\n)${free} 0 obj`));
  const policy = async (input) => {
    const { overall, reason } = (await inspectPAdESContainer(input)).modificationPolicy;
    return [overall, reason];
  };
  assert.equal((await policy(revised))[0], 'VALID');
  assert.equal((await policy(await appended.DSS(named)))[0], 'VALID');
  assert.deepEqual(await policy(Buffer.concat([named, revision])), [
    'INVALID',
    'PADES_DANGLING_REFERENCE',
  ]);
});

test('a revision takes no number that the document names when several follow each other', async () => {
  const before = independentApproval(f).pdf.toString('latin1');
  const free = Number([...before.matchAll(/\/Size (\d+)/g)].at(-1)[1]);
  const input = independentApproval(f, {
    pdf: pageWith(' /Font <<', ` /XObject << /A ${free} 0 R /B ${free + 1} 0 R >>`),
  }).pdf;
  for (const append of Object.values(appended)) {
    const output = await append(input);
    await accepted(input, output);
    const added = output.subarray(input.length).toString('latin1');
    const defined = [...added.matchAll(/(?:^|\n)(\d+) 0 obj/g)].map(([, id]) => Number(id));
    assert.ok(!defined.includes(free) && !defined.includes(free + 1));
    assert.ok(defined.includes(free + 2));
    for (const id of [free, free + 1])
      assert.match(added, new RegExp(`\\n${id} 1\\n0000000000 65535 f `));
  }
});

function pageWith(place, entry) {
  const text = plainPDF().toString('latin1');
  const at = text.indexOf(place);
  assert.ok(at > 0);
  const changed = text.slice(0, at) + entry + text.slice(at);
  // Every later offset moves by the length of the entry.
  const shifted = changed.replace(/(\d{10})( 00000 n )/g, (match, offset, rest) =>
    Number(offset) > at ? String(Number(offset) + entry.length).padStart(10, '0') + rest : match,
  );
  return Buffer.from(
    shifted.replace(
      /startxref\n(\d+)/,
      (match, offset) => `startxref\n${Number(offset) + entry.length}`,
    ),
    'latin1',
  );
}

for (const [name, byte] of [
  ['CR', 13],
  ['LF', 10],
])
  for (const [kind, append] of Object.entries(appended))
    test(`a ${kind} revision follows a signed revision that ends with ${name}`, async () => {
      const { pdf: signed } = independentApproval(f, {
        transformByteRange(range, output) {
          output[output.length - 1] = byte;
          return range;
        },
      });
      assert.equal(signed.at(-1), byte);
      const before = await inspectPAdESContainer(signed);
      const output = await append(signed);
      await accepted(signed, output);
      if (kind === 'DSS') {
        const after = await inspectPAdESContainer(output);
        assert.equal(after.revisions.at(-2).length, before.revisions.at(-1).length);
      }
    });

for (const [name, first, second] of [
  ['equal hexadecimal', '<00112233445566778899AABBCCDDEEFF>', '<00112233445566778899AABBCCDDEEFF>'],
  ['different literal', '(\xc5bcdefghijklmnop)', '(\xe9bcdefghijklmnop)'],
])
  test(`both writers keep the first and change the second of two ${name} identifiers`, async () => {
    const input = withID(plainPDF(), `${first} ${second}`);
    assert.deepEqual(identifiers(input), [[first, second]]);
    const legacy = (await pdf.preparePDF(input)).content;
    const strict = await preparePAdESContainer(input, {
      kind: 'SIGNATURE',
      signingTime: epoch + 10,
    });
    for (const output of [legacy, strict.output]) {
      const [, [kept, latest], ...rest] = identifiers(output);
      assert.equal(rest.length, 0);
      assert.equal(kept, first);
      assert.match(latest, /^<[0-9a-f]{32}>$/);
      assert.notEqual(latest.toLowerCase(), second.toLowerCase());
    }
  });

test('an identifier array of another length stays as it is', async () => {
  const one = '[ <00112233445566778899aabbccddeeff> ]';
  const input = withID(plainPDF(), one.slice(1, -1));
  const strict = await preparePAdESContainer(input, { kind: 'SIGNATURE', signingTime: epoch + 10 });
  for (const output of [strict.output, (await pdf.preparePDF(input)).content]) {
    const added = output.subarray(input.length).toString('latin1');
    assert.deepEqual(
      [...added.matchAll(/\/ID (\[[^\]]*\])/g)].map(([, id]) =>
        id.replaceAll(' ', '').toLowerCase(),
      ),
      [one.replaceAll(' ', '')],
    );
  }
});

test('no identifier is added to a document without one', async () => {
  const strict = await preparePAdESContainer(plainPDF(), {
    kind: 'SIGNATURE',
    signingTime: epoch + 10,
  });
  assert.deepEqual(identifiers(strict.output), []);
  assert.deepEqual(identifiers((await pdf.preparePDF(plainPDF())).content), []);
});

test('a signature that is given as plain bytes is written like a Buffer', async () => {
  const root = c.generate('ml-dsa-87'),
    key = c.generate('ml-dsa-65');
  const certificate = p.issueCertificate(
    {
      publicKey: key.publicKey,
      issuer: p.name('Test issuer'),
      subject: p.name('Test signer'),
      serial: 3,
    },
    root.privateKey,
  );
  const prepared = await pdf.preparePDF(await pdf.examplePDF());
  const cms = p.signCMS({ content: prepared.content, certificate, detached: true }, key.privateKey);
  const signed = prepared.finish(new Uint8Array(cms));
  assert.ok(signed.equals(prepared.finish(cms)));
  const foreign = vm.runInNewContext('Uint8Array.from(bytes)', { bytes: [...cms] });
  assert.ok(!(foreign instanceof Uint8Array));
  assert.ok(signed.equals(prepared.finish(foreign)));
  const verified = await pdf.verifyPDF(signed, { issuerKey: root.publicKey });
  assert.equal(verified.signatures.length, 1);
});
