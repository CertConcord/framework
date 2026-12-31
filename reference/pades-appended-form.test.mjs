import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { deflateSync } from 'node:zlib';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import {
  appendRevision,
  decision,
  epoch,
  fillContainer,
  fixtureState,
  hash,
  independentApproval,
  independentCMS,
  independentDSS,
  independentTimestamp,
  loadPAdES,
  O,
  padesFixture,
  plainPDF,
  signatureContainer,
} from './pades-fixtures.mjs';
import {
  appendPAdESDSS,
  inspectPAdESContainer,
  preparePAdESContainer,
} from './pades-structure.mjs';

// A reader that rebuilds the cross-reference table takes objects from the bytes of the file. A
// revision after a signature is admitted in one written form only, and without an object header or
// a file keyword in its content.
const VALID = 'VALID/PADES_VALID',
  FORM = 'UNSUPPORTED/PADES_APPEND_LEXICAL_FORM',
  HIDDEN = 'UNSUPPORTED/PADES_APPEND_HIDDEN_OBJECT';
const latin = (value) => (Buffer.isBuffer(value) ? value : Buffer.from(value, 'latin1'));
const api = await loadPAdES();
let f, signed;
before(() => {
  f = padesFixture();
  signed = independentApproval(f).pdf;
});
after(() => f.close());
const judged = async (pdf, level) => {
  const { overall, reason } = await decision(api, f, pdf, level);
  return `${overall}/${reason}`;
};

/** This certificate or CRL with one more extension that has these bytes, and with another issuer at this field. */
function extended(raw, payload, issuer) {
  const [tbs, ...rest] = c.parseDER(raw).children,
    fields = tbs.children.map((node) => node.raw),
    { tag, children } = tbs.children.at(-1),
    extension = p.extension('1.3.6.1.4.1.32473.1', c.octet(latin(payload)));
  fields[fields.length - 1] = c.der(
    tag,
    c.seq(...children[0].children.map((node) => node.raw), extension),
  );
  if (issuer) fields[issuer] = p.name('Another issuer');
  return c.seq(c.seq(...fields), ...rest.map((node) => node.raw));
}
const certificate = (payload = 'nothing') => extended(f.root.der, payload);

/** The written parts of a revision that adds a DSS with these stream bytes, in the one form. */
const PARTS = {
  start: '\n',
  generation: 0,
  header: (number) => `${number} 0 obj`,
  afterHeader: '\n',
  length: (length) => length,
  stream: 'stream\n',
  beforeEndstream: '\n',
  afterEndstream: '\n',
  beforeEndobj: '\n',
  afterEndobj: '\n',
  beforeXref: '',
  xref: 'xref\n',
  heading: (number) => `${number} 1\n`,
  row: ' \n',
  betweenSections: '',
  beforeTrailer: '',
  trailer: 'trailer\n',
  size: (size) => size,
  previous: (offset) => offset,
  id: '',
  startxref: '\nstartxref\n',
  afterOffset: '\n',
  end: '%%EOF\n',
};
function dssRevision(pdf, changes = {}, bytes = certificate(), { filter = '', catalog } = {}) {
  const part = { ...PARTS, ...changes },
    state = fixtureState(pdf),
    { size, root } = state,
    dictionary = state.objects.get(root).body;
  const objects = [
    [
      size,
      Buffer.concat([
        latin(`<< /Length ${part.length(bytes.length)}${filter} >>\n${part.stream}`),
        bytes,
        latin(`${part.beforeEndstream}endstream${part.afterEndstream}`),
      ]),
    ],
    [size + 1, latin(`<< /Certs [${size} ${part.generation} R] /CRLs [] >>${part.beforeEndobj}`)],
    [
      root,
      latin(
        (catalog ?? dictionary).replace(/>>\s*$/, `/DSS ${size + 1} 0 R >>`) + part.beforeEndobj,
      ),
    ],
  ];
  let output = Buffer.concat([pdf, latin(part.start)]);
  const rows = [];
  for (const [number, body] of objects) {
    rows.push([number, output.length]);
    output = Buffer.concat([
      output,
      latin(
        (number === size && part.generation
          ? `${number} ${part.generation} obj`
          : part.header(number)) + part.afterHeader,
      ),
      body,
      latin(`endobj${part.afterEndobj}`),
    ]);
  }
  output = Buffer.concat([output, latin(part.beforeXref)]);
  const table = rows
    .sort(([a], [b]) => a - b)
    .map(
      ([number, at]) =>
        `${part.heading(number)}${String(at).padStart(10, '0')} ${String(number === size ? part.generation : 0).padStart(5, '0')} n${part.row}`,
    )
    .join(part.betweenSections);
  return Buffer.concat([
    output,
    latin(
      `${part.xref}${table}${part.beforeTrailer}${part.trailer}<< /Size ${part.size(size + 2)} /Root ${root} 0 R ` +
        `/Prev ${part.previous(state.xref)}${part.id} >>${part.startxref}${output.length}${part.afterOffset}${part.end}`,
    ),
  ]);
}

for (const [name, changes] of [
  ['the one form', {}],
  ['CR LF after the stream keyword', { stream: 'stream\r\n' }],
  [
    'CR LF line ends',
    { afterEndobj: '\r\n', afterEndstream: '\r\n', startxref: '\r\nstartxref\r\n' },
  ],
  ['CR line ends', { afterEndobj: '\r', trailer: 'trailer\r', afterOffset: '\r', end: '%%EOF\r' }],
  ['one space after a subsection heading', { heading: (number) => `${number} 1 \n` }],
  ['empty lines between objects', { afterEndobj: '\n\n' }],
  ['an empty line before the trailer', { beforeTrailer: '\n' }],
  ['no line end after the last marker', { end: '%%EOF' }],
  ['a generation of five digits', { generation: 12345 }],
])
  test(`an appended revision with ${name} is accepted`, async () => {
    assert.equal(await judged(dssRevision(signed, changes)), VALID);
  });

const other = [
  ['an object number with a leading zero', { header: (number) => `0${number} 0 obj` }],
  ['a generation with a leading zero', { header: (number) => `${number} 00 obj` }],
  ['a generation of 20 digits', { header: (number) => `${number} ${'0'.repeat(20)} obj` }],
  ['two spaces in an object header', { header: (number) => `${number}  0 obj` }],
  ['two spaces before obj', { header: (number) => `${number} 0  obj` }],
  ['a tab in an object header', { header: (number) => `${number}\t0 obj` }],
  ['a line end in an object header', { header: (number) => `${number} 0\nobj` }],
  ['a comment in an object header', { header: (number) => `${number} 0 %x\nobj` }],
  ['a comment in an object', { beforeEndobj: '\n%x\n' }],
  ['a space after the stream keyword', { stream: 'stream \n' }],
  ['a tab after the stream keyword', { stream: 'stream\t\r\n' }],
  ['no line end before endstream', { beforeEndstream: '' }],
  ['a space after endstream', { afterEndstream: ' \n' }],
  ['a space before endobj', { beforeEndobj: ' ' }],
  ['no line end before endobj', { beforeEndobj: '' }],
  ['a space after endobj', { afterEndobj: ' \n' }],
  ['a NUL between objects', { afterEndobj: '\n\0\n' }],
  ['a comment between objects', { afterEndobj: '\n%x\n' }],
  ['a comment before the first object', { start: '\n%x\n' }],
  ['a space before the first object', { start: '\n \n' }],
  ['a space before the xref', { beforeXref: ' ' }],
  ['a comment before the xref', { beforeXref: '%x\n' }],
  ['an empty line after the xref keyword', { xref: 'xref\n\n' }],
  ['two spaces after a subsection heading', { heading: (number) => `${number} 1  \n` }],
  ['a tab after a subsection heading', { heading: (number) => `${number} 1\t\n` }],
  ['a leading zero in a subsection heading', { heading: (number) => `0${number} 1\n` }],
  ['a leading zero in a subsection count', { heading: (number) => `${number} 01\n` }],
  ['an empty line between subsections', { betweenSections: '\n' }],
  ['a form feed between subsections', { betweenSections: '\f' }],
  ['a space before a subsection heading', { heading: (number) => ` ${number} 1\n` }],
  ['a sign in a stream length', { length: (length) => `+${length}` }],
  ['a leading zero in a stream length', { length: (length) => `0${length}` }],
  ['a decimal point in a stream length', { length: (length) => `${length}.` }],
  ['a decimal in a stream length', { length: (length) => `${length}.0` }],
  ['a sign in the size', { size: (size) => `+${size}` }],
  ['a leading zero in the size', { size: (size) => `0${size}` }],
  ['a sign in the previous offset', { previous: (offset) => `+${offset}` }],
  ['a leading zero in the previous offset', { previous: (offset) => `0${offset}` }],
  ['a space before the trailer', { beforeTrailer: ' ' }],
  ['a tab before the trailer', { beforeTrailer: '\t' }],
  ['a NUL before the trailer', { beforeTrailer: '\0' }],
  ['a form feed before the trailer', { beforeTrailer: '\f' }],
  ['a space after the trailer keyword', { trailer: 'trailer \n' }],
  ['no line end after the trailer keyword', { trailer: 'trailer' }],
  ['a comment after the trailer keyword', { trailer: 'trailer\n%x\n' }],
  ['a space after the trailer dictionary', { startxref: ' \nstartxref\n' }],
  ['a space after startxref', { startxref: '\nstartxref \n' }],
  ['a leading zero in the xref offset', { startxref: '\nstartxref\n0' }],
  ['an empty line after startxref', { startxref: '\nstartxref\n\n' }],
  ['an empty line after the xref offset', { afterOffset: '\n\n' }],
  ['a space after the xref offset', { afterOffset: ' \n' }],
  ['an empty line after the last marker', { end: '%%EOF\n\n' }],
  ['a space after the last marker', { end: '%%EOF ' }],
];
for (const [name, changes] of other)
  test(`an appended revision with ${name} is not supported`, async () => {
    assert.equal(await judged(dssRevision(signed, changes)), FORM);
  });

test('a decimal point in the size or the previous offset is still INVALID', async () => {
  for (const [changes, code] of [
    [{ size: (size) => `${size}.` }, 'PADES_TRAILER_SIZE'],
    [{ previous: (offset) => `${offset}.0` }, 'PADES_PREV'],
  ])
    assert.equal(await judged(dssRevision(signed, changes)), `INVALID/${code}`);
});

test('each byte between a digit and obj in the content of an appended revision', async () => {
  // Digits, the control characters, the three spaces, the signs and the point.
  const refused = new Set([...Array(33).keys(), ...latin('0123456789+-.'), 0x7f, 0x85, 0xa0]);
  for (let byte = 0; byte < 256; byte++) {
    const { overall, reason } = inspectPAdESContainer(
      dssRevision(signed, {}, certificate(latin(`5${String.fromCharCode(byte)}obj`))),
    ).modificationPolicy;
    assert.equal(
      `${overall}/${reason}`,
      refused.has(byte) ? HIDDEN : 'VALID/PADES_PRESERVATION_APPEND',
      `byte ${byte}`,
    );
  }
});

// Each content differs from the accepted one next to it in one place.
for (const [name, payload, accepted] of [
  ['a header', '5 0 obj', '5 0 obk'],
  ['a header without a space before obj', '5 0obj', '5 0abj'],
  ['a header with several spaces', '5 \t 0 \r\n obj', '5 \t 0 \r\n x obj'],
  ['a header with a vertical tab', '5\v0\vobj', '5\v0\v_obj'],
  ['a header with a signed generation', '5 +0 obj', '5 +0 _ obj'],
  ['a header with a point after the generation', '5 0. obj', '5 0, obj'],
  ['a digit, signs, points and spaces before obj', '5 - +. obj', '5 - +: obj'],
  ['a header with leading zeros', '005 000 obj', '005 000 abj'],
  ['a header with a comment before the generation', '5%x\n0 obj', '5%x\n0 abj'],
  ['a header with two comments before the generation', '5%x\r%y\n0 obj', '5%x\r%y\n0 abj'],
  ['a header with a comment before obj', '5 0 %x\r%y\nobj', '5 0 %x\r%y obj'],
  ['a header with a comment after the generation', '5 0%x\nobj', '5 0%x\n_\nobj'],
  ['a header in a comment', '5%x 0 obj', '5%x _ obj'],
  // The line before ends a comment that starts in the random bytes of the certificate.
  ['a header after a digit in a comment', '\n_%5\nobj', '\n_%x\nobj'],
  ['a header after another number', '7 5 0 obj', '7 5 0 _ obj'],
  ['a header in a longer word', 'x5 0 object', 'x5 0 ob ject'],
  ['endobj', 'endobj', 'end obj'],
  ['endstream', 'endstream', 'endstrea'],
  ['trailer', 'trailer', 'trailor'],
  ['xref', 'xref', 'xre'],
  ['startxref', 'startxref', 'startXref'],
  ['the name /xref', '<< /xref 1 >>', '<< /xreg 1 >>'],
  // Some readers take #xx in a keyword for the byte with that value, as in a name.
  ['a header with an escaped o', '5 0 #6fbj', '5 0 #6ebj'],
  ['a header with an escaped o in capitals', '5 0 #6Fbj', '5 0 #6Ebj'],
  ['a header with an o behind its number sign', '5 0 #6fbj', '5 0 x6fbj'],
  ['a header with an escaped b', '5 0 o#62j', '5 0 o#61j'],
  ['a header with an escaped j', '5 0 ob#6a', '5 0 ob#6b'],
  ['a header with an escaped j in capitals', '5 0 ob#6A', '5 0 ob#6B'],
  ['a header with obj escaped', '5 0 #6f#62#6A', '5 0 #6f_#62#6A'],
  ['a header with an escaped o after the generation', '5 0#6fbj', '5 _#6fbj'],
  ['a header with a comment before an escaped o', '5 0 %x\n#6fbj', '5 0 %x #6fbj'],
  ['a header after an escaped digit', '#62obj', '#6cobj'],
  ['a header after a number sign', '5 #6obj', '5 #_obj'],
  ['an escaped endobj', '#65ndobj', '#66ndobj'],
  ['an endobj with an escaped last letter', 'endob#6A', 'endob#6B'],
  ['an escaped endstream', 'end#73#74ream', 'end#73#73ream'],
  ['an escaped trailer', 'tr#61i#6Cer', 'tr#61i#6Der'],
  ['an escaped xref', '#78ref', '#79ref'],
  ['a trailer with one more number sign', '#74#72#61#69#6c#65#72', '#74#72#61#69##6c#65#72'],
])
  test(`${name} in the content of an appended revision is not supported`, async () => {
    assert.equal(await judged(dssRevision(signed, {}, certificate(accepted))), VALID);
    assert.equal(await judged(dssRevision(signed, {}, certificate(payload))), HIDDEN);
  });

const HEADER = '5 0 obj',
  OTHER = '5 0 obk';
for (const [name, build] of [
  ['a certificate', (text) => dssRevision(signed, {}, certificate(text))],
  ['a CRL', (text) => independentDSS(signed, { crls: [extended(f.material().crls[0], text, 2)] })],
  [
    'a later document timestamp',
    (text) => independentTimestamp(f, signed, { extra: `/Reason (${text})` }).pdf,
  ],
  ['the name of a new field', (text) => independentTimestamp(f, signed, { fieldName: text }).pdf],
  ['the trailer ID', (text) => dssRevision(signed, { id: ` /ID [(a) (${text})]` })],
  [
    'the bytes of a compressed stream',
    (text) =>
      dssRevision(signed, {}, deflateSync(certificate(text), { level: 0 }), {
        filter: ' /Filter /FlateDecode',
      }),
  ],
])
  test(`an object header in ${name} is not supported`, async () => {
    assert.equal(await judged(build(OTHER)), VALID);
    assert.equal(await judged(build(HEADER)), HIDDEN);
  });

test('a number sign in an ordinary name of the content is accepted', async () => {
  for (const text of ['/A#20B', '<< /A#20B 5 /C#2FD 0 >>', '/Obj#65ct 5', '5 0 /#6fbject#20B'])
    assert.equal(await judged(dssRevision(signed, {}, certificate(text))), VALID, text);
});

// Some readers look into the data of a stream when they cannot read its dictionary. An appended
// stream therefore has no key besides Length and Filter, and a null DecodeParms. Do not loosen this.
test('an appended stream has no other key in its dictionary', async () => {
  for (const [filter, expected] of [
    ['', VALID],
    [' /DecodeParms null', VALID],
    [' /A 1', 'UNSUPPORTED/PADES_DSS_STREAM_EXTENSION_UNSUPPORTED'],
    [' /A null', 'UNSUPPORTED/PADES_DSS_STREAM_EXTENSION_UNSUPPORTED'],
    [' /A 7 0 R', 'UNSUPPORTED/PADES_DSS_STREAM_EXTENSION_UNSUPPORTED'],
    [' /A 7.0 0 R', 'UNSUPPORTED/PADES_DSS_STREAM_EXTENSION_UNSUPPORTED'],
    [' /DecodeParms 7.0 0 R', 'INVALID/PADES_DSS_DECODE_PARAMETERS'],
    [' /Filter 7.0 0 R', 'UNSUPPORTED/PADES_DSS_FILTER_UNSUPPORTED'],
  ])
    assert.equal(
      await judged(dssRevision(signed, {}, certificate(), { filter })),
      expected,
      filter,
    );
});

test('the content of a compressed stream is looked at in its compressed bytes', async () => {
  const bytes = deflateSync(certificate(`${HEADER} `.repeat(8)));
  assert(!bytes.includes('obj'));
  assert.equal(
    await judged(dssRevision(signed, {}, bytes, { filter: ' /Filter /FlateDecode' })),
    VALID,
  );
});

// The content of an object that the xref does not name, behind the ends of the stream and its object.
const unnamed = (word) => `\nendstream\nendobj\n9999 0 ${word}\n<< /Unused true >>\nendobj\n`,
  twenty = (number) =>
    `${number} ${number === fixtureState(signed).size + 1 ? '0'.repeat(20) : 0} obj`;
for (const [name, changes, expected] of [
  ['the one form', {}, HIDDEN],
  ['a space after the stream keyword', { stream: 'stream \n' }, FORM],
  ['an empty line between subsections', { betweenSections: '\n' }, FORM],
  ['both', { betweenSections: '\n', stream: 'stream \n' }, FORM],
  ['two spaces after a heading', { heading: (n) => `${n} 1  \n` }, FORM],
  ['a generation of 20 digits', { header: twenty }, FORM],
])
  test(`another object in an appended certificate is not supported with ${name}`, async () => {
    const appended = dssRevision(signed, changes, certificate(unnamed('obj')));
    assert.equal(await judged(appended), expected);
    // A later timestamp over the whole file does not change this.
    assert.equal(await judged(independentTimestamp(f, appended).pdf, 'T'), expected);
  });

test('a document timestamp after an accepted append is accepted', async () => {
  assert.equal(await judged(independentTimestamp(f, dssRevision(signed)).pdf, 'T'), VALID);
});

test('what an append shows to be INVALID is reported first', async () => {
  const changed = fixtureState(signed)
      .objects.get(fixtureState(signed).root)
      .body.replace(/>>\s*$/, '/PageMode /UseNone >>'),
    CHANGED = 'INVALID/PADES_CATALOG_CHANGED';
  const spaced = { stream: 'stream \n' },
    hiding = certificate(HEADER);
  assert.equal(await judged(dssRevision(signed, {}, certificate(), { catalog: changed })), CHANGED);
  assert.equal(await judged(dssRevision(signed, spaced, hiding, { catalog: changed })), CHANGED);
  // In an earlier or a later revision than the one that is not supported.
  const invalid = dssRevision(signed, {}, certificate(), { catalog: changed }),
    unsupported = dssRevision(signed, spaced),
    again = (pdf, options) => {
      const state = fixtureState(pdf);
      return appendRevision(
        pdf,
        [{ number: state.root, body: state.objects.get(state.root).body }],
        options,
      );
    };
  assert.equal(await judged(again(invalid)), CHANGED);
  assert.equal(await judged(again(invalid, { xrefPrefix: ' ' })), CHANGED);
  assert.equal(await judged(again(unsupported)), FORM);
  const { root, objects } = fixtureState(unsupported);
  assert.equal(
    await judged(
      appendRevision(unsupported, [
        { number: root, body: objects.get(root).body.replace(/>>\s*$/, '/PageMode /UseNone >>') },
      ]),
    ),
    CHANGED,
  );
});

test('the later of two faults with the same outcome is reported', async () => {
  const form = dssRevision(signed, { stream: 'stream \n' }),
    hiding = dssRevision(signed, {}, certificate(HEADER)),
    again = (pdf, options) => {
      const { root, objects } = fixtureState(pdf);
      return appendRevision(pdf, [{ number: root, body: objects.get(root).body }], options);
    };
  assert.equal(await judged(again(form, { trailer: `/ID [(a) (${HEADER})]` })), HIDDEN);
  assert.equal(await judged(again(hiding, { xrefPrefix: ' ' })), FORM);
});

test('startxref has a line of its own', async () => {
  const again = (pdf) => {
      const { root, objects } = fixtureState(pdf);
      return appendRevision(pdf, [{ number: root, body: objects.get(root).body }]);
    },
    joined = dssRevision(signed, { startxref: 'startxref\n' });
  assert.equal(await judged(again(dssRevision(signed))), VALID);
  assert.equal(await judged(again(joined)), FORM);
  assert.equal(await judged(joined), 'INVALID/PADES_TRAILER');
});

test('a revision starts on a line of its own', async () => {
  for (const [end, expected] of [
    ['%%EOF\n', VALID],
    ['%%EOF', FORM],
  ]) {
    const before = dssRevision(signed, { end }),
      { root, objects, size, xref } = fixtureState(before),
      object = latin(`${root} 0 obj\n${objects.get(root).body.trim()}\nendobj\n`),
      table = `xref\n${root} 1\n${String(before.length).padStart(10, '0')} 00000 n \n`,
      trailer = `trailer\n<< /Size ${size} /Root ${root} 0 R /Prev ${xref} >>\n`,
      last = `startxref\n${before.length + object.length}\n%%EOF\n`;
    assert.equal(
      await judged(Buffer.concat([before, object, latin(table + trailer + last)])),
      expected,
    );
  }
});

test("a file keyword after the revision's own is not supported", async () => {
  assert.equal(await judged(dssRevision(signed, { id: ' /ID [(a) (trailor)]' })), VALID);
  assert.equal(await judged(dssRevision(signed, { id: ' /ID [(a) (trailer)]' })), HIDDEN);
});

test('a signed revision may have another form', async () => {
  const { pdf } = independentApproval(f, {
    xrefPrefix: ' ',
    extra: `/Reason (${HEADER})`,
  });
  assert.equal(await judged(pdf), VALID);
  assert.equal(await judged(independentTimestamp(f, pdf).pdf, 'T'), VALID);
});

for (const [name, tail, expected] of [
  ['nothing', '', VALID],
  ['an empty line', '\n', FORM],
  ['a space', ' ', FORM],
  ['a comment', '%x\n', FORM],
  ['an object header in a comment', `%${HEADER}\n`, FORM],
])
  test(`${name} after the marker of a revision that a timestamp covers`, async () => {
    // The byte range of the timestamp includes these bytes, and another revision follows.
    const prepared = signatureContainer(signed, {
        kind: 'TIMESTAMP',
        transformByteRange: ([start, first, second, length]) => [
          start,
          first,
          second,
          length + tail.length,
        ],
      }),
      content = Buffer.concat([prepared.content, latin(tail)]),
      token = f.token(
        { hashOID: O.sha256, imprint: hash(content, O.sha256), policy: O.policy, nonce: 701n },
        { genTime: epoch + 20 },
      ),
      output = Buffer.concat([prepared.output, latin(tail)]);
    assert.equal(
      await judged(dssRevision(fillContainer({ ...prepared, output }, token)), 'T'),
      expected,
    );
  });

test('a file that is not supported is not augmented', async () => {
  for (const [pdf, code] of [
    [dssRevision(signed, { stream: 'stream \n' }), 'PADES_APPEND_LEXICAL_FORM'],
    [dssRevision(signed, {}, certificate(HEADER)), 'PADES_APPEND_HIDDEN_OBJECT'],
  ])
    await assert.rejects(
      f.augment(api, pdf, 'T'),
      (error) => error.overall === 'UNSUPPORTED' && error.code === code,
    );
});

test('the writer does not append such material', async () => {
  assert.equal(await judged(appendPAdESDSS(signed, { certificates: [certificate(OTHER)] })), VALID);
  assert.throws(
    () => appendPAdESDSS(signed, { certificates: [certificate(HEADER)] }),
    (error) => error.overall === 'UNSUPPORTED' && error.code === 'PADES_APPEND_HIDDEN_OBJECT',
  );
});

test('a timestamp is not requested for a file that the writer would not accept', async () => {
  const prepare = (fieldName) =>
    api.preparePAdESAugmentation(signed, {
      targetLevel: 'T',
      timestampRequestOptions: { policy: O.policy, nonce: 9n },
      signatureBytes: 8192,
      fieldName,
    });
  assert(Buffer.isBuffer((await prepare('Truck-trailor')).requestDER));
  const refused = (error) =>
    error.overall === 'UNSUPPORTED' && error.code === 'PADES_APPEND_HIDDEN_OBJECT';
  await assert.rejects(prepare('Truck-trailer'), refused);
  assert.throws(
    () => preparePAdESContainer(signed, { kind: 'TIMESTAMP', fieldName: 'endobj' }),
    refused,
  );
  // The first signature is not an append after one.
  preparePAdESContainer(plainPDF(), {
    kind: 'SIGNATURE',
    signingTime: epoch,
    fieldName: 'Truck-trailer',
  });
});

/** This file with the high bit of the first byte of the last such word. */
function withHighBit(pdf, word) {
  const changed = Buffer.from(pdf);
  changed[changed.lastIndexOf(word)] |= 0x80;
  return changed;
}
/** An append of nothing but a table with these sections. */
function tableOnly(pdf, sections = '') {
  const { root, size, xref } = fixtureState(pdf);
  return Buffer.concat([
    pdf,
    latin(
      `\nxref\n${sections}trailer\n<< /Size ${size} /Root ${root} 0 R /Prev ${xref} >>\nstartxref\n${pdf.length + 1}\n%%EOF\n`,
    ),
  ]);
}
/** A signed file whose signature covers these bytes after the last marker. */
function signedWithEnd(end) {
  const prepared = signatureContainer(plainPDF(), {
      transformByteRange: ([zero, first, second, length]) => [
        zero,
        first,
        second,
        length - 1 + end.length,
      ],
    }),
    ending = (bytes) => Buffer.concat([bytes.subarray(0, -1), latin(end)]),
    cms = independentCMS(f, ending(prepared.content));
  return fillContainer({ ...prepared, output: ending(prepared.output) }, cms);
}
test('an append without an xref entry is not supported', async () => {
  const free = '0 1\n0000000000 65535 f \n';
  assert.equal(await judged(tableOnly(signed)), FORM);
  assert.equal(await judged(tableOnly(signed, free)), VALID);
  // Also after a signed revision with an object header in its data, which is the signer's own.
  const { pdf } = independentApproval(f, {
    extra: '/Reason (9999 0 obj << /Unused true >> endobj)',
  });
  assert.equal(await judged(pdf), VALID);
  assert.equal(await judged(dssRevision(pdf)), VALID);
  assert.equal(await judged(tableOnly(pdf)), FORM);
});

test('a keyword is compared in all bits', async () => {
  const pdf = dssRevision(signed);
  assert.equal(await judged(pdf), VALID);
  assert.equal(await judged(withHighBit(pdf, 'endstream')), 'INVALID/PADES_STREAM_LENGTH');
  // Also in the signed revision.
  for (const [word, code] of [
    ['endstream', 'PADES_STREAM_LENGTH'],
    ['stream\nBT', 'PADES_ENDOBJ'],
    ['obj\n<< /Length', 'PADES_XREF_OBJECT_HEADER'],
  ]) {
    const changed = withHighBit(plainPDF(), word);
    assert.equal(
      await judged(independentApproval(f, { pdf: changed }).pdf),
      `INVALID/${code}`,
      word,
    );
  }
});

test('the data of an appended stream can end with a line end', async () => {
  const bytes = certificate();
  bytes[bytes.length - 1] = 10;
  assert.equal(await judged(dssRevision(signed, {}, bytes)), VALID);
  assert.equal(await judged(dssRevision(signed, { beforeEndstream: '' }, bytes)), FORM);
});

test('a stream in an object or in the trailer of an append is not supported', async () => {
  const stamped = (value) =>
    judged(independentTimestamp(f, signed, { extra: `/Prop_Build << /Length 0 >>${value}` }).pdf);
  assert.equal(await stamped(''), VALID);
  assert.equal(await stamped('\nstream\n\nendstream'), FORM);
  const id = (value) => judged(dssRevision(signed, { id: ` /ID [(a) << /Length 0 >>${value}]` }));
  assert.equal(await id(''), VALID);
  assert.equal(await id('\nstream\n\nendstream'), FORM);
});

test('a percent sign in a string of the trailer is not a comment', async () => {
  const base = plainPDF().toString('latin1').replace('trailer\n<<', '$& /ID [(a%b) (c%d)]'),
    prepared = preparePAdESContainer(latin(base), {
      kind: 'SIGNATURE',
      signingTime: epoch + 10,
      signatureBytes: 8192,
    }),
    pdf = fillContainer(prepared, independentCMS(f, prepared.content));
  assert.equal(pdf.toString('latin1').split('(a%b)').length, 3);
  assert.equal(await judged(pdf), VALID);
  assert.equal(await judged(appendPAdESDSS(pdf, { certificates: [certificate()] })), VALID);
  assert.equal(await judged(dssRevision(signed, { id: ' /ID [(a%b) (c)]' })), VALID);
  assert.equal(await judged(dssRevision(signed, { id: ' /ID [(a) %b\n(c)]' })), FORM);
  for (const [change, expected] of [
    [{ startxref: '\n%x\nstartxref\n' }, FORM],
    [{ startxref: '\nstartxref\n%x\n' }, 'INVALID/PADES_TRAILER'],
    [{ afterOffset: '\n%x\n' }, 'INVALID/PADES_TRAILER'],
  ])
    assert.equal(await judged(dssRevision(signed, change)), expected);
});

test('a file that is not supported is refused before a timestamp is prepared', () => {
  const prepare = (pdf, fieldName) =>
      preparePAdESContainer(pdf, { kind: 'TIMESTAMP', signatureBytes: 8192, fieldName }),
    other = dssRevision(signed, { stream: 'stream \n' }),
    code = (expected) => (error) => error.code === expected;
  // The name exists already, which is looked at after the file.
  assert.throws(() => prepare(other, 'Approval'), code('PADES_APPEND_LEXICAL_FORM'));
  assert.throws(() => prepare(dssRevision(signed), 'Approval'), code('PADES_DUPLICATE_FIELD_NAME'));
  prepare(dssRevision(signed), 'Another');
});

test('the writer reports the worst fault of a file', () => {
  // A document timestamp without an approval is INVALID.
  const stamped = independentTimestamp(f, plainPDF()).pdf,
    other = dssRevision(stamped, { stream: 'stream \n' }),
    { modificationPolicy, diagnostics } = inspectPAdESContainer(other);
  assert.equal(`${modificationPolicy.overall}/${modificationPolicy.reason}`, FORM);
  assert(diagnostics.some(({ overall }) => overall === 'INVALID'));
  for (const write of [
    () => appendPAdESDSS(other, { certificates: [certificate()] }),
    () => preparePAdESContainer(other, { kind: 'TIMESTAMP' }),
  ])
    assert.throws(
      write,
      (error) => error.overall === 'INVALID' && error.code === 'PADES_TIMESTAMP_WITHOUT_APPROVAL',
    );
});

// The signature covers the bytes after its own marker, and they are not part of the append.
for (const [name, end, start, expected] of [
  ['a line end', '\n', '', VALID],
  ['a space and a line end', ' \n', '\n', VALID],
  ['a space and a line end, and no empty line', ' \n', '', VALID],
  ['a space', ' ', '', FORM],
  ['a space, with a line end in the append', ' ', '\n', VALID],
])
  test(`an append after a signature that covers ${name}`, async () => {
    const pdf = signedWithEnd(end);
    assert.equal(await judged(pdf), VALID);
    assert.equal(await judged(dssRevision(pdf, { start })), expected);
  });
