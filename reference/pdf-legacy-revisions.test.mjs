import test from 'node:test';
import assert from 'node:assert/strict';
import { PDFDocument, PDFName, StandardFonts } from 'pdf-lib';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as pdf from './pdf.mjs';
import { inspectPAdESContainer } from './pades-structure.mjs';

// The legacy container adapter follows pdf-lib's object scan, not the cross-reference table.
// It reports later revisions as NOT_EVALUATED; only the strict PAdES adapter classifies them.
async function signedDocument(pages) {
  const d = await PDFDocument.create(), font = await d.embedFont(StandardFonts.Helvetica);
  for (const line of pages) d.addPage([595, 842]).drawText(line, { x: 50, y: 760, size: 16, font });
  const original = Buffer.from(await d.save({ useObjectStreams: false }));
  const root = c.generate('ml-dsa-87'), key = c.generate();
  const signer = p.issueCertificate({ publicKey: key.publicKey, issuer: p.name('Synthetic root'),
    subject: p.name('Synthetic signer'), serial: 2 }, root.privateKey);
  const prepared = await pdf.preparePDF(original);
  return { signed: prepared.finish(p.signCMS({ content: prepared.content, certificate: signer, detached: true },
    key.privateKey)), root };
}
const lastXref = (raw) => Number(/startxref\s+(\d+)\s+%%EOF\s*$/.exec(raw.toString('latin1'))[1]);
function trailerOf(raw) {
  const text = raw.toString('latin1'), at = lastXref(raw);
  return { at, text: text.slice(at), size: Number(/\/Size (\d+)/.exec(text.slice(at))[1]),
    root: /\/Root (\d+ \d+ R)/.exec(text.slice(at))[1] };
}
function strictAdmits(raw) {
  try {
    return inspectPAdESContainer(raw).modificationPolicy;
  } catch (error) {
    return 'REJECTED:' + (error.code ?? error.message);
  }
}

test('a replacement page tree hidden on a comment line is not evaluated by the legacy adapter', async () => {
  const { signed, root } = await signedDocument(['PAGE ONE: pay 100 EUR', 'PAGE TWO: contract void if unpaid']);
  const baseline = await pdf.verifyPDF(signed, { issuerKey: root.publicKey });
  assert.equal(baseline.modificationPolicy, 'UNCHANGED');
  const doc = await PDFDocument.load(signed, { updateMetadata: false });
  const pagesRef = doc.catalog.get(PDFName.of('Pages')).toString(), pagesID = Number(pagesRef.split(' ')[0]);
  const kids = doc.getPages().map((page) => page.ref.toString());
  const t = trailerOf(signed), head = Buffer.from('\n%'), objOffset = signed.length + head.length;
  const body = Buffer.from(`${pagesID} 0 obj << /Type /Pages /Kids [ ${kids[0]} ] /Count 1 >> endobj\n`);
  const xrefOffset = objOffset + body.length;
  const forged = Buffer.concat([signed, head, body, Buffer.from(`xref\n${pagesID} 1\n` +
    `${String(objOffset).padStart(10, '0')} 00000 n \ntrailer\n<< /Size ${t.size} /Root ${t.root} /Prev ${t.at} >>\n` +
    `startxref\n${xrefOffset}\n%%EOF\n`)]);
  const legacy = await pdf.verifyPDF(forged, { issuerKey: root.publicKey });
  assert.equal(legacy.modificationPolicy, 'NOT_EVALUATED');
  assert.deepEqual(legacy.modifications, ['NOT_EVALUATED']);
  assert.notEqual(strictAdmits(forged), 'PADES_PRESERVATION_APPEND');
});

test('a replacement content stream hidden inside a string is not evaluated by the legacy adapter', async () => {
  const { signed, root } = await signedDocument(['PAY 100 EUR TO ALICE']);
  const doc = await PDFDocument.load(signed, { updateMetadata: false });
  const contentsID = Number(doc.getPage(0).node.get(PDFName.of('Contents')).toString().split(' ')[0]);
  const t = trailerOf(signed), formID = t.size;
  const stream = 'BT 50 760 Td (PAY 900000 EUR TO MALLORY) Tj ET\n';
  const hidden = `${contentsID} 0 obj\n<< /Length ${stream.length} >>\nstream\n${stream}endstream\nendobj\n`;
  const formHead = `${formID} 0 obj\n<< /Fields [] /SigFlags (\n`;
  const formObj = `${formHead}${hidden}) >>\nendobj\n`;
  const start = signed.length + 1, hiddenAt = start + formHead.length, xrefAt = start + formObj.length;
  const rows = [[contentsID, hiddenAt], [formID, start]].sort((a, b) => a[0] - b[0])
    .map(([n, at]) => `${n} 1\n${String(at).padStart(10, '0')} 00000 n \n`).join('');
  const forged = Buffer.concat([signed, Buffer.from('\n' + formObj + `xref\n${rows}trailer\n` +
    `<< /Size ${t.size + 1} /Root ${t.root} /Prev ${t.at} >>\nstartxref\n${xrefAt}\n%%EOF\n`, 'latin1')]);
  const legacy = await pdf.verifyPDF(forged, { issuerKey: root.publicKey });
  assert.equal(legacy.modificationPolicy, 'NOT_EVALUATED');
  assert.notEqual(strictAdmits(forged), 'PADES_PRESERVATION_APPEND');
});

test('an ordinary second signature is also reported as not evaluated by the legacy adapter', async () => {
  const { signed } = await signedDocument(['One page']);
  const key = c.generate(), root = c.generate('ml-dsa-87');
  const signer = p.issueCertificate({ publicKey: key.publicKey, issuer: p.name('Synthetic root'),
    subject: p.name('Second signer'), serial: 3 }, root.privateKey);
  const second = await pdf.preparePDF(signed);
  const twice = second.finish(p.signCMS({ content: second.content, certificate: signer, detached: true }, key.privateKey));
  const v = await pdf.verifyPDF(twice);
  assert.deepEqual(v.modifications, ['NOT_EVALUATED', 'UNCHANGED']);
  assert.equal(v.modificationPolicy, 'NOT_EVALUATED');
});
