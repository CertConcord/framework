// Test fixtures that assemble MTC TBS and certificate bytes without the issuance checks of
// createMTCTBS and issueMTC, so verifier tests can present inputs a conforming CA refuses.
import { sign } from './core.mjs';
import { OID, anchorName, tbsCertificate, certificateFromTBS } from './pki.mjs';
import { treeHash, inclusionProof, cosignedMessage, encodeProof } from './mtc.mjs';

export function rawMTCTBS(options, { caID, logNumber, index }) {
  return tbsCertificate({
    ...options,
    issuer: anchorName(caID),
    serial: (BigInt(logNumber) << 48n) | BigInt(index),
    signatureAlgorithm: OID.mtc,
  });
}

export function rawMTC(
  tbs,
  { entries, index, caID, logNumber, cosigners = [], start = 0, end = entries.length },
) {
  const root = treeHash(entries.slice(start, end)),
    inclusion = inclusionProof(entries, index, start, end),
    signatures = cosigners.map((c) => ({
      cosignerID: c.id,
      signature: sign(
        cosignedMessage({ cosignerID: c.id, caID, logNumber, start, end, root }),
        c.privateKey,
      ),
    }));
  return certificateFromTBS(tbs, OID.mtc, encodeProof({ start, end, inclusion, signatures }));
}
