import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { requireThat } from './errors.mjs';
import { intrinsicUint8View, isNativeBuffer, nativeUint8Copy } from './native-bytes.mjs';
import { base64url, uniqueJson } from './pq-status-token.mjs';

const CODE = 'MDOC_TRANSACTION_DATA';
const TYPE = 'org.certconcord.signer.1.document_approval';
const OPTIONS = ['credentialIds', 'document', 'documentDigest', 'documentPayload'];
const MAX_REQUEST_CHARS = 8192, MAX_CREDENTIAL_IDS = 16, DIGEST_BYTES = 64;
const isObject = value => value !== null && typeof value === 'object' && !types.isProxy(value);

function selectCredentialIds(value) {
  requireThat(isObject(value) && Array.isArray(value) && value.length > 0 && value.length <= MAX_CREDENTIAL_IDS, CODE);
  const ids = Array.from({ length: value.length }, (_, index) => value[index]);
  // The characters are those that OpenID4VP 1.0 section 6.1 admits in the id of a Credential Query.
  requireThat(ids.every(id => typeof id === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(id)), CODE);
  requireThat(new Set(ids).size === ids.length, CODE);
  return ids;
}
// The shared readers throw a plain error for a text that they refuse.
function strictly(read, value) {
  try { return read(value); } catch { return requireThat(false, CODE); }
}
function selectDigest({ document, documentDigest }) {
  requireThat((document === undefined) !== (documentDigest === undefined), 'MDOC_DOCUMENT_INPUT');
  if (documentDigest === undefined) {
    requireThat(isNativeBuffer(document), 'MDOC_DOCUMENT_BYTES');
    return createHash('sha512').update(intrinsicUint8View(document)).digest();
  }
  requireThat(isNativeBuffer(documentDigest), 'MDOC_DOCUMENT_INPUT');
  const digest = nativeUint8Copy(documentDigest);
  requireThat(digest.length === DIGEST_BYTES, 'MDOC_DOCUMENT_INPUT');
  return digest;
}

// One string of the OpenID4VP `transaction_data` array. It asks the holder to approve the signature
// of one document. The relying party keeps the document and later verifies against its own copy.
export function makeDocumentApprovalRequest(options) {
  requireThat(isObject(options) && Reflect.ownKeys(options).every(name => OPTIONS.includes(name)), CODE);
  const { credentialIds, document, documentDigest, documentPayload } = options;
  const ids = selectCredentialIds(credentialIds);
  requireThat(documentPayload === undefined || documentPayload === 'HASH_ENVELOPE', 'MDOC_DOCUMENT_PAYLOAD_MODE', 'UNSUPPORTED');
  return Buffer.from(JSON.stringify({ type: TYPE, credential_ids: ids, document_payload: documentPayload ?? 'DOCUMENT',
    document_digest: selectDigest({ document, documentDigest }).toString('base64url') })).toString('base64url');
}

// Reads one such string for the holder. No signature of this profile covers it, so the result says only what the request asks for.
// `documentPayload` is absent for the default form, as in the options of prepareDocumentSignature.
export function readDocumentApprovalRequest(value) {
  requireThat(typeof value === 'string' && value.length <= MAX_REQUEST_CHARS, CODE);
  const request = strictly(uniqueJson, strictly(base64url, value));
  requireThat(isObject(request) && typeof request.type === 'string', CODE);
  requireThat(request.type === TYPE, 'MDOC_TRANSACTION_DATA_TYPE', 'UNSUPPORTED');
  // Each of the four members is judged here, and a missing one fails its own check. Any other member makes more than four.
  requireThat(Reflect.ownKeys(request).length === 4, CODE);
  const payload = request.document_payload;
  const credentialIds = selectCredentialIds(request.credential_ids);
  requireThat(payload === 'DOCUMENT' || payload === 'HASH_ENVELOPE', CODE);
  const documentDigest = strictly(base64url, request.document_digest);
  requireThat(documentDigest.length === DIGEST_BYTES, CODE);
  return { credentialIds, documentDigest, ...(payload === 'HASH_ENVELOPE' ? { documentPayload: payload } : {}) };
}
