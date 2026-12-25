import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { encode } from './cbor.mjs';
import { requireThat } from './errors.mjs';
import { nativeUint8Copy } from './native-bytes.mjs';

const CODE = 'MDOC_OPENID4VP_SESSION';
const text = value => {
  requireThat(typeof value === 'string' && value.length > 0 && value.isWellFormed(), CODE);
  return value;
};
// The prefix is reserved: no request may use it in client_id, and the Origin is written without it.
const unprefixed = value => {
  requireThat(!text(value).startsWith('origin:'), CODE);
  return value;
};
const nonce = value => {
  requireThat(/^[A-Za-z0-9._~-]+$/.test(text(value)), CODE);
  return value;
};
// null says that the response is not encrypted. An omitted value is an error and does not mean null.
const encryptionKeyThumbprint = value => {
  if (value === null) return null;
  requireThat(types.isUint8Array(value), CODE);
  const bytes = nativeUint8Copy(value);
  requireThat(bytes.length === 32, CODE);
  return bytes;
};
// The members of each form in the order of its HandoverInfo array.
const forms = [
  { identifier: 'OpenID4VPHandover',
    members: { clientId: unprefixed, nonce, encryptionKeyThumbprint, responseUri: text } },
  { identifier: 'OpenID4VPDCAPIHandover',
    members: { origin: unprefixed, nonce, encryptionKeyThumbprint } },
];

// The SessionTranscript of OpenID4VP 1.0 appendix B.2.6, from the values of the request.
// The option names select the form. The caller answers for the source and freshness of the values.
export function openid4vpSessionTranscript(options) {
  // A Proxy runs caller code even when only its property names are listed.
  requireThat(options !== null && typeof options === 'object' && !types.isProxy(options), CODE);
  const names = Reflect.ownKeys(options);
  const form = forms.find(({ members }) => {
    const expected = Object.keys(members);
    return names.length === expected.length && expected.every(name => names.includes(name));
  });
  requireThat(form, CODE);
  const info = Object.entries(form.members).map(([name, admit]) => admit(options[name]));
  return encode([null, null, [form.identifier, createHash('sha256').update(encode(info)).digest()]]);
}
