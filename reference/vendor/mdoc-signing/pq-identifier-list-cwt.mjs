import { types } from 'node:util';
import { intrinsicUint8View, isNativeBuffer, nativeUint8Copy } from './native-bytes.mjs';
import { cwtListFormat, STATUS_LIST } from './pq-status-cwt.mjs';
import { evaluateStatusToken, insist } from './pq-status-list.mjs';

const IDENTIFIER_LIST = 65530;

const identifierListFormat = cwtListFormat({
  mediaTypes: ['application/identifierlist+cwt'],
  // Identifiers are byte strings. No other map of the token may have such keys.
  decoding: { byteStringKeysAt: [IDENTIFIER_LIST, 'identifiers'] },
  list(set) {
    const list = set.get(IDENTIFIER_LIST);
    insist(!set.has(STATUS_LIST) && types.isMap(list) &&
      [...list.keys()].every(label => typeof label === 'string'));
    const identifiers = list.get('identifiers');
    insist(types.isMap(identifiers) &&
      [...identifiers].every(([identifier, info]) => isNativeBuffer(identifier) && types.isMap(info)));
    return identifiers;
  },
  // The copy keeps a policy callback from changing the identifier before the lookup.
  entry({ id }) {
    insist(isNativeBuffer(id) && intrinsicUint8View(id).byteLength > 0);
    return nativeUint8Copy(id);
  },
  // Presence alone revokes. The value of an entry has no selected meaning.
  value({ list }, id) {
    return [...list.keys()].some(identifier => identifier.equals(id)) ? 1 : 0;
  },
});

// Verify one CWT identifier list token in a COSE_Sign1 message. The caller selects this
// mechanism by calling this entry; it never falls back to a status list or the reverse.
// Certificate, trust, authority and time rules are those of verifyPqStatusCwt.
export function verifyPqIdentifierListCwt(request, options = {}) {
  return evaluateStatusToken(identifierListFormat, request, options);
}
