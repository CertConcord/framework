# ML-DSA-87 Transparency Cosignatures — draft 01

Status: experimental extension and proposed C2SP amendment. No C2SP algorithm code or IANA registration is claimed.

## 1. Target and need

The pinned C2SP cosignature editor text defines the selected ML-DSA-44 subtree construction. An issuer or witness policy selecting ML-DSA-87 needs an unambiguous key identifier and explicit negotiation instead of treating another parameter set as that algorithm. ML-DSA-87 is an existing standardized algorithm; this proposal adds no new cryptographic primitive.

The pinned C2SP `mtc-tlog` v0.2.0 profile requires MTC cosigners to generate ML-DSA-44 cosignatures and allows extension to future MTC-compatible, subtree-capable cosigners. This draft defines an ML-DSA-87 cosigner as an experimental extension outside the `mtc-tlog` profile. Section 5.3.1 of the pinned MTC draft-09 states that the `CosignedSubtree` signature format supports algorithms other than ML-DSA-44; that statement concerns the MTC signature format. The reference also verifies ML-DSA-44 log signatures and external ML-DSA-44 witness cosignatures under their C2SP `0x06` key ID (section 4). Its services sign with ML-DSA-87; during a key change, `add-checkpoint` can also return an ML-DSA-44 cosignature from the caller's signer for the previous witness key (section 5).

The technical change is limited to parameter-set selection, key discovery, interoperable encoding and reference subtree consistency proof verification. Issuer admission, quorum, operator independence, retention and document authorization remain external policy.

## 2. Experimental selection

A verifier explicitly selects CERTCONCORD-MLDSA87-SUBTREE-v1 and an externally admitted witness name and ML-DSA-87 public key. The profile cannot be inferred from signature length or a document-supplied key.

Until an upstream discriminator is allocated, the experiment identifies an ML-DSA-87 witness key by a four-byte key hint. A log line carries the key ID of section 6 instead. The hint is the first four bytes of SHA-256 over the following concatenation:

    UTF8("certconcord/tlog-ml-dsa-87/v1\n")
    || UTF8(name + "\n")
    || DER_SubjectPublicKeyInfo(public_key)

The exact LF characters and DER SPKI are part of that input. This experimental key-hint derivation is not the C2SP ML-DSA-44 key identifier and must not be announced as a registered C2SP verification-key type.

The short hint only selects candidates from already trusted keys. It is not a collision-resistant certificate identity or authority decision. The verifier checks the actual name, key, algorithm and complete signature; ambiguous matches cannot silently select a different authority.

The reference assumes the shared native Node `KeyObject` prototypes remain stable during each operation. It captures the native role, algorithm and public export methods when the module loads, isolates the supplied public key's own properties with `structuredClone` before DER export, then reparses that SPKI as the verifier's public key. Own instance properties named `type`, `asymmetricKeyType`, `export` or `context` cannot change a successfully derived algorithm, hint or empty signature context. A later edit to a shared prototype can interrupt DER export or selection; normal completion is not promised under that runtime-wide mutation. A successful DER export still supplies bytes from the native key material for reparsing. A proxy or altered key prototype fails the public-key selection boundary. Direct verification also accepts an ordinary private ML-DSA-87 `KeyObject` by deriving its public key first. The KeyObject-boundary vectors pin the ML-DSA-87 and ML-DSA-44 SPKI hashes, name bytes, four-byte hints, signed input hashes and signature hash, with accepted and rejected shadow cases. This does not change published ML-DSA-44 key identification.

The direct experimental key-hint and Ed25519 log-key snapshot helpers require a native `KeyObject` before reading its role. An object that only inherits the public-key prototype fails as `NOTE_KEY_SCHEME` or `MONITOR_POLICY` respectively; a native symmetric key fails as `NOTE_KEY_SCHEME` in the hint helper. The key-hint helper retains its name-first error order, native public and private ML-DSA-87 keys and the DER configuration object described below. The log helper retains the canonical public Ed25519 SPKI. The direct-key-brand vectors bind these outcomes to the original name, both full SPKIs and the four-byte experimental hint; an ML-DSA-44 key is still rejected by the experimental hint helper.

When the direct key-hint helper receives a key configuration instead of a native `KeyObject`, it maps a failed `createPublicKey` import to `NOTE_KEY_SCHEME`. A configuration without the form described below fails with the same code; the name is validated first, and native-key conversion and subsequent public-key checks retain their existing boundaries. The direct-config-import vectors carry the complete valid, truncated, wrong-tag, empty and ML-DSA-44 DER bytes. The valid DER configuration and native public or private ML-DSA-87 keys produce the same four-byte experimental hint. In these vectors, createPublicKey rejects the truncated, wrong-tag and empty samples, which return NOTE_KEY_SCHEME; the importable ML-DSA-44 sample returns NOTE_KEY_SCHEME at algorithm admission. An invalid name takes precedence.

The only key configuration that the key-hint helper accepts is an object with exactly three own members, all of them data properties: `format` `'der'`, `type` `'spki'` and, as `key`, a `Buffer` or `Uint8Array` with the bytes of one DER SPKI. The members need not be enumerable, and the object may have no prototype. The key exported after the import must have exactly the same bytes, so further bytes after the SPKI are refused. A further member, a symbol among them, a member on the prototype and an accessor are refused, and the accessor is not called. Every other value that is not a native `KeyObject` fails as `NOTE_KEY_SCHEME`: PEM text, a JWK, a raw public key, an encoded private key, a certificate, and an object whose `key` is a `KeyObject`. Without this rule `createPublicKey` takes the public key out of a private key or out of a certificate that nobody has checked. A caller that has another form imports it with `createPublicKey` first and passes the `KeyObject`. A private `KeyObject` is still accepted, because it states its role and the helper exports only its public key. The key-forms vectors contain 72 cases, two of which call `postAddCheckpoint` and must send no request, and two of which call `verifySubtreeCheckpoint` and `verifySubtreeRequest`.

The public key-hint, candidate-selection and direct-verification entry points reject a revoked `KeyObject` proxy before JavaScript's `instanceof` can raise a native `TypeError`. The key-hint and direct-verification entries use `NOTE_KEY_SCHEME`; candidate selection uses `NOTE_KEY_CANDIDATES`. The revoked-KeyObject vectors pin the same admitted ML-DSA-87 SPKI, four-byte hint, 103-byte signed input and 4,627-byte signature for three ordinary successes and three rejected wrappers. This error classification grants no key authority and does not alter ML-DSA-44 identification.

`selectMlDsa87Key` is the reference discovery step after an application explicitly authorizes this experimental profile and supplies at most 64 admitted candidates as public `KeyObject` values. It matches the exact name, actual ML-DSA-87 key type and four hint bytes, rejects duplicate matches, and returns the canonical public-key copy made from the checked SPKI for subsequent signature verification. The selected name follows the C2SP UTF-8 name grammar; unrelated candidate names still need only be strings. It skips candidates with another algorithm, including ML-DSA-44; it never interprets their C2SP key identifiers as this experimental hint. An unknown or ambiguous hint fails closed, including duplicate registrations of the same SPKI, and neither a matching hint nor a matching name admits a new authority.

The returned key has the same DER SPKI as the matched admitted candidate, but a separate JavaScript object identity. Equality with the original key using `===`, lookup by the original key in a `Map` or `WeakMap`, and caller-defined instance properties are not return guarantees. A caller can compare the returned key's DER SPKI bytes with its admitted source and verify a signature under that key. A later unrelated candidate getter may change the original selected object's prototype without changing the already copied key or the signature result. The selected-key-snapshot vectors freeze the original SPKI, four-byte hint, 103-byte signing input and stored 4,627-byte ML-DSA-87 signature. Node checks ordinary, mutation and rejection behavior; Python compares stored source SPKI and hint bytes and verifies the stored signature.

The reference selector captures ordinary candidate names and public keys before invoking an accessor. For an accessor-bearing candidate, it reads the name once and reads the public key once only when that name matches. Checks and the returned canonical key use the captured and verified SPKI, so a changing accessor cannot substitute a different key after the hint comparison. The candidate-accessor vectors reference exact admitted SPKI bytes and include both accepted and rejected transitions, including an ML-DSA-44 boundary.

The candidate array itself has at most 64 dense, own data slots. The selector rejects an active or revoked proxy before asking whether the container is an array; a revoked array proxy therefore returns `NOTE_KEY_CANDIDATES` rather than a native `TypeError`. The selector captures ordinary array slot values before reading any candidate fields, so a field accessor cannot remove a conflicting candidate, replace a later slot, or append a 65th candidate during selection. Sparse, inherited and accessor slots fail with `NOTE_KEY_CANDIDATES`. The candidate-array and candidate-container vectors freeze the original name, key and hint bytes alongside accepted ordinary arrays and rejected proxy or slot transitions. The ML-DSA-44 candidate remains outside the experimental selector.

Two distinct native ML-DSA-87 public keys can have the same four-byte experimental hint for one name. The key-hint-collision vector stores both complete 2,614-byte DER SPKIs, their common hint, a 103-byte signing input and a 4,627-byte signature made by the second key. A registry containing either key alone selects that key; registries containing both keys in either order fail with `NOTE_KEY_AMBIGUOUS`. The stored signature verifies only under the second key. The hint remains a candidate filter and does not grant trust or disambiguate a collision; the application must supply its admitted keys.

Each candidate record supplies its own `name` and `publicKey` fields. The selector captures ordinary records' data-field values and the four hint bytes before invoking any candidate accessor, so one accessor cannot erase a later ordinary candidate's original name or key. A registry may contain one accessor-bearing candidate; two or more cannot provide a stable cross-candidate snapshot and fail with `NOTE_KEY_CANDIDATES` before any getter runs. Inherited fields and proxy records also fail with `NOTE_KEY_CANDIDATES`. The one accessor-bearing candidate retains sequential first-read behavior: its `name` is read once and, if it matches, its then-current `publicKey` is read once. A present getter is invoked intrinsically with that candidate as its receiver; an absent getter yields an invalid field. This includes a `name` getter that changes its own key before that first key read. The candidate-record vectors freeze exact name, hint and SPKI bytes for both ML-DSA-87 and the skipped ML-DSA-44 boundary.

The selector admits a key hint only as a non-proxy Buffer with intrinsic Uint8Array identity and exactly four native bytes. It copies those bytes before inspecting candidate slots or invoking candidate getters. A shadowed visible `length` or `byteLength` cannot change key selection; shorter or longer native Buffers, proxies and other TypedArrays disguised with Buffer's prototype fail with `NOTE_KEY_ID` before selection. Source bytes must remain stable during this synchronous copy. The key-hint-buffer vectors freeze the exact admitted SPKI and derived hint bytes, plus positive selection and no-selection negative cases. This does not grant authority to a key based on its four-byte hint alone.

The reference fixes the native backing store, byte offset and admitted width before copying each fixed-size caller Buffer: the four-byte discovery hint and checkpoint key ID, the 32-byte signing root and request root or proof hash, and the 4,627-byte verification and response signature. Growth of a length-tracking source after admission cannot extend the copied span. Loss of the full span fails as `NOTE_KEY_ID`, `CHECKPOINT_LOG_KEY`, `SUBTREE_CONTEXT`, `SUBTREE_REQUEST` or `SUBTREE_SIGNATURE_LENGTH` at the corresponding entry; direct signature verification returns false. A caller must keep the source contents stable while the synchronous copy executes. The native-span vectors fix seven nonzero-offset entry paths with stable, growing and shrinking sources against the original 103-byte signing input, 6,394-byte request and 6,173-byte response. The existing unique-candidate rule and ML-DSA-44 boundary still apply.

## 3. Signature input and checkpoint encoding

Use pure ML-DSA-87 with empty context over the existing subtree input:

    UTF8("subtree/v1\n") || 0x00
    || uint8_length(name) || UTF8(name)
    || uint64_be(timestamp)
    || uint8_length(origin) || UTF8(origin)
    || uint64_be(start) || uint64_be(end)
    || root_hash_32_bytes

Names and origins follow the C2SP name grammar: 1–255 UTF-8 bytes, with no Unicode spaces, U+002B, or control characters below U+0020. This reference interprets Unicode spaces as the 25 `White_Space` code points pinned from Unicode 18.0 `PropList.txt`. It rejects unpaired UTF-16 surrogates before UTF-8 encoding and does not normalize Unicode; composed and decomposed strings have distinct bytes, key hints and signed inputs. Integer ranges and subtree alignment follow the pinned MTC/C2SP rules. A nonzero timestamp requires a prefix subtree starting at zero. The origin, range, root and witness name are all authenticated. Hashing the message again before a pure-message signing call changes the protocol.

The UTF-8 name vectors freeze a 6,339-byte signed request with multibyte witness and origin names, a 6,811-byte request with two 255-byte multibyte names, six complete negative requests, and two 6,173-byte response lines. Node generates the frozen ML-DSA-87 signatures and tests a real HTTP client and stateless witness. Independent Python reconstructs the UTF-8 key hints, signed inputs and every request byte, then verifies the stored signatures under the admitted public key. Invalid Unicode spaces, `+`, overlong names and unpaired surrogates fail before signing; a different but valid normalized form is a different identity.

The direct `subtreeInput` encoder requires a non-proxy Buffer root with intrinsic Uint8Array identity and exactly 32 native bytes. It copies those bytes into an owned Buffer before concatenating the signed input, so a shadowed visible `length` or `byteLength` property cannot truncate or extend the authenticated root. Shorter or longer native Buffers, proxies and other TypedArrays disguised with Buffer's prototype fail with `SUBTREE_CONTEXT` before producing a preimage. Source bytes must remain stable during this synchronous copy. The context-root vectors freeze the unchanged complete positive preimage, the deterministic shorter preimage previously produced by a 16-byte root with forged visible length, and exact native bytes and no-preimage results for rejected inputs. This direct encoding gate also applies when verification constructs the expected signed message; it does not by itself authenticate a signature.

The reference encoder accepts exact `BigInt` values across the unsigned 64-bit range and safe JavaScript `number` integers. It rejects unsafe `number` values for start, end and timestamp before conversion, because JavaScript may already have rounded those values and signed different bytes. It also rejects other input types at this direct encoding boundary, including strings, booleans and arrays, rather than coercing them through `BigInt`. The frozen integer-boundary and integer-input-type vectors distinguish accepted bytes from forbidden rounded or coerced bytes. The HTTP request parser separately accepts only canonical unsigned decimal text and passes parsed `BigInt` values to this encoder.

For a checkpoint signed note, the signature payload is key_hint || uint64_be(timestamp) || signature, encoded with canonical padded base64 on the existing witness-signature line. An ML-DSA-87 log line has the same layout with the key ID of section 6 in place of the hint. A subtree cosignature is only the raw signature: it has no key hint or timestamp prefix. Its signed input still contains the fixed zero timestamp. Base64url, omitted padding, carriage returns and trailing bytes are not interchangeable encodings.

ML-DSA-87 signatures contain 4627 bytes. The key is supplied as an exact admitted SPKI; a public key with another algorithm is rejected. Reference verification uses Node's cryptographic stack, not a new ML-DSA implementation.

The direct `verifyCosignature` entry admits a signature only as a non-proxy Buffer with intrinsic Uint8Array identity and exactly 4,627 native bytes. It copies those bytes into an owned Buffer before pure ML-DSA-87 verification with empty context. Caller-owned `length` and `byteLength` properties cannot suppress verification of an otherwise valid signature; native short and long Buffers, proxy values and other TypedArrays disguised with Buffer's prototype return `false` before verification. Source bytes must remain stable during the synchronous copy. The signature-verifier vectors freeze the admitted SPKI, complete signed input, exact positive and negative signature bytes and ten boolean outcomes. A successful result still requires the externally admitted key and matching authenticated context; this byte admission does not itself authorize a witness.

## 4. Selected subtree transport

The transport profile is `C2SP-20261007-MLDSA87-v2`, based on editor commit `a29318317776ae8a0e65ff45cfe450fd935a1aca`. This is an explicit experimental selection, not a stable C2SP release or assigned C2SP algorithm. The signing construction and experimental key hint remain `CERTCONCORD-MLDSA87-SUBTREE-v1`; changing carriage does not change the signed message. The C2SP v1.1.0 release tags at `b2dd9892338af7009733a4575a6da05811ffae6c` keep the same normative text for this carriage, so the profile identifier is unchanged.

`POST /sign-subtree` carries `subtree start end`, one base64 root hash, zero to 63 base64 consistency hashes, an empty line, and a checkpoint. Every line ends in LF. Integers are unsigned 64-bit decimal without leading zeros; hashes are exactly 32 bytes. The requested range must be aligned and end at or before the checkpoint size.

The reference request encoder accepts exact `BigInt`, safe JavaScript `number`, or canonical unsigned decimal `string` values for start and end. It rejects arrays and objects before string conversion, even if their custom string form would be a valid decimal. The request-input-type vectors freeze the full canonical request bytes that such coercions formerly emitted. The parser of received HTTP text continues to accept only canonical decimal fields and returns exact `BigInt` values.

The request encoder requires a non-proxy proof array of at most 63 slots, each containing an own data property whose value is a non-proxy Buffer with intrinsic Uint8Array identity and exactly 32 native bytes. A sparse array is rejected instead of silently omitting a missing hash and emitting a shorter valid request; a changing accessor is rejected instead of emitting a hash length different from the one checked. A proxy array is rejected before the array check because its reported length or slot descriptors can change during validation and silently omit a supplied hash; a revoked proxy also returns `SUBTREE_REQUEST` instead of the prior native `TypeError`. The encoder captures the array length once. For each hash, it checks the intrinsic TypedArray byte length and copies from the source's native bytes into an owned 32-byte Buffer with a captured native `set` method before serializing. Own `length` or `byteLength` properties cannot make a shorter or longer native Buffer pass or change the copied bytes; a proxy Buffer fails at the element boundary. A Uint16Array or Uint32Array with Buffer's prototype is rejected even if `Buffer.isBuffer` returns true: its element-wise copy could change the request hash bytes. Source bytes must remain stable during this synchronous copy. The proof-buffer vectors freeze exact native input bytes, the complete positive request wire, prior element-copy bytes for the rejected typed-array disguises, and expected no-wire negative outcomes. The sparse-proof vectors freeze the full wire bytes for dense zero-, one- and two-hash requests and bytes previously emitted by other rejected inputs. The revoked-array-proxy case records that the old encoder produced no wire and uses the one-hash wire solely as a comparison for its underlying array.

The request root uses the same non-proxy Buffer, intrinsic Uint8Array identity and exact native 32-byte check before consistency input construction and request serialization. The encoder copies its native bytes into an owned Buffer, so a shadowed `length` or `byteLength` property cannot change the root line. A shorter or longer native Buffer, a proxy, or another TypedArray disguised with Buffer's prototype fails with `SUBTREE_REQUEST` before producing a request. Source bytes must remain stable during this synchronous copy. The root-buffer vectors freeze exact native input bytes, the unchanged complete positive request wire and expected no-wire negative outcomes; an older short Buffer copy could include allocator-dependent bytes and is not frozen as a historical output.

The reference transport rejects decimal fields longer than 20 ASCII digits before numeric conversion; an unsigned 64-bit value cannot need more. It also checks the `/sign-subtree` range line against the 49-character maximum for canonical ASCII fields before matching them. A request with at most 63 canonical 44-byte proof hashes has a pre-checkpoint section of at most 2,929 characters; the parser rejects a longer section or more than 64 root-plus-proof lines before decoding any hashes. Before parsing a request checkpoint, it also rejects three or more signature lines, retaining normal duplicate detection for two lines. These limits preserve the accepted wire format while avoiding large-integer conversion and excessive hash or checkpoint-signature decoding on oversized invalid input. The transport-bound vectors specify exact replacement bytes and hashes for accepted, out-of-range and one-million-digit request and checkpoint examples, plus 63, 64 and 10,000 proof-hash lines, 10,000 distinct checkpoint-signature lines, and the exact 2,929-character positive boundary. The checkpoint size examples exercise structural parsing only; changing their size does not preserve their original signature. The synthetic proof-count examples likewise test transport structure, not Merkle consistency.

The request encoder reads the supplied checkpoint property once. Its early three-or-more-signature-line bound and subsequent parser use that same value, so a changing getter cannot substitute another checkpoint between those steps. Exactly two signature lines still reach the parser, retaining duplicate-identity diagnostics. The checkpoint-accessor vectors freeze the complete accepted request and a 188,960-byte, 10,000-signature checkpoint. They cover both first-read orders, including rejection before base64 decoding when the first value has 10,000 signatures.

The submitted checkpoint MUST contain exactly one note signature, from the selected witness key. It MUST NOT include an additional log or witness signature. The service authenticates that checkpoint with the selected witness's key and verifies subtree consistency before signing. The response MUST use the same witness key. A witness that changes its key can admit two keys (section 5). The key hint then only selects one of them, and that key verifies the checkpoint signature.

The time of this signature has a limit, which is a rule of this component; the pinned `tlog-witness` text has none for `sign-subtree`. A time later than `at` plus `maxFutureSkew` is refused, and a time exactly at this limit is accepted. `maxFutureSkew` is 30 seconds if it is not given. For a refused checkpoint, `processSignSubtree` and `processSignSubtreeBytes` answer 403 and call no signer, and `postSignSubtree` fails with `CHECKPOINT_FUTURE` and sends no request.

`verifySubtreeRequest` performs those two checks for a complete serialized request: it authenticates the origin, size and root of the reference checkpoint under the externally admitted ML-DSA-87 witness key, then verifies the ordered SHA-256 subtree consistency proof against that checkpoint by MTC draft-09 Section 4.4.3. A well-formed but invalid proof fails with `SUBTREE_PROOF`. The witness cosignature does not cover checkpoint extension lines, so `verifySubtreeCheckpoint`, `verifySubtreeRequest`, `verifySubtreeRequestForHttp` and the HTTP client refuse a reference checkpoint carrying any extension line with `SUBTREE_CHECKPOINT_EXTENSIONS`, directly after the one-signature check and before any key or signature check; the stateless `/sign-subtree` service maps it to 400 without calling the signer. A returned checkpoint therefore carries no text that the witness key did not authenticate. The vectors pin a real 4,627-byte checkpoint signature, exact request bytes, six valid ranges and seven proof failures. An empty range is valid under the pinned MTC definition only with the SHA-256 empty-tree hash and no proof hashes; its proof does not bind content to the checkpoint root. Applications requiring a nonempty committed range must enforce that separately. The existing 63-proof-line transport limit still applies, including where a mathematically valid larger proof cannot be carried.

For a signed checkpoint with tree size zero, the checkpoint root MUST equal the RFC 6962 SHA-256 empty-tree hash. `verifySubtreeRequest` rejects another root as `SUBTREE_PROOF` before the service signs or the client sends a POST; the stateless service maps it to 422. This is the tree-size-zero check of the pinned MTC editor's copy (#385). This check does not change the MTC empty-range proof under a nonempty checkpoint. Three frozen 6,337-byte requests carry valid ML-DSA-87 checkpoint signatures over a canonical zero-size root, a noncanonical zero-size root, and a one-leaf root with an empty right-boundary range. The accepted cases have distinct 6,173-byte response signatures; the rejected case has no emitted response. Node replays the exact requests through the stateless adapter and a loopback HTTP client and witness. Python independently reconstructs each signed input and complete wire and verifies the stored checkpoint and accepted response signatures.

The proof-boundary vectors add two zero-size requests whose tree hash differs from the empty-tree hash in its first or last bit. Each carries a valid ML-DSA-87 checkpoint signature over that hash and fails with `SUBTREE_PROOF` and HTTP 422 without a signer call; the canonical root is accepted. They also hold the 63-line limit of tlog-witness against the direct `verifyConsistency` helper. RFC 6962 consistency proofs between tree sizes within u64 reach 65 hashes: from size 3 to `2^62 + 1` a proof has 64 hashes, and to `2^63 + 1` it has 65. A stored 64-hash proof for the first pair, with roots that satisfy every RFC 9162 hash equation, returns `false`, and a 63-hash proof from size 3 to `2^61 + 1` returns `true`. Python runs the RFC 9162 algorithm with no length limit and accepts both proofs, so the 64-hash case fails only by the limit; it also recomputes each proof length.

The boundary-matrix vectors additionally pin a Python-signed 257-leaf checkpoint and exact request prefix plus checkpoint bytes for six valid intervals and six rejected request variations. The rejections change a root or proof byte, remove one proof line, or add one surplus proof line. The intervals cover a complete tree, a left power-of-two subtree, the rightmost leaf, a split-crossing prefix, an internal power-of-two subtree and an empty right boundary. Python independently reconstructs the SHA-256 tree, ordered proof bytes, full request hashes and 121-byte checkpoint signing input, then verifies the frozen 4,627-byte ML-DSA-87 signature under the admitted public key with empty context. A Node test checks all 8,465 aligned intervals across 24 synthetic sizes from zero through 257 and rejects one changed hash byte for each. The synthetic matrix expands tested tree shapes; it does not lift the 63-line C2SP carriage limit or change the experimental key selection.

The large-u64 vectors independently exercise three tree sizes and full-tree, aligned right-tail and final-leaf ranges shaped after the selected-era MTC large-consistency examples. The actual hashes come from an original virtual tree with one repeated test leaf, not copied upstream proof bytes. Nine complete request wires are valid and six final-leaf wires change exactly one root or proof byte and fail with `SUBTREE_PROOF`. The largest ordered proof is 48 hashes, within the fixed 63-line C2SP transport limit. The frozen notes contain three real 4,627-byte ML-DSA-87 checkpoint signatures under the published test-only key. Python independently recomputes the virtual roots, verifies each note signature and reconstructs every request byte; Node verifies the complete signed requests and error class. These fixtures do not establish a deployed witness, extend C2SP carriage, alter ML-DSA-44 or assign an upstream ML-DSA-87 type.

The proof-limit vectors make the carriage boundary concrete. An original repeated-leaf tree of `2^63` leaves has a valid first-leaf MTC consistency proof with 63 hashes; the signed 9,201-byte request is accepted. Trees of `2^63+1` and `2^64−1` leaves each require 64 hashes for the same range. Python independently validates both 64-hash mathematical proofs and all three frozen checkpoint signatures, while the fixed C2SP parser and encoder reject the 9,246- and 9,247-byte requests as `SUBTREE_REQUEST`. A one-byte changed proof in the 63-line request instead fails `SUBTREE_PROOF`. The 64-hash examples describe an upstream expressibility boundary, not permission to extend this selected transport.

The maximum-carriage vector combines a 49-character canonical range line, 63 valid proof hashes, 255-byte origin and witness names, and one 4,627-byte checkpoint signature. The signed 9,703-byte request reaches the exact 2,929-character pre-checkpoint cut while remaining within the selected parser. Its zero-timestamp response input has 580 bytes and the canonical signature line has 6,173 bytes. Node verifies the request and response over loopback HTTP. A changed proof remains structurally valid but fails `SUBTREE_PROOF`; a 50-character leading-zero range and an added 64th proof line fail before signing as `SUBTREE_RANGE` and `SUBTREE_REQUEST`. Raw POSTs of those same bytes yield 422, 400 and 400 with empty bodies. Node generates the frozen signatures; Python independently reconstructs the virtual tree, ordered proof, signed inputs and every complete request byte, then verifies the stored checkpoint and response signatures under the public key. This is a measured upper bound for an authenticated request under this selected one-signature, 255-byte-name profile; it is not a deployed server, memory bound or an upstream ML-DSA-87 type allocation.

The large-u64 HTTP vector composes the 8,563-byte final-leaf request with the real Node `postSignSubtree` client and a Python loopback peer. The peer independently parses and authenticates the selected key hint, checkpoint signature, virtual-tree root and 48 ordered proof hashes before signing the zero-timestamp response. It serves one frozen valid 6,173-byte signature line and one frozen signature for a one-byte-different input; Node accepts the first and rejects the second with `SUBTREE_SIGNATURE`. A fresh Python signature is accepted under the same admitted public key. A bad proof causes no client POST, while a raw POST of the identical bad bytes receives 422 with an empty body. Python independently reconstructs the request bytes, verifies both stored signatures against their own inputs, and checks the canonical response carriage and byte hashes. The peer is test-only: its 10,000-byte fixture bound, origin and key are not production policy, deployment or an upstream ML-DSA-87 type assignment.

An ML-DSA-87 checkpoint cosignature carries a nonzero timestamp, and verifiers reject a zero timestamp with `CHECKPOINT_TIMESTAMP_ZERO` before verifying the signature. With start zero, end the checkpoint size and timestamp zero, the signed `CosignedSubtree` is byte-identical to a subtree cosignature of [0, size) over the same root, which uses a zero timestamp (pinned tlog-cosignature lines 196-199; MTC draft-08 Sections 5.3.1 and 5.3.2), so accepting it as a checkpoint would remove the freshness and largest-seen-tree guarantees of checkpoint cosignatures. `verifySubtreeCheckpoint`, `verifySubtreeRequest`, `postAddCheckpoint` and `getMonitorCheckpoint` apply this rule, and `processSignSubtree` answers 403 for such a checkpoint.

The standalone `verifySubtreeCheckpoint` gate rejects a second signature line before decoding any signature payload, even if that extra line is malformed. It still scans the bounded input and validates the checkpoint body and root, but does not decode each invalid extra signature. The generic `parseCheckpointEnvelope` parses structurally valid checkpoints with up to 64 signature lines. It counts the lines before decoding any signature and rejects a 65th line with `CHECKPOINT_SIGNATURE_LIMIT`, applying the signature limit of the pinned signed-note text, which requires verifiers to accept at least 16 signatures. Parsing grants no witness authority; applications verify each signature under its admitted key.

A successful response is canonical padded base64 of exactly 4,627 raw ML-DSA-87 signature bytes followed by one LF. A signed-note response line, zero timestamp prefix, key-hint prefix, extra line or omitted padding is rejected. Neither a parser nor a length check authenticates a response: the client MUST verify the raw signature over the expected origin, range, root and witness name under its selected public key.

`verifySubtreeResponse` performs that client-side composition under one externally admitted witness name and public key. It verifies the complete request's signed checkpoint and ordered consistency proof, parses the canonical response, then verifies its raw signature over that request's exact origin, aligned range and subtree root with timestamp zero and an empty ML-DSA context. The witness fields are captured once before these checks, so a getter changing the admitted key between checkpoint and response checks cannot switch authorities. A well-formed 4,627-byte response with a bad signature fails with `SUBTREE_SIGNATURE`; malformed carriage retains the parser's existing errors. The response-authentication vectors pin one valid signed request and response and nine negative request or response byte cases, including signatures valid for a different origin, range, name, root or key. This convenience verifier does not admit a witness key, authorize an origin, establish durable witnessed-log state or change the encoding-only `parseSubtreeResponse` API.

The stateless `processSignSubtree` adapter maps one synchronous request to a status and exact body for the experimental `/sign-subtree` exchange. It accepts decoded text. `processSignSubtreeBytes` accepts the raw request body, captures the `originKnown` and `sign` callbacks once before byte admission, and fixes the native backing store, offset and admitted length before strict UTF-8 decoding. It reads the other selected witness fields after decoding. A length-tracking view that grows after admission cannot extend the decoded request. Malformed UTF-8, a leading byte order mark and bodies over 1 MiB return 400 without invoking the signer; a non-byte argument throws `SUBTREE_REQUEST_BYTES`, and a missing or noncallable `originKnown` or `sign` callback throws `SUBTREE_POLICY`. The existing text adapter receives the captured settings. An HTTP listener passes the original request body to `processSignSubtreeBytes` before any text conversion; a listener that decodes bodies itself applies the same strict decoding.

Five raw-adapter cases pin the 6,335-byte authenticated request, the 6,173-byte response, an invalid FF byte appended outside the admitted span of a nonzero-offset shared view, and a 1,048,577-byte over-limit body. Node checks single-read callback selection, fixed decoding extent, the original text entry and zero signer calls on rejected bodies. Python independently rebuilds the complete request, the grown and malformed wires and the response signing input, and verifies the stored checkpoint and response signatures.

The stateless `processAddCheckpoint` adapter implements the tlog-witness `add-checkpoint` call for an experimental ML-DSA-87 witness. `parseAddCheckpointRequest` reads the `old` size line (at most 20 digits, no leading zeros), at most 63 canonical consistency proof hashes, an empty line and a checkpoint envelope. The caller supplies the admitted Ed25519 or ML-DSA-87 log keys for an origin, or `null` for an unknown origin, the size, root and time of the latest checkpoint cosignature, and the current time `at`, which is greater than zero because a zero timestamp denotes an arbitrary subtree cosignature. A line whose name and signed-note key ID match an admitted log key must verify over the note text, and other lines are ignored. A signature line of four or fewer payload bytes is malformed and the request returns 400. Nonempty opaque checkpoint extension lines are admitted when the original note is valid UTF-8 and contains no disallowed control characters. The log signature authenticates the complete note text, including those lines. The adapter returns 404 for an unknown origin, 403 without a verified log signature or with a failing one, 400 for a malformed request or an old size above the checkpoint size, 409 with the latest size and `Content-Type: text/x.tlog.size` when the old size differs from the recorded size, and 422 for an empty-tree checkpoint with another root, a proof at old size zero, or a failing RFC 6962 consistency proof. The new tree size and root come from the checkpoint whose log signature verified, and the old size and root from the recorded state. On success it returns one ML-DSA-87 checkpoint cosignature line with timestamp `at` over `CosignedSubtree` with start zero and end the checkpoint size, followed by the line of the previous key if `previousKey` is set (section 5), and a `record` of origin, the replaced `previousSize`, `previousRoot` and `previousTimestamp`, and the new size, root and timestamp. Comparing the recorded size, root and timestamp and persisting `record` form one atomic compare-and-set on the caller's state for the same origin: the caller stores `record` only if they still equal `previousSize`, `previousRoot` and `previousTimestamp`, and otherwise discards the candidate response and record. The caller releases the successful response only after the state update commits. The signer is called only for a request that passes every check. `postAddCheckpoint` validates a request locally before sending it, returns the recorded size from a 409 response with `text/x.tlog.size`, and on 200 ignores response lines from other keys, including malformed ones, and returns the one line whose name and experimental hint match the admitted witness after verifying its ML-DSA-87 cosignature over the submitted checkpoint; a cosignature timestamp beyond the allowed future skew fails.

A successful exchange also returns `record.monitorNote`: the checkpoint text, the log signature lines that verified under admitted keys, and the returned cosignature line or lines, in that order. Other signature lines from the submitted checkpoint are not retained. `processMonitorCheckpoint` serves the tlog-witness monitor retrieval call `GET <monitoring prefix>/<origin hash>/checkpoint`, where the origin hash is the lowercase hex SHA-256 of the log origin (`monitorPath`): it returns the stored monitor checkpoint with status 200, and 404 for a log the witness never cosigned or a path that is not exactly 64 lowercase hex digits followed by `/checkpoint`. `getMonitorCheckpoint` fetches that path and accepts the checkpoint only when its origin matches, a line from an admitted log key verifies over the checkpoint text, and exactly one line from the admitted witness carries a nonzero timestamp within the future skew and a verifying ML-DSA-87 cosignature over the checkpoint. A caller may pass `maxAge` in seconds; the client then rejects a witness timestamp older than `at - maxAge` with `MONITOR_STALE`. The optional `maxAge` is a caller policy on the age of the witness signature; a correctly published checkpoint can be older when its log has not advanced. It returns 400 for malformed request encoding, 422 for a well-formed but invalid subtree consistency proof, 403 when the selected witness cannot authenticate the submitted checkpoint, 404 when the caller's origin predicate rejects an otherwise verified request, and 200 with one canonical raw-signature response line on success. Error bodies are empty. It captures the admitted witness fields once, does not invoke the signer for rejected requests, and verifies the signer's emitted bytes under the same admitted witness key before returning 200. An invalid signer output throws instead of emitting a success response. Callers supply the HTTP listener, origin admission policy, durable witness state and key custody. Each status vector isolates one failure; precedence among independent faults is unspecified.

The `clock` of a function is synchronous, and a promise is a wrong value. If it throws, the function fails with the same error as for a wrong value, and the caller does not get what was thrown. `collectWitnessLines` is the one exception: it passes on what its clock throws (section 7). If the clock of `compareWitnessViews` fails, a fork is still reported (section 9).

The callbacks `logKeys`, `latest`, `originKnown` and `lookup` are synchronous too, and so is `sign`, also that of `previousKey`, in `processAddCheckpoint`, `processAddCheckpointBytes`, `commitAddCheckpoint`, `processSignSubtree` and `processSignSubtreeBytes`. A promise is a wrong value there. The call fails with the same error as for another wrong value, and a state, list or signature that the promise has as members is not read. If an ordinary promise is rejected, the rejection is taken up, so it does not stay unhandled. As for the clock, this does not hold for a promise whose constructor throws. An `async` signer can already have used its key when the call fails, or can use it later: the caller has no signature, but one can be made. A witness whose signer answers asynchronously uses `commitThenSign` for checkpoints. For subtrees there is no such function, so the signer of `processSignSubtree` and of an HTTP handler that calls it must be synchronous.

What such a callback throws goes on to the caller as it is, with these rules:

| Function | Goes on to the caller | Has an error of the function |
|---|---|---|
| `processAddCheckpoint`, `processAddCheckpointBytes` | `logKeys`, `latest`, `sign` | |
| `commitAddCheckpoint` | `logKeys`, `sign` | |
| `commitThenSign` | `logKeys` | `sign`: `ADD_CHECKPOINT_SIGNER` |
| `processSignSubtree`, `processSignSubtreeBytes` | `originKnown`, `sign` | |
| `processMonitorCheckpoint` | `lookup` | |
| `checkWitnessState` | | `logKeys`: `WITNESS_RESTORE_SETTINGS` |

Functions with a `signal` accept only a real `AbortSignal`. An object that only inherits from a signal or from its prototype, and a Proxy of a signal, are refused before a callback is called or a request is sent. `postSignSubtree`, `postAddCheckpoint` and `getMonitorCheckpoint` give the signal to `fetch`. For them it is optional, null means no signal, and a wrong one fails as `SUBTREE_SIGNAL`, `ADD_CHECKPOINT_SIGNAL` or `MONITOR_SIGNAL` after all other checks of the input. An error of `fetch` itself, also after the signal has fired, comes to the caller as it is. If the signal fires while `getMonitorCheckpoint` reads the body, the error is `MONITOR_RESPONSE`. An own accessor property is refused, so its code does not run. An object with this prototype and a copy of the one internal property that the `aborted` getter of Node.js reads cannot be told from a signal. A callback that is a function but fails when it is called cannot be found in this way.

The client-side `postSignSubtree` helper accepts a serialized request, a submission URL prefix and the same externally admitted witness fields. It rejects prefixes with credentials, queries or fragments, including empty query and fragment delimiters, before extending the URL pathname with `/sign-subtree`. It verifies the checkpoint and subtree proof locally before sending the exact UTF-8 request bytes by one HTTP POST; invalid local requests cause no network request. It does not follow redirects, treats every received non-200 status including 302 as `SUBTREE_HTTP_STATUS`, and accepts and retains at most 8,192 response bytes before requiring ASCII and the canonical raw-signature line. A stream reader may already have received a larger chunk when the limit rejects it. An added UTF-8 byte-order mark is rejected instead of being stripped during decoding. A 200 response is returned only after `verifySubtreeResponse` authenticates those emitted bytes against the exact request and admitted witness key. The HTTP client vectors pin the 6,527-byte request and 6,173-byte success body, alternate signed and malformed response bytes, an oversized response, four non-200 statuses, and four no-send cases. The helper allows HTTP for loopback testing; callers decide endpoint and TLS policy and still own origin authorization and durable witness state.

The loopback interoperability vectors compose `postSignSubtree` with `processSignSubtree` through a local HTTP peer. They pin the same exact 6,527-byte POST and 6,173-byte authenticated success body as the separate client and witness vectors. A caller-disallowed origin yields 404, a server using the wrong witness key yields 403, and an invalid proof is rejected by the client before any request. The local peer tests byte identity, the zero-timestamp signer input and the returned signature. This test composition does not add a production HTTP listener, server state or an origin policy.

The live-signer test vector uses a published test-only ML-DSA-87 private key and a checkpoint signed under its matching public key. It freezes the 6,527-byte request, 114-byte zero-timestamp response signing input, one 6,173-byte valid response and a signature over a one-byte-different input. A separate loopback test signs at request time with Node's hedged ML-DSA-87 operation and authenticates the returned signature under the same admitted public key. Fresh signatures may differ from the frozen response bytes; the request and signed-message bytes, signature length and verification result are fixed. The wrong-message signer is rejected before a 200 response, and a 200 carrying that signature is rejected by the client. The test key grants no production authority and does not change ML-DSA-44 or the experimental identifier boundary.

The cross-runtime vectors use a separately implemented Python ML-DSA-87 verifier to authenticate the frozen Node checkpoint and response signatures with the same empty context. They also freeze one Python-generated 4,627-byte signature and its 6,173-byte Base64 response line; Node verifies those bytes against the admitted key and exact 114-byte message. A one-byte message change or nonempty context rejects that signature in both engines. The Python implementation is a hash-pinned test dependency, not a runtime dependency or a new key-discovery rule. Its test-only private key is the same published key used by the live-signer vector.

The reverse checkpoint interoperability vector freezes a Python-generated 4,627-byte checkpoint signature, its experimental four-byte hint, eight-byte timestamp, canonical signed-note line and complete 6,527-byte `/sign-subtree` request. Node authenticates the checkpoint and ordered proof, then verifies the previously frozen Python response under the same admitted witness key. Eleven exact negative request wires change the hint, timestamp, signature, Base64 carriage, signature-line count or proof; the independent Python verifier reconstructs their bytes and validates the cryptographic cases. An ML-DSA-44 SPKI remains outside this experimental key scheme. The test-only DER suffix extraction is limited to the asserted fixture and is not a general key parser or an upstream ML-DSA-87 type assignment.

The cross-runtime HTTP vector sends that exact Python-generated request through the Node client to a loopback Python witness peer. The peer independently checks the experimental key hint, pure ML-DSA-87 checkpoint signature with empty context, admitted origin and four ordered SHA-256 proof hashes before signing a fresh zero-timestamp response with the same test key. Node authenticates the live response. Frozen positive and negative response bytes also exercise a valid signature, a signature for a one-byte-different message, a missing LF, a 403 status and a 302 redirect with one POST and no follow. Raw HTTP probes bypass Node's local preflight to test the peer's 403 checkpoint, 422 proof and 400 carriage rejection paths; the local bad-proof case must send no request. Fresh hedged signatures need not match frozen bytes, but their 4,627-byte length, canonical line and verification result are checked. The Python peer is only a test fixture: it provides no deployed witness, durable state or production origin admission, and does not allocate an upstream ML-DSA-87 type or change ML-DSA-44 semantics.

The additional cross-runtime range vector reuses the same Python-signed checkpoint note with five more valid subtree requests: a full tree and an empty interval with no proof lines, plus intervals with two, three and five ordered proof hashes. The existing four-hash request remains the sixth valid interval. Each complete request byte string and 114-byte zero-timestamp response input is frozen; the Python peer recomputes the synthetic 14-leaf SHA-256 tree and ordered proof independently before signing, and Node verifies the fresh HTTP response under the admitted key. Two malformed proofs are rejected by Node before a request is sent, and an empty interval with a surplus proof line reaches the peer by raw HTTP and returns 422 with an empty body. These are fixture-specific cross-runtime checks, not a general Python witness service or a claim that an upstream ML-DSA-87 type has been assigned.

The discovery-through-HTTP vector composes the experimental candidate selector with that same Python witness peer. It pins the admitted name bytes, actual ML-DSA-87 and ML-DSA-44 SPKI hashes, four-byte experimental hints, complete 6,527-byte Python-signed request and frozen 6,173-byte response. A single admitted ML-DSA-87 key verifies the frozen response; a mixed registry skips ML-DSA-44 and another ML-DSA-87 key before sending the identical request and verifying a fresh Python signature. An ML-DSA-44-only registry, unknown hint, duplicate selected key and unrelated name fail during discovery with no POST. Selecting the other ML-DSA-87 key by its own hint still fails local checkpoint authentication with no POST. The independent Python runner recomputes candidate matching from source DER bytes and observes exact request bytes or zero sends. These tests do not grant key authority from a hint, deploy a witness or assign an upstream ML-DSA-87 type.

The reference response encoder admits a non-proxy Buffer only when it has intrinsic Uint8Array identity and exactly 4,627 native bytes. It copies those bytes into an owned Buffer before producing the padded base64 line. A shadowed visible `length` or `byteLength` property cannot change the line; shorter or longer native Buffers, proxies and other TypedArrays disguised with Buffer's prototype fail with `SUBTREE_SIGNATURE_LENGTH` before any response is emitted. The source bytes must remain stable during this synchronous copy. Response-buffer vectors freeze the unchanged complete positive line, two deterministic malformed lines previously emitted from short and long native Buffers with forged visible lengths, and exact native bytes and no-wire results for rejected inputs. This admission and encoding rule does not authenticate the signature.

This witness-only request checkpoint is distinct from the published `/checkpoint` object of the tiled log API. A published log checkpoint MUST contain a valid signature from the admitted log and may also contain cosignatures. Applications MUST cryptographically verify that log signature. `assertCheckpointLogSignature` checks only structural presence of an externally supplied name and key ID; it does not establish authenticity, key ownership or log admission.

The structural log-signature presence gate accepts the external key ID only as a non-proxy Buffer with intrinsic Uint8Array identity and exactly four native bytes. It copies those bytes before comparing with the parsed checkpoint signature. An own `length` or `byteLength` property cannot change a successful structural match; native short or long Buffers, proxy values and other TypedArrays disguised with Buffer's prototype fail with `CHECKPOINT_LOG_KEY`. A different valid four-byte key ID still fails with `CHECKPOINT_LOG_SIGNATURE_REQUIRED`. Source bytes must remain stable during this synchronous copy. The log-key-ID vectors freeze the complete checkpoint wire and body, its 68-byte log signature payload, admitted log SPKI and key ID bytes, and ten positive and negative structural outcomes. Applications still must verify the log signature cryptographically under their admitted log key.

The selected reference admits nonempty opaque checkpoint extension lines, and rejects repeated pairs of name and key ID or hint and names outside the pinned UTF-8 name grammar. It provides bounded encoding, witness-checkpoint authentication, SHA-256 subtree proof verification, response signature verification, a stateless status/body adapter and an authenticated HTTP client helper under an admitted witness key. Applications using this transport supply the log's durable consistency state, origin authorization, application trust policy and HTTP server.

Both `postAddCheckpoint` and `getMonitorCheckpoint` compare signed timestamps with the exact sum `BigInt(at) + BigInt(maxFutureSkew)`. Their caller-supplied inputs remain nonnegative safe JavaScript integers, while the sum can exceed the safe-integer range. The frozen future-skew vectors bind valid ML-DSA-87 signatures to complete monitor and add-checkpoint responses at `at = 9007199254740991`: timestamp `9007199254740993` equals the bound for skew 2 and is accepted; timestamp `9007199254740996` is one second beyond the bound for skew 4 and is rejected. Separate conversion avoids floating-point rounding in either direction. This caller time policy does not change C2SP signature bytes or the published ML-DSA-44 algorithm.

The monitor path helper and HTTP retrieval client admit a log origin only when it is a 1–255-byte C2SP UTF-8 name under Section 3. They hash exactly those admitted UTF-8 bytes for the lowercase origin path, before any GET is sent. Invalid origin strings fail locally, including unpaired UTF-16 surrogates, 256-byte names, Unicode spaces, plus and controls. The monitor-origin vectors pin four admitted paths and six zero-send rejections; composed and decomposed strings remain distinct. The client retains its `MONITOR_HTTP_URL` error class for invalid direct URL inputs, while the path helper uses `MONITOR_ORIGIN`.

An Ed25519 log signature `(R, S)` by the key `A` over the note text is valid if `S < L` and `S * B = R + k * A`, without the factor 8, where `k` is the SHA-512 hash of RFC 8032 modulo `L`. It is invalid if `R` has small order, that is, if `R` is one of the eight points for which `8 * R` is the identity. A log key of small order is refused when it is admitted: for the identity as key, one signature is valid for every checkpoint. Versions of Node differ on both, so this component decides it before the call of `verify`. It drops the sign bit, reduces y modulo `2^255 - 19` and compares it with the five y values of these points, so an encoding that is not reduced is found too. A point of mixed order is accepted as a key and as `R` if the equation holds.

| Entry | Code for a key of small order |
|---|---|
| `parseVerifierKey`, `parseTlogPolicy` | `VERIFIER_KEY` |
| `processAddCheckpoint`, `logSignatureStatus` | `ADD_CHECKPOINT_POLICY` |
| `getMonitorCheckpoint` | `MONITOR_POLICY`, before the request |
| `checkWitnessState` | `WITNESS_RESTORE_SETTINGS` |

A signature with `R` of small order gives the result of every other line that does not verify. There are two kinds of entries. Those that accept a checkpoint, such as `processAddCheckpoint`, `verifyCheckpointPolicy` and `publishCheckpoint`, refuse it if one line of an admitted log key does not verify. Those that compare checkpoints, such as `compareCheckpoints`, `verifyInconsistency` and `checkLogState`, need one valid log line and ignore the others. So every checkpoint that is accepted can be used as evidence of a fork, and a bad line that someone adds does not make evidence useless.

The ed25519-small-order vectors contain 156 cases. They cover the 14 encodings of the eight points as a key and as `R`, keys and `R` of mixed order, each entry with a good line, a line with `R` of small order and a line with a changed bit, and the repair of a stored checkpoint (section 9). They hold parameters and results only. Node makes the test signatures in memory from fixed public scalars, and Python makes them again and finds the points by multiplication by 8.

When the same admitted Ed25519 log key appears more than once in a caller's trusted-key list, `logSignatureStatus` verifies each matching occurrence and retains its authenticated note line once. This keeps `record.monitorNote` parseable after a successful `add-checkpoint` exchange without changing the returned witness signature or accepting an invalid matching log signature. The duplicate-key vectors fix the 6,417-byte valid monitor note and the 6,541-byte historical duplicate-line note; the latter fails `CHECKPOINT_DUPLICATE_SIGNATURE`. Node replays the signed request with one, two and three copies of the same admitted key and checks monitor retrieval over HTTP. Python independently reconstructs the note bytes and verifies the Ed25519 and ML-DSA-87 signatures.

An `add-checkpoint` input can carry 64 distinct verified log signatures under the reference checkpoint envelope limit. The witness retains those 64 lines and adds its own signature, so the corresponding monitor response has 65 signature lines. `parseMonitorCheckpointEnvelope` structurally admits at most 65 lines; `getMonitorCheckpoint` uses caller-admitted log keys and the selected ML-DSA-87 witness key to authenticate the returned note. Preserved unknown signature lines carry no authentication conclusion. The generic checkpoint parser and `add-checkpoint` request retain their 64-line limit; a 65-log-signature request fails before signing, and a 66-line monitor response fails before signature decoding. The monitor-65 vectors freeze an 8,018-byte accepted POST, an 8,142-byte rejected POST, the unchanged 6,218-byte witness reply, a 14,229-byte accepted GET body and a 14,353-byte rejected GET body. Node replays the actual POST and GET with all 64 distinct keys; Python independently derives each Ed25519 key and signature from its test seed, rebuilds every wire byte and verifies the frozen ML-DSA-87 witness signature. This one-line capacity is specific to the selected reference monitor response, not a general C2SP signature-count assignment.

Before issuing a monitor GET, `getMonitorCheckpoint` copies the caller's complete admitted Ed25519 log-key list into private native public keys with each name. It uses that fixed list for the response's signed-note key IDs and log-signature verification. A later replacement of the caller's list or an entry affects only a later GET. An empty, revoked or unreadable list, or a key without native Ed25519 public material, fails with `MONITOR_POLICY` before network I/O; a well-formed but nonmatching key or failing matching signature yields `MONITOR_LOG_SIGNATURE` after a 200 response. The fixed monitor-key vectors carry a complete 6,408-byte signed note, its source digest, both Ed25519 public keys and adjacent trust decisions. Node holds actual GET responses while replacing list members and entry fields; Python independently checks the signed note bytes, both key IDs and signatures and each initial trust decision.

For a known origin, `processAddCheckpoint` captures the complete caller-supplied log-key list as native Ed25519 or ML-DSA-87 public material before comparing signed-note key IDs or verifying signatures. An empty, revoked, unreadable or nonnative list fails with `ADD_CHECKPOINT_POLICY` before signing. An unknown origin still returns 404; a malformed request returns 400; a valid but nonmatching key or invalid matching signature returns 403. Multiple admitted keys and duplicate registrations retain their successful behavior and exact monitor note bytes. The add-log-key policy vectors fix a 206-byte signed request, a 207-byte malformed request, a signature-tampered request, the 6,218-byte witness response and the 6,417-byte monitor note. Node checks all 11 policies and actual 200 and 403 HTTP exchanges; Python independently verifies the Ed25519 log signature, its tampered counterpart, the ML-DSA-87 witness signature and the exact wires.

A log key admitted for an origin may also be a native ML-DSA-87 public key, or a private key reduced to its public key. The pinned C2SP `tlog-checkpoint` text allows its timestamped checkpoint cosignature type to authenticate the log itself, with the origin as the recommended name, and `tlog-cosignature` treats the log owner as a cosigner. The ML-DSA-87 log signature therefore uses the section 3 input without change: `CosignedSubtree` with the admitted key name as cosigner name, the checkpoint origin, start zero, end the checkpoint size, the checkpoint root and the log's nonzero timestamp. Its signature line carries the C2SP key ID of section 6, `key ID || uint64_be(timestamp) || signature`, not the experimental key hint. The witness and the log use the same signature type; the admitted role decides which key is the log key. A line whose name and key ID match an admitted ML-DSA-87 log key must carry exactly 4,635 payload bytes after the key ID, a nonzero timestamp no later than `at` plus the allowed future skew (30 seconds, or the monitor's `maxFutureSkew`), and a valid pure ML-DSA-87 signature with empty context; otherwise the request returns 403 and monitor retrieval fails with `MONITOR_LOG_SIGNATURE`. An ML-DSA-44 signature under an ML-DSA-87 key ID fails the length check. Ed25519 log keys keep their existing verification; the reference produces no Ed25519 signature.

This signature does not cover checkpoint extension lines, which the pinned `tlog-checkpoint` text says SHOULD be empty for this signature type. Counting it for a checkpoint with extension lines would let the witness cosign and republish lines that no log key authenticated. When a checkpoint carries any extension line, a verified ML-DSA-87 log signature is therefore not counted and not retained in the monitor note. The line is verified first: the pinned `tlog-witness` text requires a 403 when a line's name and key ID match a trusted key but its signature fails to verify. A wrong length, a zero or future timestamp or a bad signature therefore rejects the whole note, with or without extension lines and beside any other valid log signature; `processAddCheckpoint` and `processAddCheckpointBytes` return 403 without calling the signer, and `getMonitorCheckpoint` fails with `MONITOR_LOG_SIGNATURE`. An Ed25519 log signature over the complete note text still counts; with no other verified log signature the request returns 403, as for any checkpoint without one.

The extension log line vectors freeze 120 cases: an ML-DSA-44 or ML-DSA-87 log line that is valid, has one flipped bit, is one byte short, or carries a zero or a future timestamp; with and without one extension line; alone and beside a valid Ed25519 log line; at the text and byte add-checkpoint entries and monitor retrieval. Each rejection names an accepted case. The Ed25519 lines are those of the checkpoint-extension vectors. Node replays every wire; Python recomputes the key IDs, signatures, outcomes and monitor notes, and finds that 24 outcomes depend on verifying the line before applying the extension rule.

A log key may also be a native ML-DSA-44 public key, or a private key reduced to its public key, admitted for verification only. Its signature line carries the `tlog-checkpoint` key ID with type `0x06` over the 1,312-byte raw public key, then the timestamp and a 2,420-byte pure ML-DSA-44 signature with empty context over the same `CosignedSubtree` input. The timestamp, future-skew and extension-line rules above apply unchanged. Key IDs and lengths follow the parameter set: an ML-DSA-87 signature under an ML-DSA-44 key ID, an ML-DSA-44 key ID derived under another type byte, and an ML-DSA-87 key admitted for an ML-DSA-44 line all fail, and the request returns 403. The subtree gates, `postSignSubtree`, `postAddCheckpoint` and `getMonitorCheckpoint` accept an external ML-DSA-44 witness key in the same way: they select its line by the `0x06` key ID and verify a 2,420-byte cosignature, and a 4,627-byte subtree response for an ML-DSA-44 witness fails with `SUBTREE_SIGNATURE_LENGTH`. The stateless `/sign-subtree` and `add-checkpoint` services produce signatures, so they admit only an ML-DSA-87 key as `publicKey` and refuse an ML-DSA-44 key there with `NOTE_KEY_SCHEME` before calling the signer. The `previousKey` setting of `add-checkpoint` (section 5) may name an ML-DSA-44 key: the reference then asks the caller's signer for an ML-DSA-44 cosignature, verifies it and returns it. Without that setting ML-DSA-44 is only verified.

If an admitted ML-DSA log key equals the witness's own key, one key could act as both log and witness, and the witness's own checkpoint cosignature would satisfy the log-signature check. `processAddCheckpoint` admits the witness key and compares it with every admitted ML-DSA-87 or ML-DSA-44 log key before verifying any log signature, failing with `ADD_CHECKPOINT_POLICY` without calling the signer; `getMonitorCheckpoint` fails with `MONITOR_POLICY` before network I/O. A witness cosignature line under the witness name never matches a log key admitted under the origin. The structural `assertCheckpointLogSignature` gate accepts the C2SP key ID as the four-byte log key ID.

The ML-DSA-87 log-key vectors freeze 19 complete add-checkpoint requests over a one-leaf tree with their recorded outcomes, the witness responses and monitor notes of the six accepted ones. They cover an ML-DSA-87 log signature alone and beside an Ed25519 one in both orders, the future-skew boundary, a witness cosignature beside a log signature, and rejected wires: a bad signature, key IDs from DER SPKI, the experimental hint or marker `0xfe`, an extension line, zero and future timestamps, another name, an ML-DSA-44 signature, a short signature, an admitted ML-DSA-44 key without a matching line, the witness key admitted as a log key and a witness cosignature alone. Node replays the text and byte entries, monitor retrieval and the structural gate; Python recomputes key IDs and signed inputs, verifies every ML-DSA-87 and Ed25519 signature and rebuilds each outcome and monitor note.

The ML-DSA-44 verify-only vectors freeze 63 cases over a one-leaf tree. Text and byte add-checkpoint entries accept an ML-DSA-44 log signature alone, beside an ML-DSA-87 one and at the future-skew boundary, and reject an extension line, zero and future timestamps, a bad or short signature, an ML-DSA-87 signature under the `0x06` key ID, a key ID under another type byte and an ML-DSA-87 key admitted for the line. Each subtree gate and the HTTP subtree client accept an external ML-DSA-44 witness and reject a bad signature, an ML-DSA-87 signature under its key ID, an extension line, a zero timestamp and an ML-DSA-87 witness key; the response paths also reject a bad response and a 4,627-byte response. `postAddCheckpoint` and `getMonitorCheckpoint` accept an ML-DSA-44 witness and reject bad and ML-DSA-87-sized cosignatures, an ML-DSA-87 key for the line and an ML-DSA-44 witness key also admitted as a log key. Both services refuse an ML-DSA-44 witness key with zero signer calls. The ML-DSA-44 signatures stand for an external log or witness; every signature the services emit is ML-DSA-87. Node replays each entry over the stored wires and loopback HTTP; Python recomputes both key IDs, verifies every signature with pqcrypto ML-DSA-44 and ML-DSA-87 and rebuilds each outcome and monitor note.

`processAddCheckpoint` reads the size returned by `latest(origin)` once after authenticating the log signature. That captured bigint controls the 409 size response, the consistency proof's old-size comparison and `record.previousSize` on 200. A caller-owned getter that changes its later value cannot make the verified old size differ from the returned record. The state-snapshot vectors freeze a 432-byte signed request, the unchanged 6,218-byte successful cosignature response and the exact `8\n` conflict body. Node checks ordinary and changing sizes, an invalid size, signer calls and real 200/409 POSTs; Python independently reconstructs the request proof and verifies both Ed25519 and ML-DSA-87 signatures.

The captured `latest(origin)` size must be a bigint in the unsigned 64-bit range. A negative or larger value fails as `ADD_CHECKPOINT_POLICY` before a response or signer call, rather than producing a 409 body that the matching client rejects. Zero and 2^64−1 are admitted boundaries; a stale request receives their canonical decimal size followed by LF. The state-domain vectors fix both historical malformed conflict bodies, the valid 0, 8 and maximum-size conflict bodies, and the unchanged signed 200 response for size 7. Node checks the local policy failures and the four valid outcomes over real POST; Python independently checks the exact bodies and the signed request and response bytes.

For a nonzero captured state size, `processAddCheckpoint` reads `latest(origin).root` once, requires native 32-byte Buffer material, and copies the root into private storage before returning a conflict or checking the RFC 6962 proof. At size zero it uses the canonical empty-tree root without reading a caller root. Invalid local root material fails as `ADD_CHECKPOINT_POLICY`; a valid but nonmatching 32-byte root leaves the proof result at 422. Ten state-root vectors fix getter read counts, rejected Buffer shapes, nonzero-offset input, unchanged 200/409 bytes and an empty 422 body. Node replays 200, 409 and 422 over HTTP; Python independently rebuilds the signed request and verifies the existing Ed25519 and ML-DSA-87 signatures and response bytes.

A successful `processAddCheckpoint` result is a candidate until the caller atomically compares `record.origin`, `record.previousSize`, `record.previousRoot` and `record.previousTimestamp` with its current state for that origin and persists the new record. The previous root is an independent 32-byte copy of the exact root used for consistency verification; size zero uses an independent copy of the canonical empty-tree root. If the comparison fails, the caller discards the record and does not release the candidate 200 response. The signer callback can already have run, so callers cannot treat the callback as evidence of a committed update. This adapter does not provide a durable store or a transaction; `commitAddCheckpoint` at the end of this section does the steps for a store of the caller. Seven root-CAS vectors freeze two 6,218-byte signed candidate responses and their 206- and 432-byte requests, including same-size root replacement, size change, origin mismatch, zero-size state and a mutated caller root. Node checks candidate, commit and release decisions; Python independently rebuilds RFC 6962 proofs and signed inputs, checks the raw bytes, verifies stored Ed25519 and ML-DSA-87 signatures, and checks the seven state comparisons.

A checkpoint cosignature states that, as of its time, the signed tree is the largest consistent tree its cosigner has observed for the log ([tlog-cosignature v1.1.0](https://c2sp.org/tlog-cosignature@v1.1.0#checkpoint-cosignatures)). A witness that signs size 7 at one time and size 13 at an earlier time contradicts its first statement. `processAddCheckpoint` therefore refuses to sign with a time before the previous checkpoint cosignature for the same origin. This rule follows from the meaning of the cosignature. The MUST in tlog-cosignature covers the tree size only, and neither it nor tlog-witness states an order for timestamps or a status code for this case.

`latest(origin).timestamp` is the time of the latest checkpoint cosignature, a bigint in the unsigned 64-bit range. It is required. `0n` means that the witness never cosigned the log and is valid only with size zero; size zero with a later time means that the witness cosigned the empty tree. The adapter reads the field once, together with size and root, and any other value fails as `ADD_CHECKPOINT_POLICY` before a 409. After the consistency proof verifies and before the signer runs, an `at` below that time throws `ADD_CHECKPOINT_CLOCK`. An equal time is accepted, since times have a resolution of one second. The error is a fault of the witness clock, so the adapter returns no client status for it, and it never raises the signed time to the recorded one. A request that fails for another reason keeps its status.

`record.timestamp` is the signed time and `record.previousTimestamp` the captured one. Size and root alone do not order two refreshes of the same tree: if the later one commits first, the earlier one would still match and move the served time back. Comparing `previousTimestamp` discards it.

Three operating cases follow. A witness that once signed with a clock far ahead cannot cosign that log again until its clock passes the recorded time; the operator decides how to recover, and the adapter has no override. Instances of one witness whose clocks differ slightly can meet `ADD_CHECKPOINT_CLOCK`; the caller may read the state again and repeat the exchange with a later `at`. A caller with an existing store takes the time from its own signature line in the stored `monitorNote`: the line whose name and key hint match the witness, in the eight big-endian bytes after the four-byte hint.

The witness-timestamp vectors freeze 35 exchanges and four commit orders. They cover growth, refresh and the empty tree with a later, an equal and an earlier time, a clock far ahead, the order of each status before the clock error, and every invalid field form. All requests come from the add-checkpoint and zero-root vectors; thirteen ML-DSA-87 responses are new. Node runs the text and byte entries and one loopback exchange; Python derives each outcome and commit decision and verifies the cosignatures.

`record.previousRoot` is the privately allocated 32-byte root used by the proof check, with zero offset and a 32-byte backing store distinct from the returned new root. A zero-size state takes its root from an unexposed canonical SHA-256 empty-tree digest before the signer runs; the same unexposed digest governs a zero-size checkpoint root comparison. Mutating the separate public `emptyTreeHash` export cannot alter either result. Two authenticated 206-byte zero-checkpoint requests distinguish a canonical root and an invalid root. Node checks 200/422 status, exact response bytes, storage identity and mutation during the signing callback; Python independently verifies the Ed25519 log signatures, the stored ML-DSA-87 witness signature and the exact 120-byte signing input.

A signed checkpoint note may carry nonempty opaque extension lines after its first three lines. The parser preserves their exact UTF-8 text and LF separators, rejects malformed UTF-8 and controls below U+0020 other than the LF separator, and keeps the first empty line as the signature separator. The admitted Ed25519 log signature covers the complete note body through its final LF. `add-checkpoint` retains only signature lines that verified under admitted log keys; its monitor record preserves the original note body and therefore the extension bytes. The experimental ML-DSA-87 `CosignedSubtree` signature binds the selected name, origin, range, root and timestamp; that signature alone does not authenticate opaque extensions. A witness-only subtree checkpoint keeps the same valid cosignature after an extension edit, so the subtree gates refuse any checkpoint with extension lines, while an `add-checkpoint` log-signature check rejects the changed note. The subtree extension-line vectors take the two frozen one-extension requests of the checkpoint-extension vectors, whose stored response stays as evidence that the cosignature is unchanged, and the same request without the extension line. All six subtree entries refuse both extension requests with no signer call and no POST, and accept the request without the extension line with the stored response. Node replays every entry; Python rebuilds the requests, verifies the cosignature with and without the extension line and recomputes all 18 outcomes.

The add-checkpoint POST and generic checkpoint parser retain their 1,048,576-byte limit. A successful POST has a minimum seven-byte `old 0\n\n` prefix, so its original checkpoint note is at most 1,048,569 bytes. Verified log signature lines retained in the monitor record are a subset of that note's signature lines and do not increase its length. One selected ML-DSA-87 witness line is at most 6,449 bytes: four UTF-8 prefix bytes, a 255-byte name, one space, 6,188 Base64 bytes for the four-byte key hint, eight-byte timestamp and 4,627-byte signature, and one LF. The monitor sender, streaming GET reader and dedicated parser therefore admit at most 1,055,018 bytes. A one-MiB signed POST with a 255-byte witness name reaches that limit exactly and is retrieved and authenticated over HTTP; one extra GET byte is rejected. This finite bound applies to the selected single-witness monitor response, while generic checkpoint and POST limits remain one MiB. The extension vectors freeze original bytes and independent Node and Python signature verification.

The combined-capacity vectors exercise those two limits simultaneously with 64 distinct verified Ed25519 log signatures and one nonempty opaque extension. The 1,048,576-byte POST has a 1,040,557-byte extension value; the 65-line monitor note is 1,055,018 bytes and authenticates through a real GET. The adjacent 1,048,577-byte POST and 1,055,019-byte monitor note preserve signed-note structure and the final LF, so their rejections test the byte bounds. The additional extension byte invalidates the retained log signatures, but both oversized inputs fail before signature verification. Python reconstructs all request and response bytes and verifies the 64 stored Ed25519 signatures and the stored ML-DSA-87 witness signature.

After `sign` returns in `processAddCheckpoint`, the adapter requires a native 4,627-byte Buffer, fixes its admitted backing, offset and length in a non-tracking view, and copies exactly those bytes into private storage. The same copy is checked under the selected ML-DSA-87 public key and encoded into the 200 response and retained monitor note. A caller-defined `valueOf` or later growth of the returned Buffer cannot make the emitted signature differ from the one verified. An unavailable full range or intrinsic bytes that do not verify fail with `ADD_CHECKPOINT_SIGNER_SIGNATURE`. The signature-snapshot vectors freeze the original 206-byte signed request, the unchanged 6,218-byte successful response, the 6,417-byte monitor note, and a 6,218-byte response with an invalid signature that the older second read could emit. They also cover a nonzero-offset length-tracking Buffer that grows after admission and one that loses the full range. Node checks the direct and real HTTP POST/GET entries; Python checks the frozen request and response bytes, reconstructs the monitor note and witness signing input, and verifies the stored Ed25519 and ML-DSA-87 signatures.

For a nonzero trusted latest size, `processAddCheckpoint` reads `state.root` once, admits a native 32-byte Buffer, fixes its backing, offset and 32-byte extent, and copies that extent into the private root used by conflict handling, consistency verification and `previousRoot`. Growth of a length-tracking source after admission cannot change the copied extent or turn a valid request into a bare `RangeError`; loss of the complete extent fails as `ADD_CHECKPOINT_POLICY` before signing. The zero-size state continues to use the canonical empty-tree root. The state-root extent vectors retain the authenticated 432-byte request, the 6,218-byte successful response and the `8\n` conflict body. Node exercises ordinary and nonzero-offset changing views for 200, 409 and policy errors; Python independently replays the source request, proof and signatures and checks the frozen response and conflict bytes.

Before `processAddCheckpoint` invokes `sign`, it checks the original witness `KeyObject` role and, for a public key, its native prototype. A private key is converted to its public key; both paths use the same native admission as direct cosignature verification. The resulting private canonical ML-DSA-87 public key supplies the four-byte experimental hint and final signature verification. The raw-byte entry delegates to this same admission step. Missing keys, DER bytes, symmetric keys, nonstandard public-key prototypes, Ed25519 keys and ML-DSA-44 keys fail with `NOTE_KEY_SCHEME` and zero signer calls; admitted public and private ML-DSA-87 `KeyObject` values retain the frozen 206-byte request, 6,218-byte response and complete 6,417-byte monitor note. The witness-key preflight vectors freeze both entry paths and the exact signed input. Node checks the signing callback count and full returned bytes; Python compares the 206-byte request with its source fixture, independently reconstructs the signing input and monitor note, verifies the stored Ed25519 and ML-DSA-87 signatures, and checks the case expectations.

Two distinct admitted Ed25519 log public keys may share a four-byte signed-note key ID. The collision vector fixes both SPKIs, the signed 189-byte note and the 196-byte add-checkpoint request. With only the signing key admitted, the request produces one verified 6,218-byte witness response. With both colliding keys admitted in either order, the matching invalid signature yields 403 and no signer call. Node replays both text and byte entries; Python independently derives the shared log key ID, verifies the stored Ed25519 and ML-DSA-87 signatures, and checks the three trust decisions. The signed-note Ed25519 key ID and experimental ML-DSA-87 witness hint remain separate identifiers.

Two ML-DSA public keys of one name may also share the four-byte C2SP key ID, within one parameter set or across ML-DSA-44 and ML-DSA-87. The key ID only selects a line; the admitted key, its signature length and the complete signature decide. The ML-DSA key-ID collision vectors freeze one pair of each kind in 104 cases. With only the signing key admitted as a log key, text and byte add-checkpoint requests return 200. With only the other key, or both keys in either order, the matching line fails under an admitted key and the request returns 403; two lines with the same name and key ID return 400. None of these rejections calls the signer. The witness cases reuse the same colliding keys, so `log.example/mldsa-collision` is the witness name there and the log is `other-log.example/mldsa-collision`. For an external ML-DSA-44 witness, a line or response signed by a colliding ML-DSA-44 or ML-DSA-87 key fails in the subtree gates, both POST clients and monitor retrieval. Each rejection names an accepted case in which the registered key signed. Node replays the stored wires; Python recomputes the key IDs, verifies every signature and rebuilds each outcome.

Before monitor GET, `getMonitorCheckpoint` validates the witness name and admits the original native ML-DSA-87 public or private `KeyObject` to a private canonical public key. It derives the experimental hint and verifies the returned signature under that same admitted material. URL and origin, time, log-key policy, and witness name retain their prior rejection order. Missing, symmetric, DER configuration, Ed25519, prototype-only and shaped keys fail with `NOTE_KEY_SCHEME` without a GET; an ML-DSA-44 witness key is admitted for verification under its `0x06` key ID. A public key whose prototype is nonstandard when supplied is also rejected; a private key is cloned to derive its public key without requiring the original private key's exact prototype. An in-flight change to the caller's original public-key prototype cannot change the result of the already admitted request. Seventeen cases freeze the original 6,408-byte signed monitor note, public and private 200 and 404 responses, request counts and rejected configurations. Node replays a real held GET and normal calls. Python independently reconstructs the 115-byte witness signing input and verifies the stored Ed25519 and ML-DSA-87 signatures.

Both HTTP POST clients capture a privately held canonical ML-DSA-87 public-key copy from a native public or private witness key before sending. `postSignSubtree` retains URL, request, time and witness-name rejection order, then validates the selected checkpoint signature and subtree proof once before its POST. The selected experimental hint and successful response verification use the captured public key. A matching importable DER configuration reaches the selected checkpoint's signature length and time checks before native-key rejection. `postAddCheckpoint` retains URL, time, request and witness-name order and derives its native-key hint once from the captured public key. An importable DER configuration can derive a hint and receive a canonical 409 size response, but a 200 signature requires a native admitted key for authentication. After sending, neither client rereads the caller's key. An external ML-DSA-44 witness key is captured the same way and verified under its `0x06` key ID, so an ML-DSA-44 key now fails the subtree request at its key ID before any POST, and fails an ML-DSA-87 add-checkpoint response after one POST. Twenty-six fixed cases pin the separate 6,527-byte subtree and 432-byte add-checkpoint POST bodies, their respective 6,173-byte and 6,218-byte valid responses, an altered subtree response signature, an authentic 13-to-20 checkpoint response presented to the 7-to-13 add-checkpoint request, conflict bodies and zero-send rejection order. Node replays each case over real loopback HTTP and checks request counts and errors. Python compares each frozen request and response with its named source, reconstructs both signing inputs, verifies the stored ML-DSA-87 signatures and confirms the 13-to-20 response fails against the 7-to-13 request. The selected experimental key hint and the upstream ML-DSA-44 semantics remain distinct.

In the stateless `/sign-subtree` exchange, `processSignSubtree` and `processSignSubtreeBytes` admit the selected native ML-DSA-87 witness key, or the previous key of section 5, once before calling `originKnown` or `sign`. The same privately held canonical public key authenticates the request and the signature bytes emitted in the 200 response. The raw-byte entry delegates to the text path after strict decoding. The existing parse, checkpoint, proof, origin and signer error order remains in force. Thirty source-linked cases compare the original 6,527-byte request and 6,173-byte response for both entries and both key roles. Callback mutation of the original key, invalid local roles, an unknown origin, invalid proof, invalid checkpoint, malformed request, and invalid or short signer output are independently classified. Node checks behavior and call counts; Python independently reconstructs the 6,527-byte request, compares the 6,173-byte response with its frozen source, and verifies the stored signatures.

The exported `verifyConsistency` helper requires the RFC 6962 SHA-256 empty-tree root whenever the old size is zero. For a zero-to-zero comparison, both roots must be that canonical digest and the proof must be empty. For zero-to-nonzero growth, the proof must also be empty, but the helper cannot authenticate the new root from an empty proof; the caller verifies its signed checkpoint separately. The comparison uses an internal digest and a captured native byte comparison, so mutation of the exported `emptyTreeHash` Buffer or a root instance's `equals` method cannot change verification. Nine fixed root/proof cases include adjacent valid and invalid comparisons. Node checks helper results and existing nonzero proof behavior; Python independently rebuilds the empty and one-leaf digests and checks the case expectations.

The exported `verifyConsistency` helper returns `false` when the old root, new root, proof array or a proof node actually used by verification is an active or revoked JavaScript Proxy. A transparent active proof array is rejected as well. It reads the proof array length once, after the proxy and array checks, and that length bounds both the 63-node limit and the range of nodes it admits; a node getter that grows or shrinks the array does not change that range. Within that range, it reads each present proof node once, validates it and computes from that captured sequence; a sparse array with a missing required node returns `false`. Ordinary getters that themselves throw are outside this input rule. The rule concerns the direct boolean helper; `processAddCheckpoint` supplies already parsed proof bytes and a privately admitted state root. Sixteen fixed cases pair ordinary zero-tree and nonzero-growth roots and proofs with proxy, sparse, single-read and length-changing accessor inputs over the same bytes. Node checks the JavaScript results and retains the existing proof-size limit and ordinary proof matrix. Python independently reconstructs the RFC 6962 root and proof bytes and checks the mathematical case expectations; JavaScript input behavior is checked by Node.

### Storing the new state before the answer

The pinned `tlog-witness` text requires a witness to persist the new checkpoint before it responds, and to compare the old size and persist the new checkpoint atomically. Without this, two requests that arrive together can both get a cosignature. The witness then goes back to a smaller tree, or signs two trees that contradict each other. One answer alone does not show the fault. If someone has both cosigned checkpoints, `witnessFaults` (section 9) can show it.

`commitAddCheckpoint(requestBytes, settings, store)` does these steps around `processAddCheckpointBytes` for a store that answers asynchronously. It returns `{ status, body }`, with `contentType` for a 409. The caller supplies two methods:

| Method | Result |
|---|---|
| `read(origin)` | The latest record of the log, or null if the witness never cosigned it. |
| `replace(origin, previous, record)` | True after `record` is durable, or false without a write if the stored state is not `previous`. |

A record has `origin`, `size`, `root`, `timestamp` and `monitorNote`. `previous` has the first four values of the record that was read, and all four must be equal. Size and root alone do not order two refreshes of one tree. `previous` is null if there was no record; `replace` then writes only if there is still none.

The steps are:

1. The request and its log signature are checked. A request that fails here gets its 400, 403 or 404 without a call of the store.
2. `read` gives the state, and `clock()` is read after it. A 400, 409 or 422 is returned, and nothing is written.
3. For a 200, the witness signs and `replace` is called. The 200 is returned only if `replace` returns true, and no later step can turn it into an error.
4. If `replace` returns false, the steps repeat from `read`. A request that lost to another one then usually gets a 409 with the size that is now stored, and its client can continue from there.

`attempts` limits the calls of `replace`. It is 4 by default and at most 16. After the last one the call fails with `ADD_CHECKPOINT_BUSY`. A server can answer 503; a 409 needs a known size, and there is none.

If a method of the store fails, or `replace` returns a value other than true or false, the call fails with `ADD_CHECKPOINT_STORE`. The same code applies if `read` returns a record of another origin or of the wrong form: size and timestamp must be unsigned 64-bit `BigInt` values, the timestamp greater than 0, and the root 32 bytes long and, for size 0, the root of the empty tree. The outcome of a failed write can be unknown, so a server must not send a success for it. A client that repeats its request then gets an answer that fits the stored state. The error does not include the error of the store, which can hold the new record.

The store must meet these conditions:

- `replace` is atomic for each log and durable before it returns true.
- This holds for all processes that serve the same witness key. The function has no lock of its own.
- A method that can hang ends its own call with an error. The function sets no time limit.
- A monitor checkpoint is served from the stored record only.
- The record is kept as the last `replace` left it. After a restore of the store from a copy, the witness MUST call `checkWitnessState` (below) before it answers. Otherwise it can cosign a second tree or a smaller size.

The witness signs before the write, as in `processAddCheckpoint`. The signature of a request that loses the comparison, or whose write fails, is in no answer and no error. The store receives it in `record` and must discard it with a refused write. A signer that keeps its own list of signatures can therefore have one that no client received, also for a tree that contradicts the stored one; `commitThenSign` below avoids this. While the witness changes its key (section 5), both lines are made before the write, and both are returned or neither.

The commit vectors contain 50 cases with a fixed order of the store calls. They cover each status, two and three requests at the same time, two inconsistent trees, equal requests, two logs, a changing clock, faults of the store and the limit of attempts. Node replays each order and checks the answers, the signer calls and the writes. Python derives the same results with its own model. It also runs 5,000 random orders with faults and checks that all released signatures are of consistent trees and that the stored size and time never decrease. The new signatures are ML-DSA-87.

### Storing the new state before the signature

A signer in another process or in hardware can sign and lose its answer. With `commitAddCheckpoint` the state is then still the old one. If a tree that contradicts the signed one comes next, the witness signs it as well and returns a 200. The pinned `tlog-cosignature` text requires that all trees of one log that a cosigner signs are consistent with each other. It has no exception for a signature that no client received.

`commitThenSign(requestBytes, settings, store)` stores the new state first and signs after it. A witness whose signer is outside the process, or keeps its own list of signatures, uses this function. `commitAddCheckpoint` is enough for a signer in the same process, and its store needs one method less. The settings, the statuses, `attempts` and the conditions for `read` and `replace` are the same, with these differences:

- `sign` can return a promise. It is called once for each key after `replace` returned true, and it is never called for a write that was refused or failed.
- The timestamp is chosen before the write, so the stored record and the signature have the same one.
- The record that `replace` gets has no `monitorNote`, because there is no signature yet. The store must keep the note that it has.
- `read` is called again after the signatures are verified. If the stored size is then larger than the signed one, the answer is a 409 with the stored size, and no cosignature is released.
- `publish(origin, record, monitorNote)` is called after that read. It must give true only if it stored the note.

The second `read` must give the new state or a later one. A `read` that fails, or gives no record, a smaller size, an earlier time or another root of the same size, gives `ADD_CHECKPOINT_STORE` and no cosignature. A later record of the same tree, as after a refresh, does not hold the cosignature back.

The function does not check how the store orders the notes. `publish` must store the note unless the log already has a note of a larger size or a later time. It must compare with the stored note and not with the state, because a later request can move the state and get no signature. The note of the earlier request must then still be stored.

A 200 also has `noteStored`. It is false if `publish` failed or did not return true. The cosignature is returned in this case too, because the stored state covers it, and `tlog-witness` lets a witness delay its monitor checkpoint. A server can report a store that never takes a note.

A signer that fails gives `ADD_CHECKPOINT_SIGNER`, and a signature that does not verify gives `ADD_CHECKPOINT_SIGNER_SIGNATURE`. The stored state stays at the new checkpoint. It is then the latest checkpoint that the witness committed to sign, and a 409 gives its size, although no client has a cosignature for it yet. A client that continues from this size with the same tree gets the cosignature. A tree that contradicts it is refused. While the witness changes its key, no line is returned without the other.

The `tlog-cosignature` text also requires that a cosigner which has generated a checkpoint cosignature of one size generates no smaller one for that log later. The function releases no cosignature of a smaller size than the stored state at the second `read`. It does not order the signers, so a slow signer can still make a signature that is not released, after another request got one of a larger size. A caller whose signer must not make such a signature must finish one request for a log before it starts the next, across all processes that use the key.

The function sets no time limit. A signer that does not answer holds its own request only. Until the first note of a log is stored, `processMonitorCheckpoint` answers 404 if its `lookup` gives null.

The commit-then-sign vectors contain 40 cases with a fixed order of the store and signer calls. They cover a lost signer answer followed by another tree, wrong signatures, a state that grows while a signer works, two keys, notes that arrive in another order and faults of the store. The requests come from the commit vectors. Node replays each order. Python derives the same results with its own model and runs 5,000 random orders with faults. It checks that all signatures made are of consistent trees, that the stored state covers each one when it is made, that no cosignature is released after a read that gives a larger size, and that the stored note never goes back. The new signatures are ML-DSA-87.

### Checking the state of a witness after a restore

A witness compares a request with its stored record. If the state store is restored from an old copy, the witness can cosign a tree that contradicts one that it has already cosigned. It can also go back in size without a fork: a late request of an honest client for a smaller size of the same tree then gets a cosignature with a later time. The pinned `tlog-cosignature` text allows neither. It requires that all trees of one log that a cosigner signs are consistent with each other, and that no later checkpoint cosignature has a smaller size. The pinned texts do not say what a witness does after it has lost its state, so the rules below are those of this component.

`checkWitnessState(record, notes, settings, { readTile })` compares the record of one log with checkpoints that the witness cosigned. A witness calls it for each log after every restore of the state store, before it answers a request for that log. It answers no request for the log during this time. `record` is the stored record, or null. The function does not list logs, so a log that is missing in the restored store has to come from the list of logs of the witness itself. `notes` has 1 to 64 checkpoints of the log with a line of this witness, such as the published checkpoint of the log and the copies that monitors have stored. The monitor checkpoint of the witness comes from the same lost store and is no independent source. `settings` has `name`, `publicKey`, `logKeys` and the optional `previousKey` as in `processAddCheckpoint`. Of `previousKey` only `publicKey` is used. `readTile(path)` gives a hash tile of the log, or null. The function signs nothing and writes nothing. The results are defined by this component:

| Result | Meaning |
|---|---|
| `CURRENT` | The tree of the record contains every given checkpoint, and no line of the witness has a later time. The function cannot know of a cosigned checkpoint that is not in `notes`. |
| `BEHIND` | A given checkpoint is larger or later than the record, and all of them are from one tree. `next` is the record to store. |
| `INCONSISTENT` | The given checkpoints and the record are not all from one tree. `conflicts` names what contradicts another one. The witness MUST NOT cosign this log again under this name. |

If `notes` includes the largest checkpoint that the witness has cosigned and the one with the latest time, and the witness then does what the result says, every later cosignature that `commitAddCheckpoint` or `commitThenSign` returns is consistent with all earlier ones, and neither the size nor the time goes back. Without them a restored witness can still do both, and the result is `CURRENT` or a `next` that is too small or too early.

A witness does not know who holds its cosignatures: a client can have one that no log has published. A witness that cannot be sure that it has these checkpoints SHOULD continue under a new name with a new key. If it keeps its name, a later cosignature can contradict one that it cannot see. A new key alone is not enough, because the name identifies the cosigner (section 5).

A checkpoint needs a valid line of `publicKey` or `previousKey` under `name`. This line is the statement of the witness about the tree, so the log lines, the lines of other witnesses and the time of the line do not decide whether the checkpoint counts. A line with the time zero is never valid. One checkpoint with a fault fails the call, and the error names it. All checkpoints must have one origin, and `logKeys` must know it.

The largest tree is that of the largest checkpoint, or of the record if the record is larger. Every other tree must be a prefix of it:

1. Two different roots of one size, of the largest or of a smaller one, show a conflict without tiles. So does a size of zero with a root other than the hash of the empty tree. If there is such a conflict, no tile is read and different sizes are not compared.
2. For each other smaller size, the root is computed from the hash tiles of the largest tree and compared. The tiles must match the root of that tree (section 9), so `readTile` is not trusted. If a tile cannot be read, is missing or is wrong, the other sizes are still compared. A conflict among them gives `INCONSISTENT`, and `conflicts` then does not say that the tree with the fault agrees. Without a conflict the call fails with the first fault in the order of `notes`, with the record last: `WITNESS_RESTORE_READ` or a `TLOG_TILES` error, and there is no result. A read that failed is not repeated in the call.

`next` has the fields of a record. Its size and root are those of the largest tree, and its `timestamp` is the latest of the record and of all given lines of the witness. If that time is in the future, the witness fails with `ADD_CHECKPOINT_CLOCK` until its clock reaches it. A record can have a time above 2^53 - 1, for example from a line that another program signed. `clock()` cannot give such a time, so with this reference the witness key cannot cosign that log again. `monitorNote` is a given checkpoint of the largest tree with only the lines of this witness and of the log keys that verify, each line once. If several have a log line that verifies, it is the one with the latest line of the witness. It is null if no log line verifies in any of them, or if only the record has the largest tree. The store then keeps the note that it has, which can be of a smaller size or missing. `next` is still the record to store, because the line of the witness alone decides that. A null tells the caller that monitors get no checkpoint of this size until the next cosignature, or until a copy with a valid log line is given. An ML-DSA log line of a checkpoint with extension lines is left out, because it does not cover them.

The caller stores `next` with `replace(origin, previous, next)`, where `previous` is the checked record or null. If this returns false, another request has changed the record, and the check has to be repeated.

Each item of `conflicts` has `note`, the place in `notes`, or null for the record. `evidence` is for `witnessFaults` and has two checkpoints: the one at `note` and the one that it was compared with. In step 1 this is the latest one of the same size, or the largest one for a wrong root of size zero, and in step 2 the largest one. Step 1 does not show which of two roots belongs to the largest tree. Two checkpoints of one size are evidence also if the record is the largest tree. `evidence` is null if the record is one of the two, because the record is not signed, or if a wrong root of size zero is that of the largest tree itself. If only the record is named in step 1, the checkpoints can still contradict each other. A second call with null as `record` compares only them and gives this evidence. The result of the first call still holds. The record cannot be dropped in this case, as a log can drop a state that it never signed: `commitAddCheckpoint` signs before it stores, so the witness has probably cosigned the tree of the record. `largest` has the `size`, the `root` and the `note` of the largest tree. A smaller checkpoint with a later time than a larger one is an earlier fault of the witness and does not change the result; `witnessFaults` shows it.

| Code | Fault |
|---|---|
| `WITNESS_RESTORE_SETTINGS` | `notes`, `readTile` or a setting is missing or has the wrong form. |
| `WITNESS_RESTORE_NOTE` | A checkpoint cannot be read or has no valid line of this witness. The error has the place as `note` and the code as `fault`. |
| `WITNESS_RESTORE_ORIGIN` | The checkpoint at `note` has another origin than the first one, or `logKeys` does not know the origin. |
| `WITNESS_RESTORE_RECORD` | The record has the wrong form or another origin. |
| `WITNESS_RESTORE_READ` | `readTile` failed, and no conflict was found. The error has the `path`. |

Log lines have no effect on what the witness knows it has signed. A checkpoint whose only log line does not verify, for example because its `R` has small order, still gives its size, root and time. Only `monitorNote` is then null.

The witness-restore vectors contain 80 cases. They cover each result, a record that is behind in size, in time or in both, one or two forks among the record and the checkpoints, with and without the tiles, the lines of two witness keys, damaged and missing log lines, wrong tiles, and notes and records of the wrong form. The trees, the log lines and all ML-DSA-44 and Ed25519 lines come from earlier vectors, and the new signatures are ML-DSA-87. Node also restores a witness with each of the two commit functions and shows the faults without the check and none with it. Python derives the same results with its own model. It also runs 5,000 random orders of requests, stops, copies and restores, and checks the property above in each one.

## 5. Downgrade and transition

Peers advertise and authorize this experimental profile separately. A peer requiring ML-DSA-87 cannot fall back to ML-DSA-44 or a classical algorithm after an unsupported-profile response.

An eventual upstream-assigned type requires a new explicit adapter and test vectors. Section 4 defines the only subtree HTTP carriage. A response in signed-note form, a response with a timestamp or key-hint prefix, and a request checkpoint with more than one signature are rejected; there is no implicit fallback or second runtime. Existing archived checkpoint notes retain their original bytes and experimental key-hint rules. Replacing a key hint in an old note is not a valid migration. Independent adoption does not require any CertConcord governance or signed control object.

`processAddCheckpointBytes` accepts the original HTTP request body as a native Uint8Array or Buffer. It captures the intrinsic byte length, backing store and offset, fixes that exact view before strict UTF-8 decoding, and delegates valid text to `processAddCheckpoint`; the text entry remains available for callers that already hold authenticated text. Malformed UTF-8, a leading byte order mark that breaks the `old` prefix, and bodies above 1 MiB return 400 before the signer runs. A non-byte input throws `ADD_CHECKPOINT_REQUEST_BYTES`. Missing or noncallable `logKeys`, `latest` or `sign` callbacks, or an `at` value that is not a positive safe integer, throw `ADD_CHECKPOINT_POLICY` at this entry. The 180-byte signed U+FFFD request succeeds; two FF-byte substitutions decode to the same text under replacement decoding but fail here. Thirteen vector cases also cover an overlong sequence, a nonzero-offset byte view, a growing shared backing store, a shadowed length property and a revoked proxy. Growth after admission does not extend the bytes passed to the decoder. Node tests the original bytes through a live POST. Python independently reconstructs the signed request and verifies its stored Ed25519 and ML-DSA-87 signatures. An HTTP listener must pass the original request bytes to this entry before any lossy conversion.

### Changing a key

A log or a witness can change from an old key to a new ML-DSA-87 key and keep its name. The order below is the one that this component tested; the pinned specifications do not define one.

For a log:

1. Each monitor admits both log keys.
2. The log signs each checkpoint with both keys. `commitAppend` does this with the setting `previousKey`, described below.
3. Each witness replaces the old log key with the new one.
4. When every witness that a monitor reads has done so, the monitor removes the old key.
5. When no verifier needs the old key, the log stops signing with it.

A witness's monitor checkpoint holds only the log lines that the witness verified. A witness that admits only the old key therefore drops the new line, and a monitor that admits only the new key fails with `MONITOR_LOG_SIGNATURE`. A monitor that admits only the old key fails in the same way when the first witness that it reads admits only the new one. A verifier that admits both keys accepts a checkpoint that only the old key signed, so the ML-DSA-87 signature adds no protection until that verifier removes the old key.

If the old log key is an ML-DSA-87 key, a log that uses `commitAppend` (section 9) can set `previousKey: { publicKey, sign }`. Each checkpoint that a call gives to `publish` or returns then has a valid line of both keys, with one time. If every call of the log has this setting and the policy of `publishCheckpoint` lists both keys, each checkpoint that the log publishes has a line for a reader that admits only one of the keys. For such a log:

1. The policies that the log gives to `publishCheckpoint` and `collectWitnessLines` list both log keys. `publishCheckpoint` refuses a stored checkpoint without a line of a listed log key, and `collectWitnessLines` sends a witness only the lines of listed log keys.
2. Each process of the log sets `publicKey` to the new key and `previousKey` to the old one. After the last process has done so, a call without entries gives the present size a line of both keys.
3. Only then do the witnesses and the other verifiers replace the old key, in the order above.
4. When no verifier needs the old key, each process removes `previousKey`, and then the policies of the log can remove the old key.

Calls that sign with one key each do not replace this setting. If a call signs with the new key and a later call without entries signs with the old one, the first checkpoint is public with one line, and a reader that admits only the old key refuses it. If another entry is added between the two calls, that size never gets a line of the old key. A process that still signs with the old key alone has the same effect on a reader that admits only the new one.

A log that changes from an ML-DSA-44 or Ed25519 key cannot use this setting, and this component has no function that adds the old line for it. Such a log adds the line itself, before the checkpoint goes to `publishCheckpoint` and to the witnesses. If it cannot do so, every verifier has to admit the new key before the log signs with that key alone.

For a witness, the cosigner name identifies the cosigner, and all hashes that it signs for one log must be consistent. The new key MUST continue the state stored for the old one: `latest` returns the same size, root and time for both keys. The new key then refuses a conflicting tree. A new key that starts with empty state could sign it.

The pinned witness protocol allows cosignature lines from several keys of one witness in a response. `processAddCheckpoint` returns the line of `publicKey` alone by default, and a client or monitor that admits only the old key refuses it. The optional setting `previousKey: { publicKey, sign }` adds a line by the old key, which is an ML-DSA-44 or ML-DSA-87 key under the same witness name. For a witness:

1. The witness sets `publicKey` to the new key and `previousKey` to the old one.
2. Each client and each monitor replaces the old key with the new one.
3. After the last of them admits the new key, the witness removes `previousKey`.

With `previousKey`, both keys sign the same checkpoint with the same timestamp. The response and `record.monitorNote` have the new line first and the old line second, and there is one `record`. A missing, invalid or wrongly sized signature by either key fails the call with `ADD_CHECKPOINT_SIGNER_SIGNATURE` and returns no line. If the second signer fails, the first key has already signed; that signature is not returned and changes no state. A signer that keeps its own record MUST therefore allow the same checkpoint to be signed again.

The call fails with `ADD_CHECKPOINT_POLICY` before any signer runs if the two keys are equal, if their lines would have the same key ID, if the old key is also an admitted log key, or if the old key is an Ed25519 key. A monitor checkpoint has at most 65 signature lines and 1,055,018 bytes. If the second witness line does not fit, for example after 64 verified log lines, the result is 400 without a signature or a state change. The 403, 404, 409, 422 and clock checks come first, so a client with an old size still gets 409.

`processSignSubtree` and `processSignSubtreeBytes` accept the same setting `previousKey: { publicKey, sign }`. A reader that admits only one of the two keys needs subtree signatures of that key, and the pinned text requires that a subtree signature is "from the same witness key that signed the checkpoint". The reference checkpoint of a `/sign-subtree` request has exactly one signature line, and its key ID selects the key:

1. If it is the key ID of `previousKey`, that key verifies the line, and only its `sign` is called. In all other cases the key is `publicKey`, as without the setting.
2. The same key verifies the new signature before the result is 200. A signature of the other key fails with `SUBTREE_SIGNER_SIGNATURE`, or with `SUBTREE_SIGNATURE_LENGTH` if its length differs.

A line of the old key therefore never gets a signature of the new key, and a line of the new key never gets one of the old key. The setting adds one kind of request to those that get a signature: a valid request whose line is of the old key. Without the setting its status is 403. An old ML-DSA-44 key gives a response of 2,420 signature bytes in base64.

The setting is read once, and its form is checked before the request is parsed. The call fails with `SUBTREE_POLICY`, and no signer runs, if the two keys are equal or have the same key ID, if the old key is not an ML-DSA-44 or ML-DSA-87 key, if `sign` is not a function, or if the setting or its key is a proxy. In the byte entry, a body that is too long or not UTF-8 gets 400 first.

These functions keep no state and have no `logKeys`. They cannot see whether the old key is also a log key, which `processAddCheckpoint` refuses. The witness MUST give both functions the same two keys. The signer of the old key belongs to the caller. An ML-DSA-44 key is accepted here only as the old key of a witness that changes to ML-DSA-87; a new witness starts with an ML-DSA-87 key.

When no reader needs the old key, or when the old key is compromised, the witness removes `previousKey` from both functions. A request with a line of the old key then gets 403 again. Subtree signatures that the old key made have no time and stay valid for each reader that still admits this key. Only the removal of the key from the policy of the reader ends that.

The subtree-previous-key vectors contain 47 cases. In 35, one request goes to the text and byte entries, with the setting and without it: lines of both keys and of others, a key ID with the signature of the other key, other faults of a request, signers that give a wrong signature, and wrong settings. In twelve, `collectSubtreeSignatures` asks a witness for a reader that lists the old key, the new key or both. The old key is ML-DSA-87 or ML-DSA-44. All ML-DSA-44 signatures are stored ones of the subtree-collect vectors. Python rebuilds the requests, selects the key with its own rule and derives each result.

A tlog-policy file counts the witnesses that it defines, not key names. If it lists the old and new keys of one witness as two members of a group, that witness has two votes there. The policy is valid and `verifyCheckpointPolicy` applies it as written. To give the witness one vote, the policy author can put both keys in an `any` group and use that group as the member. Such a group still accepts the old key alone, so the author has to remove the old key at the end. While both keys are listed, two sets that meet the quorum can also contain one of them each. For a quorum of two from three witnesses, this lowers the number of keys that two such sets must share from one to zero. A log then gets two inconsistent checkpoints through the policy if the new key does not continue the state of the old one. `quorumIntersection` (section 7) gives this number.

The key-rotation vectors contain 31 cases. Nine combine the keys that sign a log checkpoint with those that a witness admits, each with the results of three monitors. Six check policies and proofs while a log changes its key. Seven count the two keys of one witness, four read a monitor checkpoint after a witness changed its key, and five check the state that the new witness key continues. The old keys are Ed25519 and ML-DSA-44 keys of the tlog-policy vectors with their stored signatures; every new signature is ML-DSA-87.

The witness-key-overlap vectors contain 29 cases of the witness setting `previousKey`. Six succeed: an ML-DSA-44 and an ML-DSA-87 old key, a call without the setting, a state that moves from size one to two, and responses at or next to the two monitor limits. Eighteen are refused with no signer call, and five fail on a signature. Node runs each case through the text and byte entries and reads each success with a client and a monitor that admit one key each. Python rebuilds the requests, responses and monitor checkpoints and derives each outcome. The ML-DSA-44 line is the stored one of the key-rotation vectors.

## 6. Proposed upstream amendment and limitations

The upstream review question is whether another parameter set belongs in the cosignature registry, and, if so, which discriminator and public-key encoding should be assigned. A proposed registered form should reuse the upstream key-hash layout with its actual assigned type; this experiment intentionally claims no free registry value.

C2SP signed-note recommends `key ID = SHA-256(key name || 0x0A || signature type || public key)[:4]` and reserves type `0xff` for signature types without an assigned byte, followed by a longer identifier unlikely to collide (pinned `signed-note.md` v1.1.0 at b2dd9892338af7009733a4575a6da05811ffae6c, sections "Signatures" and "Signature types"). The pinned `tlog-checkpoint.md` applies that formula to ML-DSA-44 with type `0x06` and the 1,312-byte raw public key. The same derivation for ML-DSA-87 under the reserved marker is:

    signature type = 0xff || ASCII("certconcord/tlog-ml-dsa-87/v1")
    key ID = SHA-256(UTF8(name) || 0x0A || signature type || raw_public_key_2592_bytes)[:4]
    verifier key = name + "+" + hex(key ID) + "+" + base64(signature type || raw_public_key_2592_bytes)

The raw public key is the FIPS 204 encoding carried in the SPKI `subjectPublicKey` BIT STRING, not the DER SPKI. `0xff` is the reserved marker, not an assigned type. If C2SP assigns an ML-DSA-87 type byte, that byte replaces the whole signature type above and nothing else in the derivation changes. `mlDsa87C2spKeyID` and `mlDsa87C2spVerifierKey` compute these values. This verifier key is the form for a log, whose own signature lines carry this key ID; section 7 gives the form for a witness. An ML-DSA-87 witness still uses the experimental key hint of section 2, in its checkpoint signature lines, in subtree transport and in `selectMlDsa87Key`; an ML-DSA-87 log line never does.

An identifier does not prove the role in which a signature was made. The signed input of section 3 contains neither the identifier nor a role. If one key signs under one cosigner name both as a log and as a witness, anyone can take a signature made in one role and put the identifier of the other role in front of it. A verifier that admits the key only for that other role then accepts the line for the same checkpoint. ML-DSA-44 has one identifier for both roles, so there the line is accepted without any change. The role comes from the caller that admits the key, and a key MUST serve one role only. `processAddCheckpoint`, `getMonitorCheckpoint` and `parseTlogPolicy` refuse a key that one call or one policy lists in both roles. They cannot see that separate calls admit it in different roles.

The role-identifier vectors contain 35 cases made from seven ML-DSA-87 signatures. Four log entries and eleven witness entries each accept a line under the identifier of its role and refuse the same line under the other one. Two cases carry both lines of one key, and only the right one is retained or counted. Three cases rewrite the identifier for a verifier that admits the key in the other role: two are accepted and show the limit above, and a policy refuses the third because the witness name is not the checkpoint origin. Python derives both identifiers from the SPKI and its raw key, and checks every signature and outcome.

The C2SP key-ID vectors take both public keys from the mixed parameter-set vector. They reproduce its ML-DSA-44 `0x06` key ID from the raw key and fix the ML-DSA-87 key ID and verifier key. Eight derivations fail to reproduce a key ID: DER SPKI in place of the raw key for either parameter set, marker `0xfe`, type `0x06`, `0xff` without the identifier, the identifier without `0xff`, and a name without the LF for either parameter set. Node takes the raw key from its own raw export; Python extracts it from the DER SPKI and recomputes every key ID and the verifier key.

The retained prefix vector covers exact key selection, a prefix subtree and a valid signature. The serialized transport vectors additionally cover the request, checkpoint signatures, raw response, required published log signature and rejected old carriage. Negative cases change origin, range, witness name, root, timestamp, algorithm and signature bytes. They establish encoding and signature semantics, not the necessity of ML-DSA-87, independent operator deployment, or a complete composition security proof. Larger keys and signatures require availability and transport-limit evaluation.

The reviewed editor delta separates checkpoint and subtree cosignature carriage, moves checkpoint key identifiers to the checkpoint specification, requires exactly one witness signature in a subtree request, and requires a log signature on a tiled-log checkpoint. The ML-DSA input structure is unchanged. MTC draft-09 is the selected MTC source. Against the previously evaluated draft-07 it changes no subtree, consistency-proof or subtree cosignature wire format; Section 4.4.3 adds only the precondition that the subtree is valid, which an empty range `[x, x)` satisfies. The pinned editor's copy at `765824546dd7fca5fe784d33d439830e8d5428e5` adds the empty-tree hash check for tree size zero (#385), which the reference already enforces, and adopts the term subtree cosignature (#387) without changing bytes. MTC certificate identifiers do not alter this component's subtree signature input. The C2SP signed-note, tlog-checkpoint, tlog-cosignature, tlog-tiles and tlog-witness sources are pinned to their v1.1.0 release tags at b2dd9892338af7009733a4575a6da05811ffae6c, and `mtc-tlog` to its v0.2.0 tag at 1ccf0a21f3619b210a791c7df2bb5018798cf430. Against the earlier a293183 snapshot the five specifications change references only, without changing signature inputs, type bytes or HTTP carriage; `mtc-tlog` v0.2.0 adds a landmark format that this component does not implement. The wire identifier is unchanged. This component does not implement MTC certificate issuance or path validation.

## 7. Offline verification under a tlog-policy file

C2SP `tlog-policy` is a text file that lists known logs, known witnesses, groups of witnesses and one quorum. It has no release tag, so this section follows the revision pinned in `sources.json` (09f3e519). `parseTlogPolicy` reads such a file and `verifyCheckpointPolicy` applies it to one checkpoint. Both work on local bytes and open no URL. `collectWitnessLines` sends a checkpoint to the witness URLs of a policy, as the last part of this section describes.

### Verifier keys

`parseVerifierKey` reads a signed-note verifier key for a stated role. It splits at the first two plus signs, because base64 can contain one, accepts either case in the hexadecimal ID, requires canonical base64 and the exact key length, and recomputes the ID.

| Key type | Log | Witness |
|---|---|---|
| Ed25519, `0x01` | C2SP key ID | not supported |
| ML-DSA-44, `0x06` | C2SP key ID | C2SP key ID |
| ML-DSA-87, `0xff` and the identifier of section 6 | C2SP key ID of section 6 | key hint of section 2 |

signed-note requires the name and ID of a verifier key to match those in the signature lines and only recommends a formula for the ID. An ML-DSA-87 witness line carries the key hint, so its verifier key carries the hint as well; `mlDsa87WitnessVerifierKey` produces it. A client that computes the ID with the recommended formula, and does not take it from the verifier key, does not select an ML-DSA-87 witness line or refuses its verifier key. If C2SP assigns a type to ML-DSA-87, the ID for that type replaces the key hint of the witness line as well. An ML-DSA-87 key whose ID belongs to the other role fails as `VERIFIER_KEY_ID`. Every other key type, including the Ed25519 cosignature type `0x04`, fails as `VERIFIER_KEY_UNSUPPORTED`; malformed text and an Ed25519 key of small order (section 4) fail as `VERIFIER_KEY`.

### Policy file

The reader follows the pinned syntax: lines end with LF, fields are separated by spaces and tabs, a comment is a whole line, and names are octet strings that are compared without Unicode processing. A name must be defined before use, is a group member at most once in the file, and cannot be `none`. Unreferenced witnesses and groups, a group with one member, `log` and `witness` lines after the quorum, several logs with one name and a policy without logs are all valid.

The following points are choices of this component where the text is open or allows a limit:

- One key listed as both a log and a witness fails as `TLOG_POLICY_KEY_ROLES`. The specification does not forbid it. ML-DSA-44 log and witness signatures share type `0x06`, and the other entry points of this component already keep the two roles apart.
- Two keys with the same name and ID fail as `TLOG_POLICY_KEY_AMBIGUOUS`, since a signature line could not select one of them.
- A policy with an unsupported key type is refused as a whole; no line is skipped. The error is `VERIFIER_KEY_UNSUPPORTED` when the rest of the policy lines are well formed.
- A numeric threshold has no leading zero.
- A policy has at most 64 logs, 64 witnesses, 64 groups and 1,048,576 bytes.

### Checkpoint

The checkpoint passes the envelope checks of section 4, including the limit of 64 signature lines and the refusal of a repeated name and key ID. With one log line, at most 63 witnesses can therefore cosign a single checkpoint. Each signature line whose name and ID match a listed key is then verified, whether or not the quorum refers to that key. Lines of unlisted keys are ignored.

A listed log satisfies the policy when its verifier key name equals the checkpoint origin and its signature verifies under the rules for log signatures in section 4, time included. One such log is enough. An ML-DSA log signature does not cover extension lines and does not satisfy the policy for a checkpoint that has any. A policy without logs fails verification as `TLOG_POLICY_NO_LOG`.

A line of a listed log key that does not verify refuses the checkpoint as `TLOG_POLICY_LOG_SIGNATURE`, also if another listed log has a valid line. If all lines of listed keys verify but no listed log satisfies the policy, the checkpoint fails as `TLOG_POLICY_LOG_SIGNATURE_REQUIRED`. This applies, for example, to a line whose key ID is not the one of a listed key.

A witness line with an invalid signature, a wrong length or a zero timestamp refuses the checkpoint as `TLOG_POLICY_WITNESS_SIGNATURE`. A valid cosignature with a time after `at` plus `maxFutureSkew` (30 seconds by default) or older than `maxAge` is not counted. It appears in `notCounted` with the reason `FUTURE` or `STALE`, so one witness with a wrong clock cannot block the others. `maxAge` is an option of this component and has no default; the policy format has no such field. It applies to witnesses only.

Each witness counts once. A group has witnessed the checkpoint when at least its threshold of members have, and the quorum decides the result. `TLOG_POLICY_QUORUM_NOT_MET` carries the counted and uncounted witnesses. A successful result has the origin, size, root, quorum name, verified logs, and counted and uncounted witnesses; `quorumNone` is true when the policy requires no witness. Extension lines are not part of the result, because witness cosignatures do not cover them.

The tlog-policy vectors contain 24 verifier keys, 64 policy files and 56 checkpoints. Ed25519 and log signatures come from the extension-log-line vectors and colliding keys from the key-ID collision vectors. The witness cosignatures are new; the ML-DSA-44 ones stand for external witnesses. Python expands each file, parses it, verifies the signatures and counts the quorum before it reads the expected outcome.

The tlog-policy-octets vectors contain 11 policy files without a signature. Five have a control octet in a comment, in a name or in place of a separator, and are refused with `TLOG_POLICY_ENCODING`. In three, the octets of a white space character outside ASCII are in place of a separator or alone on a line; they separate nothing, and the file is refused with `TLOG_POLICY_SYNTAX`. In the last three, the URL of a log ends with such octets and is returned with them.

The tlog-policy-mldsa87-log vectors contain nine checkpoints with one ML-DSA-87 log line. Two are valid. Each of the others differs in one point: the signature has a context of one byte or covers the checkpoint text, the signed bytes have another cosigner name, another origin or the start 1, the timestamp is 2^63, or the key ID is made from the DER SPKI. Each signature is correct for the bytes that its case names.

### Intersection of two quorums

A quorum can be met by different sets of witnesses. If two of these sets have no witness in common, a log can show one tree to the first set and another tree to the second. Both checkpoints then pass the policy, although no witness signed two inconsistent trees. The policy text does not forbid such a quorum, and the policy reader accepts it.

`quorumIntersection(policy)` shows how far a policy excludes this. It needs no checkpoint and no network. The result has these fields:

| Field | Content |
|---|---|
| `minKeys` | The least number of listed witness keys that two sets have in common if each of them meets the quorum. |
| `minNames` | The same for key names, or null. |
| `first`, `second` | Two sets that meet the quorum and have only `minKeys` keys in common. |
| `common` | The keys that are in both sets. |
| `quorumNone` | True for `quorum none`. The numbers are then zero and the lists are empty. |

A log that signs two inconsistent checkpoints needs at least `minKeys` of the listed witness keys to sign both of them before both can pass the policy. With the value zero it needs none. Examples for witnesses with one key each:

| Quorum | `minKeys` |
|---|---|
| Any of three | 0 |
| Two of three | 1 |
| Two of four | 0 |
| Three of four | 2 |
| All of three | 3 |

The function gives numbers and no verdict. For a fork that was found, `witnessFaults` (section 9) names the keys. The numbers have these limits:

- They apply to readers that use the same policy. Two readers with different policies can accept checkpoints that have no witness in common.
- They do not say that the witnesses are independent. One operator can have several keys, also under different names, and the policy file does not show it.

A group with a threshold of k from n members shares at least 2k - n members between two sets, and the number is the sum for the members with the lowest numbers. This is exact, because a policy lists each name as a member at most once. Each entry of the lists has the policy name, key name, key ID and algorithm, in the order of the policy file. The two sets are the same for each call: among equal members, the one that the group line names first is taken first.

Several keys of one key name belong to one witness, for example while it changes its key (section 5). `minNames` counts them once. It is exact if one member of the quorum, a witness or a group, holds all keys of that name that the quorum can reach and no other key. If a name is spread in another way, `minNames` is null. Keys that the quorum cannot reach have no effect. `first` and `second` belong to `minKeys` and can have more than `minNames` names in common. `minNames` is meaningful only if the new key continues the state of the old one, as section 5 requires. The function cannot check that.

The quorum-intersection vectors contain 43 policies and four pairs of inconsistent checkpoints. The policies include the two levels of groups of the specification text, cheaper members at each place of a group, unused witnesses and groups, names with several keys, a pair that does not give `minNames`, and the limits of 64 witnesses and 64 groups. Three checkpoint pairs pass `verifyCheckpointPolicy` on both sides: two under policies with the value zero, and one with a witness that signed both. In the fourth pair no witness signed both, and one side fails the majority. Python compares all pairs of minimal sets for policies with up to 12 reachable keys and counts members in a table for the larger ones. The witness keys of the 43 policies are octets from SHAKE256 without a private key. The signatures of the checkpoint pairs are new and ML-DSA-87 only.

### Collecting witness lines

`collectWitnessLines(note, policy, { clock, maxFutureSkew, attempts, keepLines, readTile, signal })` is for a log that needs witness cosignatures on a new checkpoint. It sends the checkpoint to the witnesses of the policy by `add-checkpoint`, adds the lines that verify, and applies the policy to the result.

The checkpoint must have a valid signature of a listed log; otherwise the call fails before any request with the code that `verifyCheckpointPolicy` gives. Without `keepLines`, it must not have a line of a listed witness key, which fails as `WITNESS_COLLECT_LISTED_LINE`: a checkpoint can have only one line for each name and key ID, so a second one would make it invalid. Settings of the wrong type fail as `WITNESS_COLLECT_SETTINGS` and an unusable clock value as `WITNESS_COLLECT_CLOCK`. A request holds the checkpoint text and the verified lines of listed log keys. All other lines stay in the result but are not sent.

Witnesses with the same submission URL are asked together, also if their key names differ. URLs are compared in the form in which the client opens them. Each URL gets at most `attempts` requests. The pinned `tlog-witness` text has no such limit, so it is a choice of this component. It is 4 by default, at least 2 and at most 16.

1. The first request has old size zero.
2. After a 409 with a size that is larger than the old size of the request and not above the checkpoint size, the next request carries the consistency proof from that size. The proof is empty if the size is that of the checkpoint.

A witness can sign a smaller checkpoint of the log between two requests, for example if the log collects lines for several checkpoints at the same time. The size that it reports has then grown, and it is asked again. A witness that reports a little more each time is stopped by `attempts`. With `attempts: 2` it is asked once after the first 409.

If a witness follows the pinned text, all requests and responses arrive in time and the tiles are right, the witness returns its line, with two exceptions: the witness has signed a larger checkpoint of the log, or after the first 409 it moves more than `attempts - 2` times to a size that is not above the checkpoint. After a larger checkpoint the result is `WITNESS_AHEAD`, because the witness must not go back. If a larger checkpoint always follows before a call is complete, no call gets a line while this goes on. This is like the appends that always overlap in section 9. A log avoids it if it finishes one collection before it starts the next.

A failed request is not repeated, also if a response is lost or the witness refuses a proof. After a lost response the witness can have signed the checkpoint. A new call then gets a 409 with the checkpoint size, and after it a new line. `signal` limits the time of all requests together. There is no other time limit.

With `keepLines: true`, `note` can be the result of an earlier call. A log uses it if some witnesses did not answer, because their lines do not have to arrive in one call then. These rules apply to the lines of listed witness keys in `note`:

- All of them are verified before the first request. One bad line refuses the checkpoint, with the code that `verifyCheckpointPolicy` gives.
- A line whose time is not after `clock()` plus `maxFutureSkew` at the start stays, and its key is not asked. Its result is `KEPT`, and it counts for the quorum like a line that is received in this call. This applies also if the policy gives no URL for the witness, or if a response for another key at its address has a line of this key.
- A line with a later time is valid but is not counted yet. Its witness is asked, and a new line takes its place. Without a new line it stays, and the record says why there is none.

Witness lines are never sent to a witness. If all keys at an address have a line that stays, the address gets no request. The call then does not find out whether the witness has gone on to a larger checkpoint. The line that stays is valid also in this case. The other witnesses can have gone on too, and their result is then `WITNESS_AHEAD`. A log that has published a larger checkpoint needs lines for that one, and `publishCheckpoint` keeps the larger one.

The caller stores `note` between two calls. If it is lost, the lines are lost, and a call with the checkpoint of the log alone gets a new line from each witness. The function does not join two notes: lines that are in neither `note` nor a response are missing. It does not check the age of a line, so a client with a `maxAge` can refuse one that stayed for a long time.

The reported size is not trusted. It only selects the proof, which is built from hash tiles that match the signed root (section 9). `readTile(path)` supplies each tile and is called once for each path. If the log has removed a partial tile, the function must return as many hashes from the start of the full tile as the path names. The `readTile` of `createTileReader` (section 9) does this.

Each line is verified before it is added, because `verifyCheckpointPolicy` refuses a checkpoint with one bad line of a listed key, even if the other lines meet the quorum. A bad line of one key does not remove a valid line of another key in the same response. A response is limited to 65,536 bytes, which is about ten ML-DSA-87 lines for one URL. Redirects are not followed.

`clock()` returns the current time in seconds. It is read at the start, when a response with status 200 arrives and again for the final policy check, so a line that a witness signs long after the start is not refused as a future one. A clock can be set back during a call, for example when the system corrects its time. Each read therefore gives the largest value that this call has read so far. A log line that is accepted at the start is then accepted at the end, and no received line is lost. The value is not used by another call, and the result does not contain it.

If one value is too large, the limit for later times moves by the same amount for the rest of the call. A line that `ADD_CHECKPOINT_RESPONSE_TIME` would refuse is then added, and `quorumMet` is the result at that larger time. A check of `note` at a smaller time does not count a witness line that is after its limit, and refuses the note if this applies to the log line. The same check succeeds when the time of the lines is reached.

`clock` is synchronous. If it throws, the call fails with that error. If it gives a value that is not an integer from 0 to `2^53 - 1`, such as a promise, the call fails with `WITNESS_COLLECT_CLOCK`. At the first read, no request has been sent. At a later one, the lines received so far are not returned, although their witnesses have signed. A new call gets a new line from each of them.

`signal` is required, because a witness might never answer. When it fires, the call returns with the lines received so far. The call does not stop at the quorum.

A policy file gives no preference to the order of its lines. As a rule of this component, witness lines are added in that order, so the order of arrival does not change the result. A line that would exceed 64 signature lines or 1,048,576 bytes is left out.

If the checkpoint then does not satisfy the policy, but would with all received lines, the lines are chosen again. The new lines that the quorum needs are taken first, and the others are added in policy order while they fit. Lines that are in `note` already need no space and are not removed. The set for the quorum is found as follows:

1. The set with the fewest new lines is used, and of two such sets the one with fewer bytes. If this set does not fit, the one with the fewest bytes is used, and of two such sets the one with fewer lines.
2. If the members of a group are equal in this, those that the group lists first are used.
3. If neither set fits, the first choice stays. When the limits of lines and of bytes are both in the way, a third set can fit that is not found.

With `keepLines`, a line that an earlier call added can take the space of one that the quorum needs. Without `keepLines` and with the checkpoint that has no witness lines, all lines are chosen again.

The result has the new checkpoint in `note`, the policy result in `verified`, the flag `quorumMet`, and one record for each witness of the policy. A quorum that is not met is a result, not an error. A record has the result `ADDED` or `KEPT`, a code of the `add-checkpoint` client or of the tile functions, or one of these codes:

| Code | Meaning |
|---|---|
| `WITNESS_NO_URL` | The policy gives no URL. |
| `WITNESS_URL` | The URL is not usable. |
| `WITNESS_NETWORK` | The exchange failed below HTTP. |
| `WITNESS_ABORTED` | The signal fired first. |
| `WITNESS_SIZE_ZERO` | The first 409 reports size zero, which the request already had. |
| `WITNESS_AHEAD` | A 409 reports a size above the checkpoint size. |
| `WITNESS_CONFLICT` | The reported size did not grow, or the last request also got a 409. |
| `WITNESS_TILE` | `readTile` failed. |
| `WITNESS_PROOF_LIMIT` | The proof has more than 63 hashes. |
| `WITNESS_NO_SPACE` | The line does not fit in the checkpoint. |

The function does not decide when the log publishes the checkpoint; `publishCheckpoint` (section 9) does this. It stores no state, does not repeat a failed exchange and sets no TLS policy.

The witness-collect vectors contain 44 cases with scripted loopback witnesses. The quorum is met in 35 and not met in five, and four are refused before any request. Node replays the scripts and checks each request, tile read, record and checkpoint. Python derives the same results from the scripts and the stored signatures. The ML-DSA-44 and log lines come from the tlog-policy and key-rotation vectors, and the new witness signatures are ML-DSA-87. One case sets `attempts: 2`.

The witness-collect-overlap vectors contain 22 cases of the later requests for a tree with 20 entries. In 21 the size that one witness reports grows, stays, goes back or passes the checkpoint, a response is lost, a proof is refused, or the signal fires. In the other one there are two witnesses, and a smaller checkpoint is signed at one of them. Python derives the same results. It also runs 5,000 random orders of collections at one witness and checks the condition above for each one. The signatures are ML-DSA-87.

The witness-collect-keep-lines vectors contain 33 cases of such calls. Two of them do not set `keepLines` to true and are refused. The others cover lines that stay, lines of later times, bad lines, two keys at one address, the signal, a full checkpoint and lines that were lost. ML-DSA-44 lines come from the tlog-policy vectors, and the new signatures are ML-DSA-87. Python derives the same results. It also runs 5,000 random series of calls and checks that no line is lost, that no bad line is added, and that the quorum of all witnesses is met when each has answered once.

The line-limit-quorum vectors contain 47 cases in which most checkpoints have no space for all lines, 28 with `collectWitnessLines` and 19 with `publishCheckpoint` (section 9). They cover both limits, lines that are in the checkpoint already, groups in a group, and each of the three notes that `publishCheckpoint` can use, now and at a later time. The Ed25519 and ML-DSA-44 lines come from earlier vectors, and the new signatures are ML-DSA-87. Python derives the same results, and compares its choice of lines for 20,000 random policies with a search over all sets of witnesses.

The witness-collect-clock vectors contain 46 cases, and each one lists the values of its clock. Ten compare a steady clock with one that goes back or gives one value that is too large. In 18 the clock throws or gives a value that is not a time, at the start, at a response or at the end. In two it gives zero or the largest value. The other 16 set `maxFutureSkew` to 10 or 40, with a line at the limit and one second after it, for a line in `note`, a received line, the final check and the log line. Python derives the same results. It also runs 20,000 random calls and checks that none fails because of a clock that goes back. The signatures are ML-DSA-87.

The witness-collect-clock-keep vectors contain 20 cases with `keepLines: true`, and in 19 of them a line stays. The clock goes back at a response, at the end or both, is ahead once, or gives a negative value. Two witnesses at one address share one read. A connection that is lost or a 409 is no reason to read the clock. A line that stays is not replaced by a newer one in the response for another key. Python derives the same results. It also reads the clock in ten wrong ways, only with `keepLines` or only if a line stays, and each one changes named cases. All lines come from earlier vectors.

### Collecting subtree signatures

A witness signs a subtree only on request, by `sign-subtree` (section 4). The reference checkpoint in the request must have exactly one signature, from a key of the witness that is asked. A checkpoint with the lines of several witnesses is therefore not a valid request to any of them, and each witness needs its own.

`collectSubtreeSignatures(note, policy, { start, end, clock, maxFutureSkew, readTile, signal })` sends these requests for one subtree to the witnesses of a policy. `note` is a checkpoint that already has their lines, such as the result of `collectWitnessLines`. The caller selects the subtree. The checkpoint must have a valid signature of a listed log and no extension lines. It does not need to meet the quorum, which `verifyCheckpointPolicy` checks.

These steps come before the first request, and a fault in one of them fails the call:

1. The log signature is checked, with the code `SUBTREE_COLLECT_LOG_SIGNATURE`.
2. The range must be a valid subtree that ends within the checkpoint, with the code `TLOG_TILES_RANGE`.
3. `readTile(path)` supplies the tiles, once for each path. The subtree hash and its proof are built from tiles that match the signed root (section 9). A failed read gives `SUBTREE_COLLECT_TILE`, whose `cause` is the thrown value, and a signal that fires before the reads end gives `SUBTREE_COLLECT_ABORTED`.
4. The proof can have at most 63 hashes, the limit of a request, with the code `SUBTREE_COLLECT_PROOF_LIMIT`.

Settings of the wrong type fail as `SUBTREE_COLLECT_SETTINGS`. An unusable clock value fails as `SUBTREE_COLLECT_CLOCK`, also if it occurs after a request.

Each witness key then gets one request with the checkpoint text and the line of that key only. Two keys at one address get two requests. The line is verified right before its request, with the time that `clock()` returns then, because reading the tiles can take long. A line that is too late for the limit of section 4 gives `CHECKPOINT_FUTURE` for its witness only. The log line in step 1 has the same `maxFutureSkew`. The response is a signature without a name, a key ID or a time. It is verified under the key that was asked, over the origin, the range and the subtree hash with timestamp zero, so the signature of another witness or a checkpoint signature is not accepted. Redirects are not followed and a failed exchange is not repeated. `signal` is required. When it fires during the requests, the signatures received so far are returned.

The result has these fields:

| Field | Content |
|---|---|
| `subtree` | The origin, the range and the subtree hash. |
| `signatures` | The verified signatures in policy order, each with the policy name, key name, key ID and algorithm of its witness. |
| `quorumMet`, `quorumNone` | The quorum of the policy applied to these signatures. |
| `witnesses` | One record for each witness of the policy. |

A record has the result `SIGNED`, a code of the `sign-subtree` client, or one of these codes:

| Code | Meaning |
|---|---|
| `WITNESS_NO_URL` | The policy gives no URL. |
| `WITNESS_URL` | The URL is not usable. |
| `WITNESS_NO_LINE` | The checkpoint has no line of this key, so no request is possible. |
| `WITNESS_NETWORK` | The exchange failed below HTTP. |
| `WITNESS_ABORTED` | The signal fired first. |

`SUBTREE_HTTP_STATUS` comes with the status. Support for `sign-subtree` is optional for a witness, and an unknown origin also gives 404, so a record states the status without a reason. The result has no time, because a subtree signature has none.

The use of the quorum for subtree signatures is a rule of this component. The `tlog-policy` text specifies only how to validate a checkpoint. `quorumMet` does not replace the cosigner requirements of an MTC relying party.

`verifySubtreeSignatures({ origin, start, end, root }, signatures, policy)` checks such signatures offline and gives the same quorum result. It checks signatures only: it does not show that the root belongs to a checkpoint or that a log signed one. Each signature names its key by `keyName` and `keyIDHex`. The rules follow those for the lines of a checkpoint:

- An origin that is not the name of a listed log fails as `SUBTREE_SIGNATURES_ORIGIN`.
- A listed key whose signature does not verify fails as `SUBTREE_SIGNATURE`, even if the other signatures meet the quorum.
- Two signatures for one key name and key ID fail as `SUBTREE_SIGNATURES_DUPLICATE`.
- A key that is not in the policy is not counted. It is listed in `notListed`, and its signature is not checked.

A list of more than 64 signatures fails as `SUBTREE_SIGNATURES_LIMIT`, and other wrong input as `SUBTREE_SIGNATURES_INPUT`.

A policy file admits only ML-DSA witness keys, and each of them can sign subtrees. An MTC standalone certificate needs more than these functions check. Its cosigner names have the form `oid/1.3.6.1.4.1.N`, and ML-DSA-87 cosigners are outside the `mtc-tlog` profile.

The subtree-collect vectors contain 52 collections with scripted loopback witnesses and 17 offline checks. They include a subtree that is the whole tree, ranges that are not aligned or end after the checkpoint, proofs of 63 and 64 hashes, signatures for another range, origin, tree and witness, a witness that answers with its checkpoint signature, two keys at one address and a signal during the tile read and between two responses. Python derives each request, tile read, record and quorum. New signatures are ML-DSA-87; the ML-DSA-44 lines and signature come from the mldsa44-verify-only vectors.

## 8. Offline inclusion proofs in tlog-proof files

C2SP `tlog-proof` puts the index of a log entry, its Merkle inclusion proof and a signed checkpoint in one text file. With that file, a leaf hash and a policy, a verifier can establish offline that the entry is in the log and that enough witnesses cosigned the tree. The format has no release tag; this section follows the revision pinned in `sources.json` (09f3e519).

### Reading a file

`parseTlogProof` takes the bytes of a file and returns the index, the proof hashes, the checkpoint text and the extra data. It requires strict UTF-8, the exact first line, at most one `extra` line, an unsigned 64-bit index without leading zeros, canonical base64, 32-byte hashes and a checkpoint that passes the envelope checks of section 4. A file has at most 2,097,152 bytes; its checkpoint keeps the limit of 1,048,576 bytes.

A proof has at most 64 hashes. A checkpoint size can be as large as 2^64-1, and a path in a tree of more than 2^63 leaves can have 64 hashes. The limit of 63 hashes for the requests in section 4 is unchanged.

Parsing verifies nothing. An application may need the extra data to compute the leaf hash, for example when it holds a VRF proof, so the data is available before verification. Its field is named `unauthenticatedExtra` because no signature or hash in the file covers it. The value is `null` without an `extra` line and has zero bytes when the line is present and empty.

### Verification

`verifyTlogProof` takes a parsed file, a 32-byte leaf hash, a parsed policy and the time settings of section 7. How an application derives the logged record is outside the format, so the function takes a hash and not a record; `tlogLeafHash` computes the RFC 6962 leaf hash of record bytes. The checks run in this order:

1. The checkpoint satisfies the policy of section 7, with the errors of that section.
2. The index is below the checkpoint size; otherwise the error is `TLOG_PROOF_INDEX_RANGE`.
3. The inclusion proof leads from the leaf hash to the checkpoint root; otherwise the error is `TLOG_PROOF_INCLUSION`.

An inclusion proof for index `i` is the subtree consistency proof of `[i, i + 1)`, so the reference uses the verifier of section 4 for both. A proof with a missing or an additional hash fails. The result is the index and the result of section 7. It does not contain the extra data.

### Writing a file

`formatTlogProof` writes a file from an index, hashes, a checkpoint and optional extra data. It checks the structure and that the index is below the checkpoint size. It does not verify the checkpoint signatures or the inclusion proof. Empty extra data is refused, since the format omits the line when there is none.

The tlog-proof vectors contain 80 verifications, 36 parsed files and 11 formatted files. They cover every index of trees with 1 to 8 and 13 leaves, trees of 2^63, 2^63+1 and 2^64-1 leaves with chosen sibling hashes, altered leaves, indexes and proofs, and each error above. The checkpoints of size 7 and 13 come from the add-checkpoint vectors. The other log signatures are new ML-DSA-87 signatures. Python parses the files, applies the policy and checks inclusion with RFC 9162 Section 2.1.3.2.

### Renewing a file under a new log key

A file is only as good as the keys that signed its checkpoint. When a log changes from an ML-DSA-44 or Ed25519 key to an ML-DSA-87 key and a verifier removes the old key from its policy, each file with only a line of the old key fails with `TLOG_POLICY_LOG_SIGNATURE_REQUIRED`. The entry is still in the log, so the holder of the file can move it to a later checkpoint:

    const { file, previous, renewed } = await renewTlogProof(parseTlogProof(oldBytes), leafHash, oldPolicy, {
      checkpoint, policy: newPolicy, at, readTile });

`checkpoint` is a signed checkpoint of the same log, and `readTile` gives the hash tiles of its tree (section 9). The function signs nothing. The checks run in this order, and no tile is read before the first four are done:

1. The old file is valid for `leafHash` under `oldPolicy`, as in `verifyTlogProof`. An error of this step has `part: 'previous'`.
2. The new checkpoint satisfies `newPolicy`, with `at`, `maxFutureSkew` and `maxAge`. An error of this step has `part: 'renewed'`. `maxAge` does not apply to the old file.
3. The origins are equal, and the new size is not smaller than the old one.
4. If the sizes are equal, the roots are equal.
5. If the new tree is larger, its tiles give the old root at the old size.
6. The tiles give the inclusion proof of the entry in the new tree. The new file is written, parsed again and verified under `newPolicy`.

`file` has the bytes of the new file, with the same index. The extra data is copied and is still not authenticated. A line with extra data of zero bytes is left out, since the format has no such line. `previous` and `renewed` are the results of section 7 for the two checkpoints, with the index.

| Error | Meaning |
|---|---|
| `TLOG_PROOF_RENEWAL_SETTINGS` | `readTile` is not a function. |
| `TLOG_PROOF_RENEWAL_ORIGIN` | The checkpoints have different origins. |
| `TLOG_PROOF_RENEWAL_SIZE` | The new checkpoint is smaller than the old one. |
| `TLOG_PROOF_RENEWAL_FORK` | The new tree does not continue the old one. The error has `evidence`. |
| `TLOG_PROOF_RENEWAL_TILE` | `readTile` failed. The error has the `path` and the `cause`. |
| `TLOG_TILES_LENGTH` | A tile has a wrong length, or `readTile` gave none. |
| `TLOG_TILES_ROOT` | A tile does not belong to the new tree. |
| `TLOG_PROOF_ENCODING` | The new file would have more than 2,097,152 bytes. |

Only `TLOG_PROOF_RENEWAL_FORK` accuses the log. Without steps 4 and 5, a fork that does not change the entry itself would give a valid file and nobody would see it. `verifyInconsistency` (section 9) checks the evidence, under a policy that lists the log keys of both checkpoints. A policy with only one of the keys is not enough, unless that key signed both. The evidence is as strong as the weaker signature: once the old algorithm can be forged, anybody can make an old checkpoint that accuses the log.

What a renewal does and does not give:

- Renew while the old algorithm is still trusted. After that, step 1 proves nothing, and `previous` has no value either.
- The new file shows that the entry is in the tree of the new checkpoint. The witness lines of the old checkpoint are not carried over, since the format has no place for them, and their times are only in `previous`. Lines that the new checkpoint has stay in the new file. It shows a time only if a witness line of the new checkpoint that was counted gives one. A holder who needs an earlier time keeps the old file too, and protects it by other means before its algorithm fails.
- `newPolicy` decides what the new file relies on. If it accepts a checkpoint with only an Ed25519 or ML-DSA-44 log line, the file may not have moved to ML-DSA-87. A policy that lists both log keys, as is natural while a log changes its key, accepts a checkpoint whose only log line is of the old key. The call then succeeds, and the new file still needs the old key. `renewed.logs` and `renewed.witnesses` have the algorithm of each line that was counted. A witness line that verifies but is outside the time limits is in `renewed.notCounted`.
- A log that also changes its origin is not covered.

A renewal reads each tile once, one after the other, and copies it. It needs at most 7 tiles for a tree of fewer than 2^24 entries, and at most 22 for any size. The function has no time limit of its own: a limit is up to `readTile`.

The tlog-proof-renewal vectors contain 83 cases in trees of up to 70,000 entries, and of 2^63+1 and 2^64-1 equal entries. In 39 a file is renewed, ten of them with a stored ML-DSA-44 or Ed25519 line or with lines of both keys. Ten are forks with evidence. The others have an old file or a new checkpoint that does not pass, a smaller tree, another origin or a tile with a fault. Each case lists the tiles that were read. Python writes both files itself and derives the same results. All new signatures are ML-DSA-87.

## 9. Proofs and entries from tlog-tiles files

A C2SP `tlog-tiles` log publishes its Merkle tree as static files of up to 256 hashes. Entry bundles hold the log entries themselves. This section covers both kinds of file of the pinned `tlog-tiles` v1.0.0. From hash tiles and a verified checkpoint, the reference builds the inclusion proof of a `tlog-proof` file (section 8) and the proofs that `/sign-subtree` and `add-checkpoint` requests carry (section 4). It also returns log entries after it has checked them against the tree, and makes the files that a log writes for new entries. It works on bytes that the caller has fetched, after HTTP content decoding, or has read from the store of the log. It opens no connection. Only `commitAppend`, for the log itself, signs, with a signer that the caller supplies. Pruning is outside this section.

### Tile paths

`formatTilePath` and `parseTilePath` convert between a path such as `tile/0/x001/x234/067.p/112` and its level, index and width. The path is relative to the URL prefix of the log. A level is 0 to 63, and a partial width is 1 to 255. Leading zeros, a leading `x000` element and widths 0 and 256 fail as `TLOG_TILES_PATH`. An index is below 2^56, since no tree with a 64-bit size has a larger one.

### Required tiles

`requiredTiles` takes a tree size and a leaf range `[start, end)` and lists the tiles that the proof needs. The range must be a valid subtree within the tree; otherwise the error is `TLOG_TILES_RANGE`. An entry `i` is the range `[i, i + 1)`, and an earlier tree size `m` is the range `[0, m)`.

Every listed tile belongs to the given tree size. The root of an earlier size is computed from these tiles as well, because `tlog-tiles` forbids fetching partial tiles that no verified checkpoint requires. The list is empty for an empty range and for the whole tree, whose proofs are empty.

### Building a proof

`subtreeProofFromTiles` takes the size and root of the tree, the range and the tiles. The size and root MUST come from a verified checkpoint; the function cannot check that. It returns the hash of the range and its subtree consistency proof. `inclusionProofFromTiles` and `consistencyProofFromTiles` are the forms for one entry and for an earlier size.

Every hash of a result is authenticated against the root:

1. The partial tiles of a tree hold exactly the hashes that form its root. The computed root must equal the given one.
2. Each full tile must hash to its entry in a parent tile that has already been checked.

A failure is `TLOG_TILES_ROOT`. In the second step the error has the `path` of the tile that does not match its parent. In the first step it has none, because the root does not show which tile is wrong. `TLOG_TILES_MISSING` and `TLOG_TILES_LENGTH` report a listed tile that is absent or has a wrong length, and `TLOG_TILES_UNREQUESTED` a tile that is not on the list.

A log may delete a partial tile once the full tile is available. A full tile of 8,192 bytes is therefore accepted in place of a listed partial tile, under its own path. Only the hashes within the partial width are used. The others are not authenticated and do not affect the result.

A proof can have more hashes than a request admits. The first entry of a tree with 2^63+1 leaves has a proof of 64 hashes, which a `tlog-proof` file can hold and a `/sign-subtree` request cannot. The functions of this section return such a proof, and the request encoder refuses it.

The tlog-tiles vectors contain 28 paths and 109 proofs. Trees with up to 70,000 numbered records cover the tile boundaries at 256 and 65,536 leaves, and trees near 2^63 and 2^64 leaves use chosen tile entries. Changed, swapped, missing and unlisted tiles and wrong lengths have fixed errors. No new signature is involved. Python rebuilds each tile, computes the proofs of the record trees from the leaf hashes and verifies every proof with the steps of MTC draft-09 Section 4.4.3.

### Reading entries

`formatEntriesPath` and `parseEntriesPath` convert between a path such as `tile/entries/x001/x234/067.p/112` and its index and width, with the rules for tile paths above.

`requiredEntryFiles` takes a tree size and a range `[start, end)` of entry indexes and lists the entry bundles that hold the range and the hash tiles that authenticate them. The range need not be a valid subtree. Every listed file belongs to the given tree size. An empty range needs no file.

`entriesFromTiles` takes the size and root of a verified checkpoint, the range and the files. It returns each entry of the range with its index. It first checks the hash tiles against the root as described above. Then it compares the RFC 6962 leaf hash of every entry in the listed bundles with the level 0 tile. This includes the entries of a bundle that lie outside the range, although only the range is returned. Nothing is returned if any check fails.

A bundle is a sequence of entries, each after its length as a big-endian uint16. An entry can be empty. A bundle with another number of entries than its width, a cut entry or bytes after the last entry fails as `TLOG_TILES_ENTRIES` with its `path`. An entry that does not match its leaf hash fails as `TLOG_TILES_ENTRY_HASH`, with the `path` of the bundle in the list of `requiredEntryFiles`, also if the full file was given in its place, and the `index` of the entry.

A full bundle is accepted in place of a listed partial one, as for hash tiles. It must hold exactly 256 well-formed entries. The entries after the partial width are not authenticated, are not returned and do not affect the result.

A full bundle can have 16,777,472 bytes. The caller therefore has to limit the length of the range. `readEntries`, described below, limits the size of each response after decoding; a caller with another client has to do this itself.

A monitor that follows a log MUST also verify that each new checkpoint is consistent with the one it verified before. `compareCheckpoints`, described below, makes this check. After it, the monitor reads the entries `[m, n)`, where `m` is the old size and `n` the new one. Authentic entries under a new root alone do not show that the older entries are unchanged.

The tlog-entries vectors contain 11 paths and 62 ranges in trees of 0 to 70,000 entries and of 2^63+1 and 2^64-1 leaves. They include ranges that start or end inside a bundle, entries of 0 and 65,535 bytes, a changed length after which the bundle still has 256 entries, and each error above. Python rebuilds every file and computes the roots of the smaller trees from the entries.

### Fetching the files

`createTileReader(prefix, { signal })` reads tiles and entry bundles from the URL prefix of a log. It checks no hash. What it returns means nothing before a function of this section, or one that takes `readTile`, has checked it against a signed root.

- `readTile(path)` gives the hashes that the path names. It is the `readTile` that `compareCheckpoints`, `compareWitnessViews`, `collectWitnessLines`, `collectSubtreeSignatures`, `checkWitnessState` and `publishCheckpoint` take.
- `readEntries(path)` gives `{ path, bytes }`, where `path` is the file that the log served. The caller puts the bytes under this path into the map for `entriesFromTiles`.

The pinned `tlog-tiles` text says that clients "MUST NOT fetch arbitrary partial tiles without verifying a checkpoint with a size that requires their existence, and MAY fetch the full tile in parallel as a fallback". Choosing the paths is the duty of the caller. `requiredTiles` and `requiredEntryFiles` list those that a verified checkpoint needs, and the functions that take `readTile` ask for no others. The reader sends one request for each call. If a partial file gets the status 404 or 410, it sends one more, for the full file:

| Status | Partial file | Full file |
| --- | --- | --- |
| 200 | returned | returned |
| 404, 410 | the full file is requested | `TILE_READER_STATUS` |
| any other, also 403, 500 or a redirect | `TILE_READER_STATUS` | `TILE_READER_STATUS` |

From a full tile, `readTile` returns the first hashes, as many as the path names. A full bundle is not cut, because its entries have no fixed length; `entriesFromTiles` uses the ones that it needs. A log therefore has to answer 404 or 410 for a partial file that it removed. The status 403 can also mean that access is refused, so it is an error.

A function that takes `readTile` or `readFile` can ask for a file while it still needs the bytes of an earlier one. Each call of these two therefore gives a Buffer of its own, and the caller does not change it before the function ends. With one buffer for all files, good tiles can be refused. `publishCheckpoint`, `checkLogFiles` and `renewTlogProof` are the exceptions: they copy each file before they ask for the next one. `createTileReader` gives a new Buffer in each call.

The reader follows no redirect, repeats no request and keeps no file. A tile must have exactly 32 octets for each hash of its width. An entry bundle can have at most 65,537 octets for each entry, which is 16,777,472 for a full one. The octets are counted after decoding while they arrive, and the reader stops at the first one over the limit. It sets no time limit. `signal` is required, ends all reads of this reader and is the only way to end a response that does not go on.

| Error | Meaning |
| --- | --- |
| `TILE_READER_SETTINGS` | `prefix` is no HTTP or HTTPS URL, or has a user, a query or a fragment, or `signal` is no `AbortSignal`. |
| `TILE_READER_PATH` | The path is not that of a tile for `readTile`, or of an entry bundle for `readEntries`. No request is sent. |
| `TILE_READER_STATUS` | The log gave another status than 200, in `status`. |
| `TILE_READER_LENGTH` | A tile has another length, or an entry bundle is over the limit. There is no fallback. |
| `TILE_READER_NETWORK` | There is no complete response, or its content coding is damaged. |
| `TILE_READER_ABORTED` | `signal` ended the read. |

The last four have the `path` of the file that failed. If the partial file is gone and the full one fails, this is the path of the full one, and the caller gets no other result.

The tile-client vectors contain 109 cases with a log on the local host, and list each request. They have every status of the table for the four kinds of file, failures of the full file, lengths at and next to the limits, a small gzip body that is too long after decoding, a response without an end, and paths and prefixes that send no request. In others, a log has removed partial files by the size 300, and the five functions and `entriesFromTiles` find the same with a checkpoint of 250 entries as before the removal. A changed hash after the width of the partial tile has no effect, and one within it is refused. If the last hash of a full tile of level 1 is replaced, a tree of 65,000 entries, which does not use it, still verifies, and one of 70,000 does not. The four signatures are ML-DSA-87. Python derives each request and result with its own rules.

### Writing the files for new entries

A log that adds entries computes its new root from its old files. A wrong bit in an old tile then gives a root that contradicts the last signed one, and a wrong old entry gives a bundle that no reader accepts. `appendEntries` checks the old files first.

`requiredAppendFiles(size)` lists the files that the append continues: the partial tile of every level and the partial entry bundle. `appendEntries({ size, root }, entries, files)` takes the last size and root of the log, the new entries in order, and these files. It returns the new `size` and `root` and the new `files`, each with `path` and `bytes`.

1. The old partial tiles must give the old root. A failure is `TLOG_TILES_ROOT`.
2. Each entry of the old partial bundle must match its hash in the level 0 tile. A failure is `TLOG_TILES_ENTRY_HASH`.
3. The new root is the RFC 6962 root of the old entries and the new ones, so it is consistent with the old root.

These checks also run if there is no new entry. The result then has the old size and root and no file. The function returns nothing if any check fails. It does not read the full files of the log and does not check them.

The new files and the files that the log already has are enough to read the new tree: each entry, and a proof from each earlier size. Only new files are returned, at paths that the old tree does not have. A partial tile is not hashed into the level above, and there is no empty tile. Partial files are made for the new size only, since `tlog-tiles` requires them for the sizes of checkpoints. A log that signs a checkpoint of a size between appends the entries in two calls.

The files are in the order in which to store them: the entry bundles, then the tiles from level 0 up. A reader that sees a file can then already read the files that it refers to. The function signs nothing and makes no checkpoint. The log MUST store its new state together with these files before it writes one of them to a public path, and MUST write all of them before it signs a checkpoint of the new size. `commitAppend`, described below, does these steps.

A repeated call with the same entries gives the same bytes. A log that uses this to repeat a failed write MUST keep the old partial files until the checkpoint of the new size is signed, and MUST NOT add other entries to the old size.

A full tile or bundle at the place of a required partial one is refused as `TLOG_TILES_UNREQUESTED`, although the functions above accept it. At that place it belongs to a larger tree, and an append from the smaller size can fork the log. Such a file can also remain from an append that did not finish; then the log repeats that append from the partial files.

The function cannot know these things:

- The caller has to take the old size and root from its last signed checkpoint, or from a state that it stored before the public files, as `commitAppend` does. A root that was computed from the stored tiles always agrees with them and shows no fault.
- Two processes that append different entries to one size get two trees that contradict each other. The store has to compare the old size and root and write the new state atomically. A process that loses this comparison must not have written any file, because its partial files can have the paths of the other tree.

An entry has 0 to 65,535 bytes. A longer one fails as `TLOG_TILES_ENTRIES` with its `index` in the tree. An entry that cannot be read, because a getter throws or its buffer was transferred, fails in the same way, and the caller does not get what was thrown. The new size must be below 2^64; otherwise the error is `TLOG_TILES_RANGE`. There is no other limit of entries in one call, so the caller has to set one.

The tlog-append vectors contain 69 cases without a signature. They start at sizes from 0 to 65,836 and near 2^56, 2^63 and 2^64, and include several parts, a repeated call, two appends from one size and each refused file. Node reads the new trees back with the functions above. Python derives the new files from the entries as the files that the old tree does not have, and repeats this for 400 random sizes.

### Storing the state, the files and the checkpoint

The order of these writes matters. Two processes can append the same number of entries to one size. Their partial files then have the same paths and different bytes. If each process writes its files before the states are compared, the loser can overwrite files of a tree that is already signed. If the state is written first and the process then stops, the files of the new size are missing and no later append can continue.

`commitAppend(entries, settings, store)` writes the new state and the new files to the store of the log in one step. It then writes the files to their public paths, and signs the checkpoint last. `settings` has the `origin`, the ML-DSA-87 `publicKey` of the log, `sign`, `clock`, `attempts` and the optional `previousKey`, `repeat` and `record`. The caller supplies five methods:

| Method | Result |
|---|---|
| `read()` | The latest state, or null if there is none. Its `files` are read by index, so no method of the array is called. |
| `readFile(path)` | The bytes at a public path, or null if there is no file. It does not give the full file in place of a partial one; this fails as `TLOG_TILES_LENGTH` or `TLOG_TILES_ENTRIES`. |
| `replace(previous, state)` | True after `state` is durable, or false without a write if the stored state is not `previous`. |
| `writeFile(path, bytes)` | True after the file is durable at its public path. |
| `publish(state, checkpoint)` | True after the checkpoint is durable where clients read it, or false if the stored one was kept. |

A state has `size`, `root` and `files`. `files` holds the path and bytes of each file that is not known to be at its public path. The state therefore grows with the entries of one call, and the caller has to set a limit for them. `previous` has the size and root of the state that was read, and both must be equal. `files` is not compared, because another call can have emptied it since the read. `previous` is null if there was no state; `replace` then writes only if there is still none.

The steps are:

1. `read` gives the state. If it has files, an earlier call has stopped or is still at work. The call checks these files, writes them, and then calls `replace` with the same size and root and no files.
2. The old partial files are read, and `appendEntries` checks them and makes the new root and files. If a file is missing, the state is read again. If it has a larger size, the log can have removed the file, and the steps repeat from `read`. Otherwise the file is lost, and the call fails with `TLOG_TILES_MISSING`.
3. `replace` stores the new size, root and files. If it returns false, the steps repeat from `read`, and the entries go after those that are now in the log. `attempts` limits how often the steps run, whether they repeat from here or from step 2. It is 4 by default and at most 16.
4. The new files are written to their public paths, and `replace` empties `files` as in step 1.
5. The state is read again. If it has a larger size, nothing is signed.
6. The checkpoint of the new size is signed and verified.
7. The state is read again. If it has a larger size, the checkpoint is not released.
8. `publish` is called with the checkpoint.

The result has `size`, `root`, `checkpoint` and `published`. The entries of the call are the last ones below `size`. `checkpoint` is null if step 5 or step 7 found a larger size. This is a success: the entries are in the log, and the caller must not repeat them because it has no checkpoint. The checkpoint of the larger size covers them. The call that stored that size signs it, unless a still larger one is stored by then. If that call has stopped, a call without entries signs the present state. `published` is false if `checkpoint` is null, and if `publish` returned false. The result of the `replace` that empties `files` is not used: if it fails, a later call writes the same bytes again.

The check in step 1 comes before the first write and reads no other file. Each path must be that of a file of this tree and occur once, and each length must fit. Each full tile is compared with its hash in the tile above, and each entry with its leaf hash. If the partial tiles of all levels are among the files, they are compared with the root. If a comparison fails, the call gives one of the `TLOG_TILES` errors above and writes nothing. If two files do not fit, the error names the lower one, and either of them can be the wrong one. If the root does not fit, no file is named. The state then stays as it is, and every call fails until the file in the stored state is right again. Without this check a damaged full file would be published without an error, because step 2 reads only the last files.

The state that this function stores has each new full file together with the tile above it, so these are always compared. A comparison is left out if one of its files is not among `files`. Two cases remain. An old hash in a partial tile above level 0 can be wrong, if the partial tile of another level is not a new file. Step 2 then fails, but the tile is already at its public path, and the state normally no longer has it. A store that keeps only some of the files can lose more comparisons, and a wrong full file can then be published without an error. `checkLogFiles` looks at all files.

Without `previousKey`, the checkpoint has one signature line, the ML-DSA-87 log signature of section 4. `sign` gets the section 3 input and returns the signature or a promise. The time comes from `clock()`, which is called after the `read` of step 5. A signature that does not verify is not published.

`previousKey: { publicKey, sign }` adds a line by the old key of a log that changes its key (section 5). `sign` of the new key is called first. After its signature is verified, `sign` of `previousKey` gets the same input, so both lines have the same time. The line of the new key is the first one. The pinned texts require no order of signature lines, and `publishCheckpoint` puts joined lines in the order of its policy. If either key fails, nothing is published and the error has no line. The new key can then already have signed. A call without entries finishes the work, and both keys sign this size again. Each signer MUST therefore allow more than one signature for one size.

Both keys are ML-DSA-87 keys with different key IDs, because the pinned `tlog-checkpoint` text forbids two lines with one name and key ID. Otherwise the call fails with `TLOG_COMMIT_SETTINGS` before the first call of the store.

A call without entries skips step 3 and step 4. It writes the files that an earlier call left, checks the old partial files, and signs and publishes the present size. It can also end with `TLOG_COMMIT_BUSY`, if larger states are stored and files removed in every attempt. A log uses it to finish an append that failed after the state was stored. The new checkpoint has no witness lines, also if the published one of this size has them, so the condition for `publish` below is necessary here. A call with entries signs its own new size only, so a size between can stay without a checkpoint.

Each error has `entries`, which says whether the entries of the call are in the stored state. This includes the `TLOG_TILES` errors of `appendEntries`.

| `entries` | Errors |
|---|---|
| `NOT_COMMITTED` | Every error before the `replace` of step 3, `TLOG_COMMIT_BUSY` after the last attempt, and every error of a call without entries. With `repeat`, only after the call has found that the entries are not in the log. |
| `UNKNOWN` | `TLOG_COMMIT_STORE`: the `replace` of step 3 failed, or returned a value other than true or false. With `repeat`, also every error before the call has found whether the entries are in the log. The error also has `previous`. |
| `COMMITTED` | Every error after that `replace` returned true, or after a call with `repeat` has found the entries. The error also has the `size` at the end of the entries. |

A caller that repeats a call whose entries are in the state adds them twice, unless it uses `repeat`. After `COMMITTED` it makes a call without entries instead. After `UNKNOWN` it repeats the call with `repeat`.

`previous` in an `UNKNOWN` error has the `size` and `root` of the state from which the last `replace` of step 3 started, or is null if there was no state. The size of the present state does not show whether that `replace` wrote: other calls can have added entries since, and a write whose result was lost can take effect later. But `replace` writes only if the stored state is still `previous`, so the entries can be in the log at `previous.size` only.

`repeat: { previous }` in `settings` repeats the call with the same entries. After step 1, the call compares the state with `previous`:

- If they are equal, the call continues with step 2. Its `replace` and the earlier one start from the same state, so at most one of them writes.
- If they are not equal, the earlier `replace` can no longer write. The call reads the entries from `previous.size` on, and checks their bytes and `previous.root` against the root of the state. In a full bundle that can be split into 256 entries, a wrong entry that is not of the call does not matter. The call does not report it; `checkLogFiles` checks all entries. A partial bundle is checked as a whole, because the next append needs it. If they are the entries of the call, they are not added again. The call continues with step 5, and `size` and `root` are those at the end of the entries. If they are not, the call continues with step 2 and adds the entries after the present state. A file that is missing here is handled as in step 2, and `entries` stays `UNKNOWN` until the entries are compared.

If a state does not continue the tree of `previous`, the call fails with `TLOG_COMMIT_READ`. If a call with `repeat` ends with `UNKNOWN`, the caller repeats it with the `previous` of the new error, which can be another state. Only an error for a wrong form of `repeat`, or for one that cannot be read, has no `previous`; the caller then keeps the one that it has. `repeat` without entries is refused.

Let a caller repeat a call in this way until an answer is not `UNKNOWN`, and let none of the calls stop without an answer. If `replace` compares and writes in one step and the store never returns to an older state, these calls together add the entries at most once. After a success or `COMMITTED` they are in the log, and after `NOT_COMMITTED` these calls have not added them and no late write will.

`record(previous)` in `settings` is for a process that can stop during a call. The function calls it before each `replace` of step 3, with a copy of the state from which this `replace` starts, or null. It waits for the result, and calls `replace` only if this is true. Otherwise the call fails with `TLOG_COMMIT_RECORD`, and `entries` says what was known before. `record` is not called for a call without entries, or if a call with `repeat` finds its entries.

After a stop, the caller repeats the call with `repeat: { previous }`, where `previous` is the last recorded value. If nothing was recorded, no write was tried, and it makes a new call. Null is a recorded value: the write was tried on an empty store. The new value can replace the earlier one, because the function tries a write from another state only when the earlier `replace` can no longer write.

The property above then also holds for calls that stop at any point, under three more conditions:

- The recorded state is durable before `record` returns true.
- The caller keeps the entries with it.
- Only one call for these entries runs at a time. A process that seems to have stopped can still run. If a new process then repeats the call, each of the two can find that the entries are not at the place that it knows, and add them at another one.

Without `record`, a process that stops during a call cannot tell whether its entries are in the log. This also applies if it has a `previous` from an earlier error. The call that stopped can have found that the entries were not there and have added them after a later state. `previous` is then out of date, and a call that repeats from it adds the entries a second time.

One limit remains. The call compares bytes at one place. If another call has added equal entries there, both callers get the same entries. If the log must have one copy for each caller, the entries themselves must differ. Equal entries at any other place are not looked for.

| Code | Fault |
|---|---|
| `TLOG_COMMIT_SETTINGS` | A setting or a method of the store is missing or has the wrong form, or the two keys cannot be used together, or `repeat` is used without entries. |
| `TLOG_COMMIT_RECORD` | `record` failed, or returned a value other than true. The state was not written. |
| `TLOG_COMMIT_READ` | `read` or `readFile` failed, or `read` gave a state of the wrong form. With `repeat`, also a state that does not continue the tree of `previous`. In steps 5 and 7, and in the read after a missing file, also a smaller size, or another root of the same size. |
| `TLOG_COMMIT_FILE` | `writeFile` did not return true. The error has the `path`. |
| `TLOG_COMMIT_CLOCK` | `clock()` failed, or gave no positive integer of seconds. |
| `TLOG_COMMIT_SIGNER` | `sign` of one of the keys failed. |
| `TLOG_COMMIT_SIGNATURE` | The signature of one of the keys does not verify. |
| `TLOG_COMMIT_PUBLISH` | `publish` failed, or returned a value other than true or false. If it threw, `cause` is the thrown value. |

Only `TLOG_COMMIT_PUBLISH` gives the caller what its callback threw. The property `cause` is this value itself, also if it is undefined, and it is not read or changed. If `publish` returned a wrong value, there is no `cause`. No error includes what `read`, `readFile`, `replace`, `writeFile`, `record`, `clock` or a signer threw.

If `publish` uses `publishCheckpoint` with `readTile`, the `cause` can be `TLOG_PUBLISH_FORK`, or `TLOG_PUBLISH_ROOT` for a fork of the same size. The log has then signed two trees that contradict each other. The state and the files of the new one are already stored, so every later append continues this tree, and a call without entries signs it again. The operator therefore makes no further append, also none without entries, until a person has found out which tree is right. This is an exception to the rule that a call without entries finishes the work after an error.

Not every fork is found in this call:

- If the new tree is smaller than the published one, the published checkpoint is kept, nothing is compared, and `published` is false.
- The same happens if the new tree is larger and its checkpoint has no quorum, but the published one has one, or gets one when the time of a witness line is reached (see the last row of the table for `publishCheckpoint` below).
- Without `readTile`, a larger tree is never compared.

A fork of the same size always fails with `TLOG_PUBLISH_ROOT`. In all other cases a larger one fails with `TLOG_PUBLISH_FORK` if the tiles can be read and match the root of the new tree. Otherwise the error is `TLOG_PUBLISH_TILE`, which says nothing about a fork.

A witness that keeps its rules and has signed the published tree refuses the larger fork with status 422, because the consistency proof does not lead from its root. If the quorum needs this witness, it is never met. `publishCheckpoint` then gives `published: false` each time and reports no fork. The operator therefore looks at the `witnesses` of `collectWitnessLines` (section 7). That function takes the old size from the 409 of the witness, so status 422 is a sign of a fork, or of a fault of the witness. A witness that has signed a larger tree than the new one answers 409 with this size, and the result is `WITNESS_AHEAD` without a comparison. If the log has no checkpoint of that size, this is a sign of a fork or of a restored state. In both cases the operator makes no further append, and keeps the signed checkpoint, the published one, and the state and files of the log. If the quorum is met without this witness, the call of `publishCheckpoint` with the witness lines finds the fork, if it has `readTile`. The same rule holds after its error.

The `evidence` of `TLOG_PUBLISH_FORK` holds a checkpoint that the log signed and did not publish. The operator keeps it, because no other place has to have this checkpoint. A copy in an ordinary log file can make it public. `cause` is an enumerable property, so a program that writes the whole error can write the checkpoint too. `TLOG_PUBLISH_ROOT` has no `evidence`: the checkpoint that `publish` got and the published one show the fork.

Entries of the wrong form fail before the first call of the store. The `index` of a bad entry is then its place in the call.

The store must meet these conditions:

- `replace` compares and writes in one step, and the state is durable before it returns true. Otherwise two calls can both add entries to one size, and the log signs two trees that contradict each other.
- `writeFile` accepts two calls for one path with the same bytes, also at the same time. A call can write the files of another one, so without this an append can fail or a file can be damaged.
- A reader of a public path never sees a part of a file. Otherwise it refuses a checkpoint that is valid.
- `publish` never replaces a checkpoint of a larger size. Otherwise a slow call takes the log back to a smaller tree.
- `publish` never removes witness lines that clients need. The checkpoint of `commitAppend` has only log lines, so a `publish` that compares only sizes and times gives clients a checkpoint without a quorum. `publishCheckpoint`, described below, meets this condition and the one before.
- Partial files are removed only as `removablePartialFiles`, described below, says. It keeps those of the present size, without which no append can continue, and those of the published checkpoint.
- The state is kept as the last `replace` left it. The function does not compare it with the published checkpoint, so a state from an old copy of the store lets the log sign a tree that contradicts a published one. After a restore the log MUST first call `checkLogState`, described below.

A public path then gets one content only, a checkpoint is signed only after all files of its size are written, and all signed checkpoints are consistent with each other. This holds only if everything that writes the public paths or uses the log key goes through this function and one state store, and the store never returns to an older state. After a restore, a path of entries that were never signed can get other content.

The pinned `tlog-cosignature` text requires that a cosigner which has generated a checkpoint cosignature of one size generates no smaller one for that log later. The pinned `tlog-checkpoint` text counts the log owner as a cosigner, and defines such a signature of the log for ML-DSA-44. This draft uses the same signature for an ML-DSA-87 log key (section 4), so it applies the same rule to that key.

Steps 5 and 7 follow this rule for the checkpoints that the function releases: when the last signature of such a checkpoint was complete, no larger state was stored. The function does not order the signers. Another call can store and sign a larger size between the read of step 5 and the signature, and a slow signer then still makes a signature of the smaller size. The function does not release it: `checkpoint` is null, and `publish` is not called. A log whose key must never sign in this order must finish one call before it starts the next, across all processes that use the key.

A larger state can also be stored after step 7. The smaller checkpoint was then signed first and is released. If the larger one is published before it, `publish` returns false, and the caller must not give clients a checkpoint for which `published` is false. It can still ask witnesses to sign it.

If appends always overlap, no checkpoint is published. This happens if each append stores its state before the signature of the one before it is complete. Every call then succeeds with `checkpoint` null, and no published checkpoint covers the new entries while this goes on. The same gap remains if the call that stored the largest state stops before it publishes, until another call signs. When `checkpoint` is null, the caller does not add the entries again. It waits for a published checkpoint with at least the `size` of its result. If none appears, it makes a call without entries, which signs the present state. This call is overtaken in the same way if another append stores its state before the signature is complete, so new appends have to wait until a checkpoint is published. A log avoids the gap if it finishes one call before it starts the next, and adds the entries that arrive during a call together in the next one. `repeat` does not close the gap: a repeated call signs the size at the end of its own entries, and `checkpoint` is null again.

The function has no lock and sets no time limit. A method that can hang ends its own call with an error.

The tlog-commit vectors contain 76 cases with a fixed order of the operations. They cover two and three calls at the same time, a call that stops after each step, bundles that become full, each error above and a changed old file. Node replays each order and reads each signed tree back from the files. Python derives the same results with its own model. It also runs 5,000 random orders with faults and stops, and checks the property above in each one. The signatures are ML-DSA-87.

The tlog-commit-previous-key vectors contain 34 cases of `previousKey`. In twelve both keys sign, also with a larger state before or between the two signatures, a call that stops, or a `publish` that fails. In another twelve one of the keys fails, with and without entries, and a later call without entries signs with both. Five show calls that sign with one key, and five check the two keys in the settings. Node reads each published checkpoint with a policy for each key. Python derives the same results from its model of the append. It also checks in 5,000 random orders, with appends between the calls, that each checkpoint has a line of both keys with one time. The signatures are ML-DSA-87.

The tlog-commit-repeat vectors contain 36 cases of `repeat`, and their answers include `previous`. In twelve the first write took effect, did not, or takes effect later, with and without another append, also in an empty log. Five have other or equal entries at the place, nine fail before the call has found whether the entries are in the log, three fail after this, one has two writes without a result, and three have a state that does not continue `previous`. Three show what a caller gets without `repeat`: entries that are in the log twice, or not at all. Python derives the same results with its own model. In 5,000 random orders, with late writes and other appends, it checks the property above for each series of calls. The signatures are ML-DSA-87.

The entry-file-faults vectors contain 16 cases of a repeated append, two cases of reading entries and seven cases of encoding a subtree request at 1,048,575, 1,048,576 and 1,048,577 bytes. The append cases cover damage inside and outside the repeated range, full and partial bundles at sizes 512 and 511, and repetition after repair. The public reader checks foreign entries in both the listed full bundle and a full replacement for a partial one. At the limit and one byte above it, a request has characters of one byte, characters of two bytes, or a line of the proof. Python derives the append answers and store events, the paths and indexes of the damaged entries, and the request byte lengths. It verifies seven ML-DSA-87 checkpoints and checks which outcomes change when full bundles are checked in full, partial bundles are checked only in range, or the encoder byte limit is dropped.

The tlog-commit-record vectors contain 24 cases of `record`. In three no call stops, and in eight `record` fails, also while the answer is open. In ten the process starts again after a stop, a success or a late write, also in an empty log. Two have a stop in a repeated call: with `record` the entries are in the log once, and without it twice. In the last one the first process has not stopped, and the entries are in the log twice. Python derives the same results with its own model. In 5,000 random orders two processes stop at any operation and start again, and it checks the property above for each one. The signatures are ML-DSA-87.

The tlog-commit-late-signature vectors contain 24 cases of the read in step 7, which their steps name. The other corpora of `commitAppend`, except tlog-commit-removed-file, do not name it, and there it follows the last signature at once. In sixteen cases one key signs, in six both keys, and in two a call with `repeat` or `record` has found its entries in the log. The larger state is only stored, signed or published before the signature is complete, or it is stored after step 7. In one case three appends in a row are overtaken, and in another one the call that stored the larger state stops. In the others the state is the same, the read fails or gives another tree, a signer fails, or a call stops before the read. Python derives the same results with its own model. In 5,000 random orders with slow signers, faults and stops, it checks that no larger state was stored when the last signature of a released checkpoint was complete. It also shows that 200 appends that always overlap publish no checkpoint, and that 200 appends in turn publish 200. The signatures are ML-DSA-87.

### Checking the state after a restore

`commitAppend` starts from the stored state. If the state store of a log is restored from an old copy, the state can be older than checkpoints that the log has signed. The next append then gives a second tree, and the log signs it. If the new tree has the size of a signed one, its partial files also replace files of that tree, and clients cannot read its last entries.

`checkLogState(state, notes, policy, { readFile })` compares the state with checkpoints that the log signed. A log calls it after every restore of the state store, and before the first append of a process that cannot show that its state is the one that the last `replace` left. No append may run during this time. `state` is the state of `commitAppend`, or null. `notes` has 1 to 64 checkpoints: the published one, and the one that each witness serves to monitors, because the log can have sent a witness a larger checkpoint than the published one. `readFile(path)` is that of `commitAppend`. The function signs nothing and writes nothing. The results are defined by this component:

| Result | Meaning |
|---|---|
| `CURRENT` | The tree of the state contains every given checkpoint. The function cannot know of a signed checkpoint that is not in `notes`. |
| `BEHIND` | A given checkpoint is larger than the state, and its tree contains the state and the other checkpoints. `next` is the state to store. |
| `INCONSISTENT` | The given checkpoints and the state are not all from one tree. `conflicts` names what contradicts another one. The log MUST NOT sign again with this state. |

If `notes` includes the largest checkpoint that the log key signed, and the log then does what the result says, every later checkpoint of `commitAppend` is consistent with all those that the key signed, and no file of a signed tree gets other bytes. Without that checkpoint a restored log can still fork, and the result is `CURRENT` or a `next` that is too small.

A checkpoint needs a valid line of one listed log key and the origin of the others. This signature is the commitment of the log, so the witness lines, the quorum and the time of the line are not considered. A line with the time zero is never valid. One checkpoint with a fault fails the call, and the error names it. A note without a valid signature of a listed log key is no statement of the log. The operator decides whether to leave it out.

The largest tree is that of the largest checkpoint, or of the state if the state is larger. Every other tree must be a prefix of it:

1. Two different roots of one size, of the largest or of a smaller one, show a conflict without files. So does a size of zero with a root other than the hash of the empty tree. If there is such a conflict, no file is read and different sizes are not compared.
2. For each other smaller size, the root is computed from the hash tiles of the largest tree and compared. If the state has the largest tree, the files in the state are used in place of the public ones, since they can still be unwritten.
3. For `BEHIND`, the partial files at the size of `next` are checked against its root, as `appendEntries` does. An append can then continue from `next`. A log that removes files by the size of its published checkpoint still has them.

If a file of step 2 cannot be read, is missing or is wrong, the other sizes are still compared. A conflict among them gives `INCONSISTENT`, and `conflicts` then does not say that the tree with the fault agrees. Without a conflict the call fails with the first fault in the order of `notes`, with the state last: `TLOG_RESTORE_READ` or one of the `TLOG_TILES` errors above, and there is no result. A read that failed is not repeated in the call. A fault in step 3 fails the call in the same way. The full files that these steps do not need are not read. `checkLogFiles`, described below, checks them.

A state that was never signed can be from another tree, or its files can be missing. If the checkpoints agree with each other, the log can drop this state: it repeats the call with null as `state` and continues from `next`. In `replace`, `previous` is then still the stored state. If an item of `conflicts` has `evidence`, the log key has signed two trees, and no state repairs that.

Each item of `conflicts` has `note`, the place in `notes`, or null for the state. `evidence` is for `verifyInconsistency` and has two checkpoints: the one at `note` and the one that it was compared with. In step 1 this is the first one of the same size, or the largest one for a wrong root of size zero, and in step 2 the largest one. Step 1 does not show which of two roots belongs to the largest tree. Two checkpoints of one size are evidence also if the state is the largest tree. `evidence` is null if the state is one of the two, because the state is not signed, or if a wrong root of size zero is that of the largest tree itself. If only the state is named in step 1, the checkpoints can still contradict each other. A second call with null as `state` compares only them and gives this evidence. `largest` has the `size`, the `root` and the `note` of the largest tree.

`next` has the size and root of the largest checkpoint and no files, since `commitAppend` writes all files of a size before it signs. The caller stores it with `replace(previous, next)`, where `previous` has the size and root of the checked state, or is null. If this returns false, another call has changed the state, and the check has to be repeated.

Entries that were stored in a lost state and not signed are lost with it, and the log has to add them again. Their files can remain at public paths. A later append of the same size writes other bytes to these paths, so `writeFile` has to replace them. No checkpoint covers the old bytes, but a cache or a mirror can still hold them, and its readers then refuse the new checkpoint until it has the new ones.

| Code | Fault |
|---|---|
| `TLOG_RESTORE_SETTINGS` | `notes` or `readFile` is missing or has the wrong form. |
| `TLOG_RESTORE_STATE` | The state has the wrong form. |
| `TLOG_RESTORE_NOTE` | A checkpoint cannot be read or has no valid line of a listed log key. The error has the place as `note` and the code as `fault`. |
| `TLOG_RESTORE_ORIGIN` | The checkpoint at `note` has another origin than the first one. |
| `TLOG_RESTORE_READ` | `readFile` failed, and no conflict was found. The error has the `path`. |

The tlog-restore vectors contain 68 cases with trees of 0 to 600 entries. They cover each result, states without files at their public paths, one or two forks among the state and the checkpoints, each fault of the partial files, faulty checkpoints and states of the wrong form. The tlog-restore-same-size vectors contain 5 cases with two roots of one smaller size, with and without the files. The tlog-restore-null-state vectors contain 2 cases for the second call without the state. The tlog-restore-removed-files vectors, described below, contain 8 cases. ML-DSA-44 and Ed25519 lines come from the tlog-policy vectors, and the new signatures are ML-DSA-87. Python rebuilds the files and derives the same results with its own model. It also runs 5,000 random orders of appends, stops, copies and restores, and checks the property above in each one.

### Checking all files of a log

`checkLogState` reads the files that its comparison needs, and an append reads those at the end of the log. If a full tile or a full entry bundle is lost or damaged, for example after a restore from a backup, both still succeed. The log then signs and publishes, and only a reader of these entries finds the fault.

`checkLogFiles({ size, root }, { readFile, onFinding }, { signal })` checks each file that `requiredEntryFiles(size, 0n, size)` lists. A log calls it after `checkLogState`, with the `largest` of that result. `readFile(path)` gives the bytes at a public path, or null if there is no file. `onFinding(finding)` gets each file with a fault, and the next file is read after it has ended. The function writes nothing and signs nothing.

A tree has at most one partial tile at each level, and the partial tiles together give the root. If they do not, the root does not name the wrong one. These rules of this component decide:

1. For each tile there are up to three candidates: the stored one, one computed from the stored tiles below it, and one computed from the entries below it. Where the tiles or the entries for a hash are missing, the other ones are used.
2. If a set with one candidate for each partial tile gives the root, all tiles of the set are right. Each hash in a right tile proves the full tile or the entry bundle below it, down to the entries.
3. A stored file that differs from a proven one is wrong. So is a full tile whose hash is not the one in a proven tile, and a file that cannot have the right length.

| `status` | Meaning |
|---|---|
| `MISSING` | There is no file. |
| `WRONG` | The file is not the one that the root commits to. |
| `UNDETERMINED` | The file is there, but the root proves nothing about it. It can be good. |

`bytes` is the right content of a missing or wrong tile if the root proves it, and the log can write it to `path`. Otherwise it is null. It is always null for an entry bundle, because no hash gives an entry back. The log needs a copy from a mirror or a backup, and calls the function again with it. `start` and `end` are the entries that the file covers.

`result` is `GOOD` if there is no finding. Then `entriesFromTiles` gives every entry. Otherwise it is `FAULTY`. `files`, `missing`, `wrong` and `undetermined` are numbers of files.

If one file is missing or damaged, the finding is that file and no other. The same holds for two files, except for an entry bundle and the level 0 tile of the same entries. Then no `bytes` are given for the tile, and the bundle is `UNDETERMINED` unless it is missing or cannot be split into its entries. If the two are the partial ones at the end of the log, nothing gives the root, and every other stored file is `UNDETERMINED` too. More faults can also leave files undetermined. If all hash tiles are lost and the entry bundles are good, all tiles are computed again.

A damaged full entry bundle does not stop an append, because an append needs only the partial one. The log then goes on to sign trees with entries that nobody can get from it. The operator decides whether to stop.

No append may run during the check, and no file may be removed. If the state still has files that were not written, a call of `commitAppend` without entries writes them first. The function does not read the partial files of earlier sizes. They are the first part of a full file, and a log can remove them.

The function keeps no list of files. It holds one entry bundle and a few tiles for each level. Each file of a good log is read once. Below a tile that is missing or wrong, files are read again, once or more for each such level. If the partial tiles do not give the root, good files are read again too: first the files directly below each partial tile, and if that does not help, up to all files below them. Other work can run between two files. If `signal` is given and aborts, the call fails before the next read. It does not end a read that has begun.

| Code | Fault |
|---|---|
| `TLOG_FILES_SETTINGS` | A callback is missing, or `signal` is no `AbortSignal`. |
| `TLOG_FILES_TREE` | `size` or `root` has the wrong form, or the size is zero and the root is not that of the empty tree. |
| `TLOG_FILES_READ` | `readFile` failed. |
| `TLOG_FILES_VALUE` | `readFile` gave a value that is neither bytes nor null, for example undefined. |
| `TLOG_FILES_REPORT` | `onFinding` failed. |
| `TLOG_FILES_ABORTED` | `signal` ended the check. Findings can have been given before, but there is no result. |

The errors of the two callbacks and `TLOG_FILES_VALUE` have the `path`.

The tlog-files vectors contain 151 cases without a signature: 11 good logs of up to 70,000 entries, three roots of other trees, one fault in each file of a log of 600 entries and in each kind of file of three larger ones, all pairs of files of the first log and of the kinds of the largest, lost folders, and three cases with more faults. Python makes the good files from the entries and derives the reports for one and two faults and for lost folders from the rules above. Node also runs all pairs of files with several faults in small logs, 250 random sets of faults, and a tree of 2^64-1 equal entries until the report on its first partial tile.

### Removing partial files

An append leaves the partial files of earlier sizes in place. The pinned `tlog-tiles` text requires that a log serves them for "tree sizes for which a checkpoint was produced", and allows it to "delete any partial tile once the corresponding full tile is available". An older checkpoint, which a client or a witness can still have, needs these files for its last entries. After the removal its reader takes the full file, as `createTileReader` does if the log answers 404 or 410 for the partial one.

`removablePartialFiles(size, paths)` names the files that a log can remove. `paths` lists files at public paths. The result has each partial tile or bundle among them whose full file is in `paths` too and belongs to a tree of `size` entries. Any other path is left out. The function removes nothing.

The function sees only paths and not whether the full file is good. A partial entry bundle can be the last good copy of its entries. A log MUST NOT remove one before `checkLogFiles` has found the files `GOOD`, for a tree of at least the `size` that is given here. That check has to run after the last append that wrote one of the full files in question. A check of an earlier tree says nothing about the full files that were written after it.

`size` MUST be that of the checkpoint that clients read, not that of the state. The state can be larger, for example if a call stopped before it published. If the state store then goes back to an old copy, `checkLogState` continues from the largest checkpoint that it gets, and needs the partial files of that size. A removal by the size of the state can have deleted them. The result is then `TLOG_TILES_MISSING`, and the log cannot continue from this checkpoint until they are made again from the full files. A removal by the published size keeps the partial files of this checkpoint, of every larger one and of the state. The size can be read before the files are listed, because the published size only grows.

A call that has read an older state can need a file that is removed meanwhile. `commitAppend` handles this in step 2. A slow call can also write a removed file again. Its path gives the level, the index and the width, and so the entries that it covers. All states of one store continue one log, so the bytes are the same as before, and the log can remove the file again. Only the files of entries that were lost in a restore can differ, as described above.

The tlog-removable-files vectors contain 27 cases without a signature: sizes at and one below the limits of three levels, the largest size, absent full files, one list with the published size and with that of the state, and paths that are no files of the log. Python computes the results with its own rule and compares them with the files of 300 random logs. The tlog-removable-files-paths vectors contain three lists in which only a path of another form names the full file: one with an element of zeros, one with a slash in front, and one of the older form with the tile height. Nothing is removed.

The tlog-restore-removed-files vectors contain 8 cases of `checkLogState` with checkpoints of the tlog-restore vectors. The published checkpoint has 303 entries, and a state of 600 was stored with its files. After a removal by the size 303, a log that is restored to 300 entries continues from this checkpoint, and from a larger one that only a witness has. After a removal by the size 600, both fail with `TLOG_TILES_MISSING`. If the checkpoint of 600 entries is published or the state is not restored, the removal by this size does no harm.

The tlog-commit-removed-file vectors contain 36 cases of the read after a missing file, which their steps name. In the other corpora of `commitAppend` it follows the missing file at once. In eighteen cases it finds a larger state, for calls with and without entries, with `repeat` and with `record`. Some of these calls then have no attempt left, stop, or miss another file. In eleven cases it finds none, because the file is lost, or because the read fails or gives a state that does not continue the first one. In the other seven a call stops before this read, a file is removed after it was read or is written again, or a file has another fault. Python derives the same results with its own model. In 3,000 random orders the log removes files between the operations. No call reports a missing file, and each checkpoint from the published one on can be continued. The signatures are ML-DSA-87.

The tlog-commit-publish-cause vectors contain 59 cases, in most of which a callback fails. In 34 the error has a `cause`: 16 with a value that `publish` throws, and 18 with an error of `publishCheckpoint`. The values are an error, a frozen one, one with own members, an object without a prototype, a text, an empty text, 0, true, null and undefined. Nine of these 18 have a fork with evidence, also in later calls with and without entries and after `repeat`. In the others `publish` gives a wrong or a right answer, or another callback fails and there is no `cause`. Python derives the members of each error, the stored state and the published checkpoint with its own model. All signatures are ML-DSA-87.

The tlog-callback-faults vectors contain 87 cases of calls that fail before a checkpoint is signed: 77 of `commitAppend` and 10 of `appendEntries`. In 24 the settings are wrong or a getter of one throws, in 35 an entry or the array of the entries is wrong or cannot be read, in 10 the `files` of the stored state are wrong, and in 18 the clock throws or gives no time. Of the calls, 32 have `repeat`. Python derives the members of each error and the calls of the store with its own model. Thirteen controls each change one rule of the model and change exactly the expected cases. No case has a signature.

### Publishing the checkpoint with its witness lines

A log signs a checkpoint first and gets the witness lines later. A client that applies a policy needs both. If the log replaces its public checkpoint by each new one that it signs, the client gets a note without witness lines, also when the tree has not changed. If two processes each add the line of another witness, the later write removes the line of the earlier one.

`publishCheckpoint(note, policy, { clock, maxFutureSkew, attempts, readTile }, { read, replace })` writes the checkpoint that clients read. `read()` gives the text of this checkpoint, or null if there is none. `replace(previous, next)` returns true after `next` is durable, or false without a write if the stored text is not `previous`. The function keeps one rule:

After a checkpoint that satisfies the policy is published, every later published one satisfies it and has no smaller size.

The new note is checked with `verifyCheckpointPolicy` before the store is read, and fails with the codes of that function. A quorum that is not met is not a fault. The stored note is then read and checked in the same way, at the time that `clock()` gives after the read:

| New note | Result |
|---|---|
| There is no stored note | The new note is written, also without a quorum. |
| Smaller size | The stored note is kept. |
| Same size and root | The lines of both notes are joined and the result is written. If lines are left out, one of the two notes can be used instead, as described below. |
| Same size and another root | The call fails with `TLOG_PUBLISH_ROOT`. |
| Larger size | The new note is written if it satisfies the policy, or if the stored note does not and will not later. Otherwise the stored note is kept. |

A witness line can have a time that is a little after the clock. It is not counted yet, but its time can be reached between the read and the write. The stored note can then satisfy the policy without a new write. For the last row, each line of the stored note therefore counts if the clock can still reach its time: `clock()` gives at most 2^53 - 1, and `maxFutureSkew` is added. A later line never counts. The new note must satisfy the policy at the present time.

Until a quorum is first reached, lines can therefore collect in the public checkpoint one after the other, and clients read a checkpoint that does not satisfy the policy. After that, a larger checkpoint is published only when it satisfies the policy, and its lines collect in the notes of the log: `collectWitnessLines` with `keepLines` continues from an earlier result (section 7). If the quorum is `none`, the first one satisfies it.

A witness line covers the origin, size, root and its own time, and no log line. It stays valid when the log signs the same tree again. The lines of two notes are joined by these rules of this component:

1. Each listed key has one line, the one with the later time. A witness line after `clock()` plus `maxFutureSkew` is not counted, so it is used only if there is no other line, and the earlier one if both are after this limit.
2. An Ed25519 log signature covers extension lines and has no time. The new line is used. If the notes have different extension lines, the result has the extension lines and the log lines of the new note only. The witness lines of both are still joined.
3. The lines of keys that the policy does not list are kept from both notes, or from the new one only if the extension lines differ. If both notes have a line with one name and key ID, the one of the note that is being published is used. These lines are not verified.
4. The order is log lines, witness lines, each in policy order, and then the other lines. A line that would exceed 64 signature lines or 1,048,576 bytes is left out, so the lines of listed keys come first. Without a line that the quorum needs, the joined note can lose the quorum that the stored or the given note has.

If the joined note does not satisfy the policy at the present time, or has lost the only log line that counts, it is compared with the stored note and the given one. The note that satisfies the policy at the earliest time is used. At equal times the joined note comes before the stored one, and the stored one before the given one. If none of the three can satisfy the policy at a time that the clock can reach, the joined note is used, or the stored one if the joined note has no log line that counts. If the given note is written, the lines that only the stored one had are lost. The lines of both notes could together satisfy the policy when none of the three notes does. This is not looked for. One call of `collectWitnessLines` for all witnesses does look for such lines (section 7).

The result is `{ checkpoint, published, quorumMet }`. `checkpoint` is the text that is stored at the end, and `quorumMet` says whether it satisfies the policy. `published` is false if the stored note was kept because of its size or its quorum. If the note to be written is equal to the stored one, nothing is written and `published` is true.

If `replace` returns false, the steps repeat from `read`, so the lines of two processes are joined by the rules above. `attempts` limits the calls of `replace`. It is 4 by default and at most 16. A call can be repeated after each of these errors:

| Code | Fault |
|---|---|
| `TLOG_PUBLISH_SETTINGS` | A setting or a method of the store is missing or has the wrong form. |
| `TLOG_PUBLISH_CLOCK` | `clock()` failed, or gave no time in seconds. |
| `TLOG_PUBLISH_READ` | `read` failed, or gave a value other than text or null. |
| `TLOG_PUBLISH_STORED` | The stored note has the wrong form, a line of a listed key that does not verify, or no valid line of a listed log key. |
| `TLOG_PUBLISH_ORIGIN` | The stored note is of another log. |
| `TLOG_PUBLISH_ROOT` | The stored note has the same size and another root. |
| `TLOG_PUBLISH_FORK` | With `readTile` only: the new checkpoint is larger and not consistent with the stored one. `evidence` is for `verifyInconsistency`. |
| `TLOG_PUBLISH_TILE` | With `readTile` only: a tile could not be read, or does not fit the new checkpoint. `path` names it if it is known. `fault` is the code of the check that failed, and is missing if `readTile` failed. |
| `TLOG_PUBLISH_STORE` | `replace` failed, or returned a value other than true or false. The note can be written or not. |
| `TLOG_PUBLISH_BUSY` | The last attempt also lost. |

`publishCheckpoint` never replaces a stored note with a fault, because its size and quorum are then not known. The stored note must not be deleted, and `read` must not return null for it: a smaller checkpoint could then be published. A person repairs it with the steps below. A policy that no longer lists the log key of the stored note has the same effect. A log that changes its key therefore lists both keys at least until a checkpoint with a line of the new key is published, and as long as it signs with both (section 5).

The rule holds only if everything that writes the public checkpoint uses this function with one store, one policy and one `maxFutureSkew`, and the clock does not go back. It does not consider the age of a line, so a client with a `maxAge` can refuse a note that was accepted before.

The check that a larger checkpoint is consistent with the stored one needs hash tiles, so it is made only if the caller gives `readTile(path)`. `commitAppend` signs only consistent trees as long as the log has one state store, and checks the state after each restore. Without `readTile`, if the log and enough witnesses sign another larger tree, it is published. `compareCheckpoints` shows this fork to a client that has the earlier checkpoint.

With `readTile`, a larger checkpoint that would be written is first compared with the stored one, by the rules of `compareCheckpoints`. The tiles are those of the new tree. They are checked against its root first, so a wrong tile is a fault and never a fork. If the trees do not fit together, nothing is written and the call fails with `TLOG_PUBLISH_FORK`. A repeated call fails in the same way, and a person has to find out which tree is right. These rules apply:

- Tiles are read only for this comparison. A stored checkpoint that is kept for its size or its quorum is not compared, so a fork is not found then. It is found when a checkpoint of the fork would be written.
- A stored checkpoint of size zero is consistent with every tree and needs no tile. If its root is not the root of the empty tree, it is a fork. Without `readTile` such a checkpoint is replaced.
- After `replace` returned false, the new stored checkpoint is compared only if its size or root is another one.
- `clock()` is read again after the tiles, and both notes are checked at this time. `quorumMet` therefore describes this last reading of the clock before the write. If the clock went back and the new note has lost its quorum, the stored note can be kept.
- The tiles are read one after the other, and each is copied when it is given. A reader can therefore use one buffer for all. A comparison needs at most 5 tiles for a tree of fewer than 2^24 entries, and at most 15 for any size. If they come from the network, their requests follow each other. A tile needs two requests if the log has removed the partial tile and the reader then asks for the full one, as that of `createTileReader` does. `compareCheckpoints` and `compareWitnessViews` ask for all tiles of a comparison at once.
- The function sets no time limit for `readTile`. A caller that needs one gives a reader that fails when its own signal fires. No other tile is then read, nothing is written, and the call fails with `TLOG_PUBLISH_TILE`.
- A log can remove a partial tile while a slower call still compares its older checkpoint. That call then fails with `TLOG_PUBLISH_TILE` and writes nothing. A new call with the present checkpoint of the log succeeds.

Every published checkpoint is then consistent with all earlier ones, if every writer gives `readTile`, all use one store, and `replace` writes only if the stored text is still `previous`. There is one exception. A checkpoint of size zero whose root is not that of the empty tree can be published as the first one, and again at this size with more lines. `compareCheckpoints` gives `INCONSISTENT` for it, and a larger checkpoint then fails with `TLOG_PUBLISH_FORK`. `commitAppend` calls `publish` after it has written all files of the new size, so its `readFile` can be this `readTile`.

A log can use the two functions together. `publish` of `commitAppend` calls `publishCheckpoint` and returns its `published`. The log then gives the `checkpoint` of `commitAppend` to `collectWitnessLines`, and publishes the result with `publishCheckpoint`. If the quorum is not met, it stores the `note` of the result and gives it to `collectWitnessLines` again with `keepLines: true`. If a step fails, a call of `commitAppend` without entries gives a new checkpoint to continue from, except after `TLOG_PUBLISH_FORK` or `TLOG_PUBLISH_ROOT`, or if the result of a witness is a sign of a fork.

The tlog-publish vectors contain 72 cases with a fixed order of the store operations. They cover each row of the first table, lines with earlier, later and future times, two collectors, changed extension lines, lines that do not fit, unusable notes and faults of the store. ML-DSA-44 and Ed25519 lines come from the tlog-policy vectors, and the new signatures are ML-DSA-87. Python derives the same results with its own model. It also runs 5,000 random orders with faults and checks the rule after each write.

The tlog-publish-consistency vectors contain 49 cases with `readTile` or without it, in trees of up to 70,000 entries. They include forks in a full and in a partial tile, a store that changes between the read and the write, tiles with a fault, one buffer for all tiles and a clock that moves while tiles are read. Each case lists the tiles that were read. Python rebuilds the trees and derives the same results and evidence.

#### Repairing the stored checkpoint

These steps apply if a line of a configured log key in the stored checkpoint does not verify, for example because its `R` has small order:

1. Keep a separate copy of the original bytes. If a later step gives `INCONSISTENT`, this copy is the record of the incident.
2. Keep the text of the checkpoint and all valid lines, and remove the bad line. If no other line of a listed log key verifies, add a line by an ML-DSA-87 log key that the policy lists and whose name is the origin. Do not release this new line yet.
3. Call `checkLogState` with the state of the log and the repaired checkpoint. It needs a valid log line, so it cannot check the original first.
4. If the result is `CURRENT`, call `replace(original, repaired)`. If this returns false, read again and do not overwrite. Only now can the new line leave the log. If the result is `BEHIND`, store `next` and check again. If it is `INCONSISTENT`, do not put the checkpoint back, do not release the new line, and do not sign again.

An ML-DSA-87 line does not cover extension lines and is not counted with them. A checkpoint with extension lines can therefore be repaired only if another Ed25519 log line in it is valid; then the bad line is removed and no line is added.

If a line of a listed witness does not verify, only this line is removed, and it stays in the copy. The repaired checkpoint can then have fewer witness lines than the quorum needs. `publishCheckpoint` accepts it as the stored one, but it then no longer holds back a larger checkpoint that does not satisfy the policy. So after it is put back, and before a larger checkpoint is published, the log gets a new line of that witness and publishes the same tree with it. The lines are joined, and the rule for larger checkpoints holds again.

Until then the log gives `publishCheckpoint` only checkpoints that satisfy the policy. `commitAppend` needs its `publish` callback, so the callback writes nothing and returns false. The entries are then in the log, and only the checkpoint is not published. The log keeps the returned `checkpoint`, collects witness lines for it, and calls `publishCheckpoint` when the quorum is met. If `checkpoint` is null, a larger state was stored first, and a call without entries gives a new checkpoint. If a witness gives `WITNESS_AHEAD`, the log does not wait for a line for the old tree. It collects lines for the larger checkpoint and publishes that one.

A stored text that cannot be read as a checkpoint has no text to sign, so these steps do not apply. It must not be treated as if no checkpoint had been published. A person recovers the checkpoint from another place, such as the witnesses or the state of the log, and `checkLogState` must give `CURRENT` for it before it is put back.

### Comparing checkpoints

`compareCheckpoints(storedNote, receivedNote, policy, { at, maxFutureSkew, maxAge, readTile })` makes that check for two checkpoints of one log. The stored checkpoint is the last one that the monitor accepted. Both can satisfy the policy although the log has changed an old entry, because each signature covers one checkpoint only. A proof from `consistencyProofFromTiles` does not show the change either: it holds for the `oldRoot` that the function computes. That root must be compared with the root in the older checkpoint.

The function takes the hash tiles of the larger tree, computes the root at the smaller size and compares it with the signed root of the smaller checkpoint. The four results are defined by this component:

| Result | Meaning |
|---|---|
| `SAME` | Both have the same size and root. |
| `NEWER` | The received checkpoint is larger and consistent with the stored one. |
| `OLDER` | The received checkpoint is smaller and consistent with the stored one. |
| `INCONSISTENT` | No tree has both checkpoints. |

A monitor replaces its stored checkpoint only if the result is `NEWER` and the policy result of the received checkpoint is `MET`. `OLDER` can come from a cache. `OLDER` and `INCONSISTENT` never replace the stored checkpoint.

Each checkpoint needs one valid signature of a log key in the policy whose name is the origin. Without it the error is `CHECKPOINT_FOLLOW_LOG_SIGNATURE`, with `stored` or `received` in `note`. Different origins fail as `CHECKPOINT_FOLLOW_ORIGIN`. No other policy failure stops the comparison, since a checkpoint of a fork is likely to lack cosignatures. The result has `policy` for each side, which is `MET` or the code from `verifyCheckpointPolicy`, and `logs`, the log keys that signed it. For the comparison alone, a log signature also counts if its nonzero timestamp is in the future or if the checkpoint has extension lines, because it covers the size and root in both cases. `maxAge` applies to the received checkpoint only.

Both functions of this part read a checkpoint within the limits of a monitor checkpoint, with up to 65 signature lines (section 7). The policy check reads up to 64. For a checkpoint with 65 lines the comparison is made and `policy` is `CHECKPOINT_SIGNATURE_LIMIT`; `CHECKPOINT_ENCODING` there means that the note is over the byte limit of the policy check. Such a checkpoint does not pass the policy check, so a caller that stores it must know this.

`readTile(path)` supplies each tile, as for `collectWitnessLines` (section 7), for example that of `createTileReader`. If a read fails, the error is `CHECKPOINT_FOLLOW_TILE` with the `path` and the `cause`. A tile that is missing, has a wrong length or does not match the signed root gives the `TLOG_TILES` errors above. There is no result then, and the monitor MUST NOT accept the received checkpoint. A log can hide a fork by not serving the right tiles, so a monitor should report a failure that lasts.

### Evidence of a fork

An `INCONSISTENT` result has `evidence`: both notes, `computedRoot` and `proof`. `verifyInconsistency(evidence, policy)` checks it without tiles, under the log keys in the reader's own policy. It verifies a log signature on each note and that the origins are equal. Then there are three forms:

1. The sizes differ and the smaller one is not zero. The proof must hold from `computedRoot` at the smaller size to the signed root of the larger checkpoint, and `computedRoot` must differ from the signed root of the smaller one. The proof has at most 65 hashes: one for each level of the larger tree, which has at most 64 levels above its leaves, and one for the last complete subtree of the smaller tree. A longer proof is refused before a hash is read.
2. The sizes are equal and the roots differ. The two notes are the evidence, `computedRoot` is null and `proof` is empty.
3. A checkpoint of size zero has a root other than the SHA-256 hash of the empty string. `computedRoot` is null and `proof` is empty here too.

Anything else fails as `CHECKPOINT_FOLLOW_EVIDENCE`. A proof that does not hold is not evidence, because anyone can make one. The evidence shows that keys which the policy lists for the log signed two checkpoints that no log can have together. It does not show who used the keys. The policy result is not part of it.

The two functions open no connection, store nothing and send no report.

The checkpoint-follow vectors contain 49 comparisons and 38 evidence checks. The trees have 0 to 70,000 records, or 2^63+1 equal entries. The forks include damaged, old and missing witness lines, log timestamps in the future, a changed witness list, two log keys and a line of another listed log. Python rebuilds the trees, derives every result, tile read and proof, and checks the evidence from its own fields. New signatures are ML-DSA-87; the Ed25519 and ML-DSA-44 lines come from earlier vectors.

The fork-proof-limit vectors contain 137 calls. Sixty of them make evidence for forks between trees of 2^63, 2^63+1 and 2^64-1 leaves and smaller trees, with proofs of 63 to 65 hashes, and check it with each function that takes evidence. Others change a proof or give it 66 hashes, or have key IDs that differ in one byte, at each place that compares two key IDs. Python derives the limit from the recursion of RFC 6962 and computes each root and proof.

The refusal-conditions vectors contain 11 calls. Eight have input that only one condition of the code refuses, such as a reply with one more character after the last line, and three have good input to compare. Python derives each result from its own rules and shows that each refusal depends on one rule.

The refusal-parts vectors contain 33 calls for conditions with several parts. Twenty-one have input that only one part refuses or handles, such as a URL prefix with a password and no user, or a new checkpoint whose 64 log lines leave no space for the witness line. Twelve have good input to compare. Values that no text can show, such as a `Uint8Array` where a `Buffer` is needed, are in a test file.

### Witness keys that signed both checkpoints

A checkpoint cosignature makes two statements in the pinned `tlog-cosignature` text: the tree is consistent with all other views of the log that the cosigner observed, and at the signed time it is the largest consistent tree that the cosigner observed. Two cosignatures of one key can therefore contradict each other. `verifyInconsistency` does not look at witness lines. A checkpoint of a smaller size with a later time gives `OLDER`, and both checkpoints can satisfy the policy.

`witnessFaults(evidence, policy)` lists the witness keys of the policy that have a valid line in both notes, in the order of the policy. `evidence` has the form that `verifyInconsistency` takes. Each entry has the policy name, key name, key ID and algorithm, the size, root and signed time of each side, and `faults`:

| Fault | Meaning |
|---|---|
| `INCONSISTENT_TREES` | The evidence shows that no tree has both checkpoints, and the key signed both. |
| `SMALLER_LATER` | The line with the later time has the smaller size. |

One key can have both. An entry with no fault means only that these two lines do not show one.

- If two sizes differ and there is no proof, `computedRoot` is null and `proof` is empty. Then only the times are compared, and a fork is not reported. A proof that is given must hold as in `verifyInconsistency`. Otherwise the call fails as `CHECKPOINT_FOLLOW_EVIDENCE` and names no key.
- Equal times with different sizes are not `SMALLER_LATER`, because the times have whole seconds. Two lines for one size and root have no fault, whatever their times are. This includes an empty tree with a wrong root that one key signed twice.
- A line of a listed key that does not verify, or has the time zero, leaves out that key only. `verifyCheckpointPolicy` refuses a checkpoint with such a line; here a damaged line must not hide the other keys. A line with a time in the future counts, because the statement is signed.
- The keys of one name are not joined, since the function cannot know whether a new key continued the state of the old one (section 5). A witness that changes its key and then signs a smaller tree with the new one is therefore not named.
- A listed key counts also if the quorum cannot reach it.

A log signature is not required, because the line of a witness covers the origin, size and root. Without one the result says nothing about the log. The origin must be the same in both notes, or the call fails as `CHECKPOINT_FOLLOW_ORIGIN`, and it must be the name of a log in the policy, or the error is `WITNESS_FAULTS_ORIGIN`.

A fault is a property of two signed statements of a key. It does not show who used the key or why. `SMALLER_LATER` is also the result if the clock of the witness was set back between a smaller and a larger tree. If a fork passes one policy on both sides, at least `minKeys` keys (section 7) have `INCONSISTENT_TREES`.

The witness-faults vectors contain 56 pairs. They cover both faults alone and together, exchanged notes, proofs of other checkpoints, damaged lines, two keys of one name, keys outside the quorum and ML-DSA-44 lines. Python verifies the lines and proofs and derives each entry from its own fields. It also compares 20,000 random policies with the bound of section 7. New signatures are ML-DSA-87; the ML-DSA-44 lines come from an earlier vector.

### Comparing the checkpoints that witnesses serve

A log can show one tree to some witnesses and another tree to others. Each checkpoint can then be consistent with the one that a monitor has stored, although the two are not consistent with each other. The pinned `tlog-witness` text says that some logs need monitors to coordinate directly with witnesses, and each witness SHOULD serve a recent checkpoint of every log that it cosigned.

`compareWitnessViews(storedNote, policy, { prefixes, clock, maxFutureSkew, maxAge, readTile, signal, compareSignal })` requests these checkpoints and compares all of them with the stored checkpoint and with each other. `prefixes` is a `Map` from a witness name in the policy to its monitoring prefix. The URL in a policy is not used, because the `tlog-policy` text recommends the submission prefix there. An empty map, or a name that is not a witness of the policy, fails as `WITNESS_VIEWS_SETTINGS`. Each address gets one GET, even if it serves several witnesses. Redirects are not followed. `clock` returns the time in seconds. It is read for each 404 and each 200 with a body that is UTF-8 and within the limit, and again for the policy result of a `CONSISTENT` answer. If it fails or gives a wrong value, the views are still compared, because the comparison needs no time. A fork gives `INCONSISTENT`; otherwise the call fails with `WITNESS_VIEWS_CLOCK`. `signal` is required and ends the open requests, and the views received so far are still compared. It does not end a tile read.

The three results are defined by this component:

| Result | Meaning |
|---|---|
| `CONSISTENT` | Every witness with a prefix gave a valid view, and one tree can have all the checkpoints. |
| `INCONSISTENT` | At least two of the checkpoints cannot be from one tree. `evidence` is not empty. |
| `INCOMPLETE` | No fork was found, but a view or a tile is missing or not valid. |

`CONSISTENT` covers only the witnesses that gave a view. A witness without a prefix does not change the result and is listed as `WITNESS_NO_PREFIX`. `INCOMPLETE` does not mean that the log is consistent, and a monitor should report it if it lasts.

The result lists every witness of the policy with one code, and with the size and root if its view was compared:

| Code | Meaning |
|---|---|
| `VALID` | The log lines and the line of this witness verify and are within the time limits. |
| `WITNESS_NO_PREFIX` | The caller gave no prefix for this witness. |
| `WITNESS_NO_CHECKPOINT` | The answer is 404. The witness, or anyone between, can hide a view in this way, so the result is never `CONSISTENT`. A caller that knows that a witness does not serve the log leaves its prefix out. |
| `WITNESS_NETWORK`, `WITNESS_ABORTED` | The exchange failed below HTTP, or the signal fired first. |
| `MONITOR_HTTP_STATUS`, `MONITOR_RESPONSE`, `MONITOR_ORIGIN` | Another status, a body that is not a checkpoint within the monitor limits, or a checkpoint of another log. |
| `MONITOR_LOG_SIGNATURE` | No listed log key signed the checkpoint, or a log line is not acceptable to `getMonitorCheckpoint`. |
| `WITNESS_VIEWS_CLOCK` | The clock failed at this response, so the times of the log lines and the line of this witness were not checked. The view takes part in the comparison. A 404, a body that is not a checkpoint, another log or a missing log signature keeps its own code. |
| `MONITOR_WITNESS_SIGNATURE`, `MONITOR_WITNESS_TIME`, `MONITOR_STALE` | The line of this witness is missing or does not verify, has the time zero or a time in the future, or is older than `maxAge`. |

A view is compared if its origin is right and a listed log key signed it, by the rule of `compareCheckpoints`. A bad witness line does not remove it. The log signed the checkpoint in any case, so the view can prove a fork, but it does not show what the witness holds.

Checkpoints of one size are compared by root, without tiles. The others are compared in the order of their sizes, each with the next larger size. If each tree is a prefix of the next one, it is also a prefix of all later ones. A log that forks often serves the tiles of one tree only. If the tiles of a checkpoint are missing or wrong, it is listed in `unverified` with its code, and the smaller checkpoint is compared with the next larger one whose tiles verify.

`readTile(path, { source, size, root })` gets the checkpoint that the tile is for, since the two trees of a fork can have different tiles at one path. A reader that ignores the second argument supplies the tiles of one tree. Each path is read once for each checkpoint, and a read that fails is not repeated. `compareCheckpoints` passes the path only. `source` and `root` are copies, so a reader that changes them does not change the result.

With good tiles, each checkpoint is compared only with those of the next larger size. A checkpoint of size zero is not compared. If each larger size has one root, the number of comparisons is at most one less than the number of different checkpoints. If a size above zero has several roots, it is the sum, over each two neighbouring sizes above zero, of the product of their numbers of roots. If the tiles of every checkpoint are wrong, all pairs are compared. The work then grows with the square of the number of checkpoints: 64 witnesses and the stored checkpoint give 2,080 pairs. Other work of the process gets a turn after each pair. A caller that does not trust the log to serve good tiles limits the number of witnesses in one call, or makes the call in a thread of its own.

`compareSignal` is an optional `AbortSignal` that ends the comparison. It is looked at before each pair. The evidence found until then is returned with `INCONSISTENT`; without evidence the result is `INCOMPLETE`, or the call fails if the clock failed. Two roots of one size are found before the first pair, so they give `INCONSISTENT` also if the signal has fired at the start. The checkpoints that were not compared to the end are listed in `unverified` with `WITNESS_ABORTED`, unless they already have a code there. If all pairs were compared before it fires, it changes nothing. It does not end the requests, and it does not end a call of `readTile` that has started. `signal` does not end the comparison, because one witness that does not answer could then hide a fork between two others.

Each item of `evidence` has `sources`, the two origins of the notes, and `evidence` for `verifyInconsistency`. A source is the name of a witness as octets, or null for the stored checkpoint. If several sources have the same size and root, the first one stands for them, with the stored checkpoint before the witnesses in policy order. If the result is `CONSISTENT`, `newest` is the largest checkpoint with its source and its policy result. `maxAge` is not applied to the stored checkpoint. The rule above decides whether it replaces the stored one: only if it is larger and the policy result is `MET`. The function stores nothing and sends no report.

The witness-views vectors contain 61 cases with loopback witnesses. They include two views that fork from each other while both agree with the stored checkpoint, stale and damaged witness lines alone and in a fork, 404 from one witness and from all, wrong tiles for the middle one of three checkpoints, two roots among three views of one size, one address for two witnesses, 65 signature lines on each side of the evidence, a view over the byte limit of the policy check, a signal after the first response and a stored checkpoint of size zero. Python derives each request, witness code, tile read, item of evidence and result. New signatures are ML-DSA-87; the Ed25519 and ML-DSA-44 lines come from earlier vectors.

The evidence-after-fault vectors contain 67 cases of `checkWitnessState`, `checkLogState` and `compareWitnessViews`. In all but two a file, a tile or the clock fails, or a log key is listed twice. They have a fork before the fault, after it or not at all, two different faults in both orders, and a path that two comparisons need. Python derives each outcome, and it changes one rule at a time and checks which cases change. All lines and signatures come from earlier vectors.

The time-limits vectors contain 257 calls of 11 functions of sections 4, 7 and 9 that take `maxFutureSkew` or `maxAge`. Each limit has one call at its last second and one a second later. `maxFutureSkew` is 0, 29 or 31 seconds or is not given, and `maxAge` is 0, 86,399 or 86,401 seconds or is not given. One line decides each result: a log line, a line of the witness that is asked, or a line of another witness. Python derives each result from the times in the lines. It also uses 30 seconds or one day at one place at a time and checks which calls change. All lines and signatures come from earlier vectors.

The time-limits-each-line vectors contain 128 calls with three log keys and three witnesses. One line of a call is at the last second of a limit or one second after it, and it has the first, second or third place among the lines of its kind. Other calls publish after one or three refused writes, or give both limits. In 18 calls `at` is 9007199254740991 and the exact limit is above 2^53. Python derives each result from the times in the lines. It also gives the limit to some places only and checks which calls change. All signatures are new ML-DSA-87 signatures.
