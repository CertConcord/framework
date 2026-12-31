// Where the reference code may import a public key directly. Every other module uses publicFromDER,
// publicFromJWK or certificateFromDER of core.mjs, which check the form of an EC or RSA key first.
// publicForComparison omits the check of the numbers of an RSA key, and uncheckedKey of a certificate
// every check, so their uses are listed too.
// Tests, fixtures, demonstrations, vector generators and the mirrored components are not read.
const held = 'the public half of a private key that the caller holds',
  compared =
    'the key of a configured record, which verifies nothing and is compared with checked keys',
  allowed = [
    ['core.mjs', 'class Certificate extends crypto.X509Certificate', 'the shared check'],
    [
      'core.mjs',
      "createPublicKey({ key: value, type: 'spki', format: 'der' })",
      'after the shared check',
    ],
    ['core.mjs', "createPublicKey({ key, format: 'jwk' })", 'the shared import of a JWK'],
    ['authority-history.mjs', 'publicForComparison(record.publicKeyDER)', compared],
    ['retained-authorities.mjs', 'publicForComparison(record.publicKeyDER)', compared],
    [
      'pki.mjs',
      'certificateFromDER(root.raw).uncheckedKey',
      'only to find the root whose key verifies a signature; the root is then checked',
    ],
    ['acme.mjs', 'createPublicKey(key)', held],
    ['acme.mjs', 'createPublicKey(newKey)', held],
    ['acme.mjs', 'createPublicKey(this.privateKey)', held],
    ['cmp.mjs', 'createPublicKey(privateKey)', held],
    ['document-encryption.mjs', 'createPublicKey(key)', held],
    ['enrollment-scope.mjs', 'createPublicKey(privateKey)', held],
    ['issuance.mjs', 'createPublicKey(this.privateKey)', held],
    ['jose.mjs', 'createPublicKey(privateKey)', held],
    ['landmark.mjs', 'createPublicKey(this.caKey)', held],
    ['lifecycle.mjs', 'createPublicKey(this.privateKey)', held],
    ['mdoc-classical-issuer.mjs', 'createPublicKey(privateKey)', held],
    ['mtc.mjs', 'createPublicKey(privateKey)', held],
    ['mtc.mjs', 'createPublicKey(this.privateKey)', held],
    ['organization-delegation.mjs', 'createPublicKey(key)', held],
    ['pki.mjs', 'createPublicKey(issuerKey)', held],
    ['revocation.mjs', 'createPublicKey(privateKey)', held],
    ['transparency.mjs', 'createPublicKey(signer.privateKey)', held],
    ['transparency.mjs', 'createPublicKey(this.signer.privateKey)', held],
    ['wallet.mjs', 'createPublicKey(encryptionKey)', held],
    ['wallet.mjs', 'createPublicKey(holderKey)', held],
  ],
  support =
    /(^|[/-])(test|fixtures?|vectors?|demo|example|child|concurrency|check|corpus|semantics)[-.]|\.test\.mjs$|^(vendor|fuzz|dist)\//,
  // A call, or any other use of the name that could pass the import on.
  direct =
    /\b(?:createPublicKey|publicForComparison)\((?:[^()]|\([^()]*\))*\)|\bcreatePublicKey\b|(?<!export const )\bpublicForComparison\b|\bcertificateFromDER\([^()]*\)\.uncheckedKey\b|(?<!\bget )\buncheckedKey\b|\bclass\s+\w+\s+extends\s+(?:\w+\.)?X509Certificate\b|(?<!instanceof\s+)\bX509Certificate\b/g,
  // An import declaration that gives one of these names another one.
  renamed = /\b(?:createPublicKey|publicForComparison|X509Certificate)\s+as\s+\w+/g,
  // Other import declarations and comments use nothing.
  silent = /^import\s[^;]*;|\/\*[\s\S]*?\*\/|^\s*\/\/.*$/gm;

/**
 * The direct imports of a public key that are not listed above, and the listed ones that are gone.
 * `modules` are pairs of the path below reference/ and the source text.
 */
export function directKeyImports(modules) {
  const used = new Set(),
    faults = [];
  for (const [path, source] of modules) {
    if (!path.endsWith('.mjs') || support.test(path)) continue;
    for (const [declaration] of source.matchAll(/^import\s[^;]*;/gm))
      for (const [text] of declaration.matchAll(renamed)) faults.push(`${path}: ${text}`);
    for (const [text] of source.replace(silent, '').matchAll(direct)) {
      const entry = allowed.find(([file, call]) => file === path && call === text);
      if (entry) used.add(entry);
      else faults.push(`${path}: ${text}`);
    }
  }
  for (const entry of allowed)
    if (!used.has(entry)) faults.push(`${entry[0]}: ${entry[1]} is listed and not used`);
  return faults;
}
