// The parameters of each post-quantum profile. Lookups are strict: only the exact string selects.
const ML_DSA_65 = { name: 'ML-DSA-65', keyType: 'ml-dsa-65', algorithm: -49, signatureLength: 3309 };
const ML_DSA_87 = { name: 'ML-DSA-87', keyType: 'ml-dsa-87', algorithm: -50, signatureLength: 4627 };
const parameterSets = new Map([ML_DSA_65, ML_DSA_87].map(set => [set.name, Object.freeze(set)]));

export const BASE_PROFILE = 'MDOC-SIGNING-PERSON-PQ-v3';
export const PQ87_PROFILE = 'MDOC-SIGNING-PERSON-PQ87-v1';
// One parameter set applies to the certificates, issuerAuth, the holder key and the status token.
// Only the document key types are listed separately.
const profiles = new Map([
  [BASE_PROFILE, Object.freeze({ ...ML_DSA_65, documentKeyTypes: Object.freeze(['ml-dsa-65', 'ml-dsa-87']) })],
  [PQ87_PROFILE, Object.freeze({ ...ML_DSA_87, documentKeyTypes: Object.freeze(['ml-dsa-87']) })],
]);

// Undefined for a historical v2 profile and for every unknown value.
export const selectPqProfile = profileID => profiles.get(profileID);
// The status entries select by the statusAlgorithm of the request, which the complete entries
// set from the profile.
export const selectParameterSet = name => parameterSets.get(name);
