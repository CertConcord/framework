# Organization history without an evidence record or its renewal

These cases replay one saved input of the [organization history corpus](../organization-history-rar2/README.md), `expired-issuer-scoped-successor`, and change only its evidence record. The original package, configuration, publication authority and knowledge come from that corpus, whose bytes are unchanged. `manifest.json` names the base case and gives the SHA-256 of its original package and evidence record.

| Case | Evidence record | Result |
| --- | --- | --- |
| `record-absent` | The input has no `evidenceRecord` member | `INDETERMINATE` / `ORG_HISTORY_PROOF_UNAVAILABLE` |
| `record-null` | `evidenceRecord` is `null` | `INDETERMINATE` / `ORG_HISTORY_PROOF_UNAVAILABLE` |
| `renewal-removed` | Only the first archive timestamp of the base record | `INVALID` / `ERS_FINAL_PROTECTION_EXPIRED` |

`renewal-removed` was cut from the evidence record of the base case. Its first archive timestamp is copied unchanged, so the first proof of existence stays valid, but nothing extends its protection to the knowledge time. The `late-renewal` case of the base corpus covers a renewal that exists and comes too late, `ERS_RENEWAL_LATE`.

Each manifest case declares its record as `absent`, `null` or `bytes`. Only `bytes` names a record file, stored as base64 with one LF. Every expected file holds the complete result, and the replay compares all of it.

```sh
node reference/organization-missing-record-vectors.mjs
node --test reference/organization-missing-record-vectors.test.mjs
```

`tools/freeze-organization-missing-record-vectors.mjs --write` created these files. It signs nothing, fixes each outcome before it captures a result, and does not overwrite existing vectors. The tests rebuild every file and compare the bytes.
