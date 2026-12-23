# Organization history boundary vectors

Synthetic cases at the boundaries between three times: A, the declared execution time; P, the upper bound of the first timestamp over the original package; and K, the knowledge time. They supplement the [organization history corpus](../organization-history-rar2/README.md) and use the same format, loader and runner. The rules are in [historical organization evidence](../../../docs/organization-history.md) and [historical validation](../../../docs/historical-validation.md).

| Cases                          | Boundary                                                                           |
| ------------------------------ | ---------------------------------------------------------------------------------- |
| `compromise-after-proof-*`     | A compromise that is learned later and starts after P does not reach the operation |
| `successor-root-alone`         | A root transition that only the new root signs                                     |
| `revocation-at-*`              | An ordinary revocation effective at P or at A                                      |
| `status-after-knowledge-*`     | Status published after K gives no coverage at K                                    |
| `revocation-after-knowledge-*` | A revocation published after K withholds acceptance                                |
| `history-after-knowledge`      | The only manifest that would cover K is published after it                         |
| `later-history-*`              | A manifest published after K beside a history that covers K                        |
| `last-protection-ends-*`       | The end of the last timestamp's protection before, at and after K                  |
| `accuracy-*`, `exact-proof-*`  | The accuracy of the first timestamp moves P onto a deadline                        |
| `receipt-authority-ends-*`     | A receipt authority appointment that ends before or at A                           |

Each case has an overall result and separate results for the view at P, the view at K and preservation. `manifest.json` lists every file with its hash. The provenance file names the sources and the commit that the cases were made from. All identities and keys are synthetic, and no private key is included.

Replay the cases with `node --test reference/organization-history-boundary-vectors.test.mjs`.
