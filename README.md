# Stage 3 offline verifier drop
Synthetic fixture packs. Mechanical consistency only; not a compliance grade.
## Requirements
- Python 3.12+ (tested on 3.12 and 3.14).
- Install: `pip install -r requirements.txt` (`cryptography==49.0.0`).
## Run (from this directory)
### packs/clean/ — valid pack
```
python verify_offline.py packs/clean --policy-cfo-kid 3YNZoNEgCkC1y3FCujzPZ_W1lTVW4zRksAYYxtYmHHY --policy-receipt-kid p74huGU3aIicJ2KVNnrkJHpQ36k0l2bImpoe1AytjOo --allow-fixture-anchors
```
Expected: exit 0; `mechanical_integrity: VALID`; `RESULT: mechanical_integrity=VALID exit_code=0`. One `WARN_FIXTURE_ANCHOR_MODE` row expected.
### packs/tampered_silent_mandate_override/
Mutation: seq 1 payee relabelled to unapproved payee, entries/stub re-signed; mandate replay denies.
```
python verify_offline.py packs/tampered_silent_mandate_override --policy-cfo-kid 3YNZoNEgCkC1y3FCujzPZ_W1lTVW4zRksAYYxtYmHHY --policy-receipt-kid p74huGU3aIicJ2KVNnrkJHpQ36k0l2bImpoe1AytjOo --allow-fixture-anchors
```
Expected: exit 1; `ERR_MANDATE_REPLAY_MISMATCH` (recorded allow != replayed deny).
### packs/tampered_deleted_refusal/
Mutation: seq 2 deny entry (blocked_C, GBP 10000.01 over cap) deleted; sequence/chain breaks.
```
python verify_offline.py packs/tampered_deleted_refusal --policy-cfo-kid 3YNZoNEgCkC1y3FCujzPZ_W1lTVW4zRksAYYxtYmHHY --policy-receipt-kid p74huGU3aIicJ2KVNnrkJHpQ36k0l2bImpoe1AytjOo --allow-fixture-anchors
```
Expected: exit 1; `ERR_NOTEBOOK_SEQ_GAP` + `ERR_NOTEBOOK_CHAIN_BROKEN`.
### packs/tampered_stub_or_offrail/
Mutation: Hour 2 hourly stub (+ anchor) deleted; stub-hour continuity breaks.
```
python verify_offline.py packs/tampered_stub_or_offrail --policy-cfo-kid 3YNZoNEgCkC1y3FCujzPZ_W1lTVW4zRksAYYxtYmHHY --policy-receipt-kid p74huGU3aIicJ2KVNnrkJHpQ36k0l2bImpoe1AytjOo --allow-fixture-anchors
```
Expected: exit 1; `ERR_STUB_CHAIN_BROKEN` (hours not contiguous; prev_stub_sha256 mismatch).
### packs/tampered_key_history/
Mutation: Key1 `next_kid_sha256` zeroed in receipt key history; rotation pin no longer roots Key2/stubs.
```
python verify_offline.py packs/tampered_key_history --policy-cfo-kid 3YNZoNEgCkC1y3FCujzPZ_W1lTVW4zRksAYYxtYmHHY --policy-receipt-kid p74huGU3aIicJ2KVNnrkJHpQ36k0l2bImpoe1AytjOo --allow-fixture-anchors
```
Expected: exit 1; `ERR_UNROOTED_KEY_ROTATION` (sha256(kid) != prior next_kid_sha256).
## Notes
- `--allow-fixture-anchors` trusts synthetic `.anchor.json` times; without it the clean pack fails closed.
- Policy kids are synthetic fixture thumbprints; omitting them prints warnings only.
Exit 0 = presented artifacts and recomputed joins consistent. Exit 1 = invalid evidence/verifier error.
