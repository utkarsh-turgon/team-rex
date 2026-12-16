# Runbook: payment HSM keys (FIX-015, findings F-032, F-037, F-053)

Status: **deferred - requires HSM vendor firmware and external coordination.**

| Key | Today | Target | Blocker |
| --- | --- | --- | --- |
| master-wrapping-key | RSA-2048 wrap, never rotated (2017) | AES-256 KW now; ML-KEM-1024 when available | Vendor key ceremony; no PQC firmware |
| pin-encryption-key | 3DES-168, never rotated (2016) | AES PIN blocks (ISO 9564-1 format 4), AES DUKPT, 365-day rotation | HSM firmware + acquirer / card networks |
| token-signing-key | ECDSA P-256 | ML-DSA-65 or hybrid | Vendor has no PQC roadmap |

In-repo preparation done:
* `kms/hsm_config.yaml` annotated with targets/status per key.
* `kms/key_rotation.py` (FIX-010) now reports `rotation_days: never` keys as overdue,
  so these two keys alert every night until rotated.
* `tests/test_hsm_inventory.py` checks the nightly job flags them.

Steps:
1. Procurement: make FIPS 203/204 support + published roadmap a condition of the
   2027-06-30 ExampleHSM renewal; evaluate alternative vendors (CloudKMS already
   announced ML-KEM/ML-DSA).
2. Rotate master-wrapping-key to AES-256 (KWP) via a dual-control ceremony; re-wrap children.
3. Plan PIN key migration with acquirer (format 4 + AES DUKPT for terminals).
