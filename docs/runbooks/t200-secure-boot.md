# Runbook: T200 secure boot (FIX-016, finding F-036)

Status: **deferred - requires a hardware revision / fleet refresh.**

`iot/firmware/bootloader.c` verifies firmware with ECDSA P-256 against a public key
in ROM. `bootloader_updatable: false`, so the 48,000 deployed T200 terminals can
never verify anything else. ECDSA P-256 is breakable by a CRQC, and planned end of
service is 2041-12-31 - inside common CRQC risk windows.

## What is possible in software (done)
* FIX-019: firmware images are signed with a versioned, crypto-agile manifest
  (`signing/firmware_sign.py`, `acmepay-fw-sig/v2`) carrying BOTH the ECDSA P-256
  signature the T200 ROM needs AND an ML-DSA-65 signature. Backend/OTA servers and
  future hardware verify both; T200 keeps verifying the classical leg.
* OTA servers should additionally only serve images whose ML-DSA leg verifies,
  limiting what a classical-only forgery can reach through official channels.

## Hardware programme (human / vendor)
1. Next terminal revision (T300): boot ROM with hybrid verification - ML-DSA-65 (or
   LMS/XMSS per NIST SP 800-208, smaller verifier) AND ECDSA P-384, with key-slot
   agility (multiple ROM/OTP key hashes, revocation).
2. Plan T200 replacement well before end-of-service; prioritise high-value merchants.
3. Protect the ECDSA firmware signing key in an HSM with dual control (compensating control).
