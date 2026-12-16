# Runbook: T200 terminal record crypto (FIX-007, findings F-008, F-022, F-031)

Status: **deferred - needs the terminal vendor / hardware programme.**

## Problem
* `iot/firmware/crypto.c`: one AES-128 key (`DEVICE_KEY`) shared by all 48,000 T200
  terminals, ECB mode, CRC32 as the "integrity" tag. Extracting the key from one
  device decrypts and forges records for the whole fleet.
* `tiny-crypto 1.2` is statically linked and not OTA-upgradeable; 38 KB free flash.

## Why it cannot be fixed in this repository
Changing the record format requires new firmware built and certified with the
vendor's toolchain (PCI PTS re-evaluation), and per-device keys must be injected
at manufacture or via a remote key-loading ceremony from the HSM. Neither can be
done from source here.

## Prepared in-repo
* `iot/backend/records.py`: backend for record format v2 - per-device keys
  derived from an HSM-held BDK (HKDF-SHA256), AES-CCM with 8-byte tag, monotonic
  counter replay protection, version byte for agility. Tested in
  `tests/test_iot_records.py`; acts as the reference implementation/test vectors
  for the vendor.
* Device manifest annotated with target state.

## Steps
1. Vendor: implement v2 (AES-CCM on top of the existing AES core, ~1-2 KB flash).
2. HSM: create BDK, remote-key-load per-device keys (or inject at refurbishment).
3. Roll out v2 firmware via OTA (images signed per FIX-016/FIX-019); backend accepts
   v1 and v2 during transition, alarms on v1 from upgraded serials.
4. After the last device is upgraded or retired: reject v1, destroy the fleet key.
5. Devices that cannot take the firmware (flash budget) -> hardware refresh (T300).
