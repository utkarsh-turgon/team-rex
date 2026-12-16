# Runbook: clearing-house IPsec tunnel (FIX-008, findings F-012, F-018, F-052, F-057)

Status: **deferred - requires Clearing House Ltd (peer) changes.**

The peer only supports IKEv1 / 3DES / SHA-1 / modp1024 (`third_party/vendor_inventory.yaml`).
Changing our side alone would drop card settlement traffic, so the legacy
`conn clearing-house` stays active and a hardened `conn clearing-house-v2` is
staged (`auto=ignore`) in `infra/ipsec.conf`:

* IKEv2, `aes256gcm16-prfsha384-ecp384` + `ke1_mlkem768` (RFC 9370 hybrid ML-KEM,
  strongSwan >= 6.0), classical ECP-384 fallback proposal.
* ESP `aes256gcm16` with PFS (ecp384 + ML-KEM-768).
* Certificate authentication (ECDSA/RSA) until ML-DSA for IKEv2 is available (F-052).

## Steps
1. Commercial/Security: raise with Clearing House Ltd contact (unknown in
   inventory - find owner); contract renewal 2028-01-31 is the latest lever.
2. Agree proposal set; test in a maintenance window with `ipsec up clearing-house-v2`.
3. Cut over: set `clearing-house-v2` to `auto=start`, legacy to `auto=ignore`, then delete legacy conn.
4. Upgrade gateways to strongSwan >= 6.0 (swanctl) for ML-KEM support.
5. Until cut-over, compensate: settlement batches are already AES-256-GCM encrypted at the
   application layer (FIX-005), so the tunnel is no longer the only confidentiality control.
