# Third-party crypto dependency notes (FIX-012, FIX-017)

## Merchant portal (package.json)
| Package | Was | Now | Notes |
| --- | --- | --- | --- |
| jsonwebtoken | 8.5.1 | 9.0.3 | CVE-2022-23529/23539/23540/23541 fixed. Always pass `algorithms: [...]` to `jwt.verify`; 9.x rejects `none`/weak RSA keys by default. |
| crypto-js | 3.1.9-1 | 4.2.0 | CVE-2023-46233 (PBKDF2 defaulted to SHA-1, 1 iteration). 4.2 changes PBKDF2 defaults -> previously derived keys change: pass explicit `hasher`/`iterations` when re-deriving legacy keys. Prefer WebCrypto / Node `crypto`. |
| node-rsa | 0.4.2 | 2.1.0 | Maintained release. Still RSA (quantum-vulnerable): new code should use Node `crypto` with ECDSA P-384 now and ML-DSA when Node/OpenSSL 3.5 exposes it. |
| md5 | 2.2.1 | 2.2.1 | **Deferred (FIX-021)**: callers live in portal source that is not in this repo. Replace call sites with `crypto.createHash('sha256')`, then drop the package. |

## Settlement service (requirements.txt)
See FIX-012 in `docs/pq-migration.md`.
