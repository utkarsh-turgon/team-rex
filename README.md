# AcmePay (demo)

AcmePay is a fictional payments company. This repository holds a small slice of
its platform: the customer API, its infrastructure configs, PKI, release signing,
key management, the firmware for its card terminals, and a list of vendors.

It exists only as a test bed for the security migration workflow. Nothing here
is production code and every key in it is a throwaway.

## Layout

| Folder | What is in it |
| --- | --- |
| `app/` | Python API: login, sessions, partner tokens, card and statement storage, file uploads |
| `pki/` | Internal CA config, certificate inventory and generated certificates |
| `infra/` | Web server, SSH, VPN and IPsec configs |
| `signing/` | Release, firmware and document signing |
| `kms/` | HSM and key rotation settings |
| `iot/` | Card terminal firmware and device manifest |
| `third_party/` | Dependencies and vendor inventory |
| `data/` | Sample export of the users table |
| `tests/` | Unit tests for the API |

## Running the tests

```
pip install -r requirements.txt   # cryptography >= 50 (ML-DSA/ML-KEM)
python -m unittest discover -s tests -v
```

Certificates and keys in `pki/certs/` are created by `pki/generate_certs.sh`.
