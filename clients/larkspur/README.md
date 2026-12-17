# Larkspur Clinics (demo)

Larkspur Clinics is a fictional chain of outpatient clinics. This folder holds a
small slice of its patient platform: the records service, prescription signing,
the lab-results feed, nightly backups, the patient web portal and the configs
that deploy them.

It exists only as a test bed for the security migration workflow. Nothing here
is production code and every key in it is a throwaway.

| Folder | What is in it |
| --- | --- |
| `app/` | Python services: login, patient notes, prescriptions, lab feed, backups, exports |
| `web/` | Patient portal front-end helpers |
| `infra/` | nginx edge config, Kubernetes manifests, certificate inventory |
| `docs/` | Partners and vendors |
| `tests/` | Unit tests |

Medical records must be kept for 25 years. Prescriptions are legally binding
for 10 years after they are issued.

## Running the tests

```
pip install "cryptography>=42"
cd clients/larkspur && python3 -m unittest discover -s tests -v
```
