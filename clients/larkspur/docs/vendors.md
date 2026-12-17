# Partners and vendors

| Vendor | Service | Crypto notes |
| --- | --- | --- |
| Example RefLab | Lab results feed (HL7 v2 over HTTPS) | Their endpoint only negotiates TLS 1.0. No post-quantum roadmap shared; next platform refresh "not before 2029". |
| BookWell | Appointment booking webhooks | HMAC-SHA256 signed webhooks. Publishes a PQ roadmap (hybrid TLS in 2027). |
| VaultCo | Offsite backup storage | Accepts any client-side encryption. |
