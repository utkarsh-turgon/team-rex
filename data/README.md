# data/

`users.csv` is a **redacted** sample of the users table (FIX-011, finding F-020).
The original export contained unsalted MD5/SHA-1 password hashes and plaintext
API tokens. Password hashes and API tokens are replaced by `REDACTED`; the
`password_scheme` column records which legacy scheme each account still uses so
the migration (rehash-on-login / `wrap_legacy_hash`, FIX-003) can be tracked.

Never commit real exports. Human follow-ups: purge the original file from git
history, force a password reset for the listed accounts, and rotate their API tokens.
