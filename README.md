# SecureDrop

A learning project that follows a file through its whole life: encrypted on your
machine, sent over an encrypted channel, stored encrypted on a server, and
decrypted again, with every step made visible.

| Stage | What it shows | Status |
|---|---|---|
| 1. Vault | Encryption at rest with a password | ✅ done |
| 2. Secure channel | Encryption in transit (key exchange + AES) | next |
| 3. Server storage | Envelope encryption (per-file keys + master key) | |
| 4. Dashboard | The file's state at every hop | |

## Setup

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

## Stage 1: the vault

```bash
securedrop lock secret.txt -v          # -> secret.txt.vault  (asks for a password twice)
securedrop inspect secret.txt.vault    # what an attacker sees without the password
securedrop unlock secret.txt.vault -v  # -> secret.txt
```

`-v` prints every step. Without installing, use `python -m securedrop ...` instead.

### How it works

```
password ──┐
           ├─► Argon2id ──► 256-bit key ──┐
random salt┘                              │
                                          ▼
plaintext ─────────────────────────► AES-256-GCM ──► ciphertext + auth tag
                     random nonce ──►     ▲
                                          │
              header (salt, nonce, settings) as "associated data"
```

- **Argon2id** turns a password into a key. It's deliberately slow and memory-hungry
  (64 MiB per attempt), so guessing passwords by brute force is expensive.
- **Salt**: random per file, so the same password gives a different key for each file.
- **AES-256-GCM** encrypts *and* authenticates. Decryption checks the 16-byte tag first:
  a wrong password or a single flipped bit anywhere in the file is rejected, and nothing is written.
- **Nonce**: random per encryption, so encrypting the same file twice gives different output.
- **Header as associated data**: the salt, nonce and settings must stay readable, so they
  aren't encrypted, but they're covered by the tag, so they can't be altered.

### File format (`.vault`)

| Bytes | Field |
|---|---|
| 0–3 | magic `SDV1` |
| 4 | version |
| 5–13 | Argon2id memory (KiB), iterations, lanes |
| 14–29 | salt (16) |
| 30–41 | nonce (12) |
| 42– | ciphertext + 16-byte tag |

### Notes

- Verbose mode prints the derived key so you can watch the process. That's for learning;
  a real tool would never display it.
- The whole file is encrypted in memory, so it suits documents rather than multi-GB files.
- `SECUREDROP_PASSWORD` env var is supported for scripted demos; the prompt is safer.
- If you forget the password, the file can't be recovered. That's the point.

## Project layout

```
securedrop/
  tracer.py       step recorder used by every stage (and later the dashboard)
  crypto_core.py  Argon2id key derivation + AES-256-GCM, reused by later stages
  vault.py        stage 1: .vault format, seal/open, file helpers
  cli.py          command line
tests/
```
