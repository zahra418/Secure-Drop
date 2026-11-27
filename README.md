# SecureDrop

A learning project that follows a file through its whole life: encrypted on your
machine, sent over an encrypted channel, stored encrypted on a server, and
decrypted again, with every step made visible.

![Dashboard](docs/dashboard-preview.png)

| Stage | What it shows | Status |
|---|---|---|
| 1. Vault | Encryption at rest with a password | ✅ done |
| 2. Secure channel | Encryption in transit (key exchange + AES) | ✅ done |
| 3. Server storage | Envelope encryption (per-file keys + master key) | ✅ done |
| 4. Dashboard | The file's state at every hop | ✅ done |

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

## Stage 2: the secure channel

Open two terminals (activate the venv in both).

```bash
# terminal 1: the server (--wiretap prints the raw bytes of every request)
securedrop serve --wiretap --allow-plaintext

# terminal 2: the client
securedrop send secret.txt -v                         # upload, encrypted
securedrop ls                                         # list files on the server
securedrop get secret.txt -o copy.txt                 # download
securedrop send secret.txt --name p.txt --plaintext   # NO encryption, for comparison
```

The first time the client connects, it prints the server's fingerprint and saves it
in `~/.securedrop/known_hosts.json`. It should match what the server printed at startup.

### Sniff it for real

While the server runs, open a third terminal and watch the actual network traffic
(on Mac the local network interface is `lo0`; on Linux use `lo`):

```bash
sudo tcpdump -i lo0 -A -s0 'tcp port 8000'
```

Send a file normally: you'll see random bytes. Send it with `--plaintext`: you'll see
your file's contents in clear text.

### How it works

```
CLIENT                                                   SERVER
make throwaway X25519 key pair                           has a long-term Ed25519 identity key
        ── client public key + random ──────────────────►
                                                         make throwaway X25519 key pair
                                                         shared = X25519(server priv, client pub)
                                                         sign(everything so far) with identity key
        ◄── server public key + random + signature ──────
check signature + pinned identity
shared = X25519(client priv, server pub)   ← same value, never sent
HKDF(shared) → key A (client→server), key B (server→client)

        ── AES-GCM(key A, seq 0, "upload secret.txt" + data) ──►
        ◄── AES-GCM(key B, seq 0, "ok") ─────────────────────────
```

- **X25519 key exchange**: both sides combine their own private key with the other's
  public key and get the same secret. Someone who saw only the public keys can't.
- **Ed25519 signature + pinning**: proves the reply came from the real server, so an
  attacker in the middle can't swap in their own key. This is the job HTTPS
  certificates do; here we use "trust on first use" like SSH.
- **HKDF**: turns the shared secret into two AES keys, one per direction.
- **Sequence numbers**: each message has a counter that is part of the nonce and is
  authenticated. The server only accepts the next number, so recorded messages can't
  be replayed.
- **Fresh keys every connection**: the X25519 keys are thrown away, so stealing the
  server's identity key later doesn't decrypt old recorded traffic ("forward secrecy").

### What's protected

| Attack | Result |
|---|---|
| Eavesdropping | Sees only random bytes; even file names are hidden |
| Changing a byte in transit | Rejected: authentication fails |
| Replaying a recorded request | Rejected: wrong sequence number |
| Impostor server | Rejected: identity doesn't match the pinned one |

### Notes

- This is a teaching version of what TLS does. For a real deployment, put the server
  behind HTTPS too; never invent your own protocol for production.
- `--allow-plaintext` exists only for the comparison demo. It's off by default.
- `server_data/identity.key` is the server's private key: keep it out of git.
- Uploaded files are stored encrypted on the server (stage 3).

## Stage 3: encrypted storage on the server

Nothing new to type for uploads: files sent with `securedrop send` are now stored
encrypted. Two admin commands run on the server machine:

```bash
securedrop store-inspect secret.txt   # what someone who stole the server disk sees
securedrop rotate-key -v              # new master key; re-wrap every file's data key
```

Run `securedrop serve --wiretap` to watch each upload get its own key.

### How it works (envelope encryption)

```
                    keyring.json (master key)
                           │ wraps
           ┌───────────────┼───────────────┐
           ▼               ▼               ▼
     data key A       data key B       data key C      ← one random key per file
           │ encrypts      │               │
           ▼               ▼               ▼
      report.txt       photo.jpg       notes.txt       ← stored as *.sdenc
```

Upload: generate a random data key → encrypt the file with it → encrypt ("wrap")
the data key with the master key → store the wrapped key next to the ciphertext.
Download is the same in reverse.

Why two layers instead of one key for everything:

- **Damage stays small**: one leaked data key exposes one file, not all of them.
- **The master key barely works**: it only encrypts 32-byte data keys. In real
  systems (AWS KMS, Google Cloud KMS, HashiCorp Vault) it lives in special hardware
  and never leaves it.
- **Cheap rotation**: changing the master key means re-wrapping each file's small
  data key. The file contents stay as they are, even for terabytes of data.

### What's protected

| Attack | Result |
|---|---|
| Stealing the disk without the keyring | Only ciphertext; files can't be opened |
| Changing bytes in a stored file | Rejected: authentication fails |
| Renaming or swapping files on disk | Rejected: the name is part of the authenticated data |
| Old master key leaked, after a rotation | Useless: files are now wrapped with the new key |

### Stored file format (`*.sdenc`)

| Bytes | Field |
|---|---|
| 0–3 | magic `SDE1` |
| 4 | version |
| 5–12 | master key id |
| 13–24 | nonce used to wrap the data key |
| 25–72 | wrapped data key (32 + 16-byte tag) |
| 73–84 | nonce used to encrypt the file |
| 85– | file ciphertext + 16-byte tag |

### Notes

- Here the keyring sits in `server_data/keys/`, on the same machine as the data, to keep
  the demo simple. In production it would be in a KMS, and stealing the server's disk
  alone would give an attacker nothing.
- File names are still visible on disk (`report.txt.sdenc`); only contents are encrypted.
- Rotation is crash-safe: old master keys are deleted only after every file has moved,
  so if it's interrupted, just run it again. It locks the store, so it's safe to run
  while the server is up (Mac/Linux).
- Stage 2 stored plaintext files in `server_data/files/`. They're no longer used and the
  server warns if that folder exists: re-upload what you need, then delete it.

## Stage 4: the dashboard

A web page that sends one file through the whole system and shows it at every stop.

```bash
# terminal 1
securedrop serve

# terminal 2 (same folder, so it can look at server_data)
securedrop dashboard
```

Your browser opens at http://127.0.0.1:8001. Type a message (or choose a file up to 1 MiB)
and press **Send it**. You'll see six stops:

| # | Stop | What you see |
|---|---|---|
| 1 | Your file | The original, readable |
| 2 | Handshake | Public keys sent, the shared secret that was never sent, session keys |
| 3 | On the network | What a sniffer sees without encryption vs. with it, side by side |
| 4 | On the server's disk | The stored bytes, master key id and wrapped data key: no plaintext |
| 5 | Downloaded back | Readable again, checked identical to the original |
| 6 | Attacker changes one byte | The server rejects it |

Everything is real: the dashboard is a client of your running server, and stop 4 reads the
server's actual files. That's also why it must run on the same machine as the server
(`--data-dir` if the server's data folder is elsewhere).

## Project layout

```
src/securedrop/
  cli.py             all commands
  core/
    crypto_core.py   Argon2id key derivation + AES-256-GCM
    tracer.py        step recorder that makes every stage visible
  at_rest/
    vault.py         stage 1: password-protected .vault files
    storage.py       stage 3: envelope-encrypted server storage + key rotation
  transit/
    channel.py       stage 2: handshake, session keys, encrypted records
    client.py        stage 2: client + server identity pinning
    server.py        stage 2: FastAPI server
  dashboard/
    app.py           stage 4: runs the journey, returns every stop
    index.html       stage 4: the web page
tests/
docs/
```
