# SecureDrop

A hands-on Python project that shows how encryption really works by following one file
through its whole life: encrypted on your computer, sent over an encrypted connection,
stored encrypted on a server, and decrypted again. Every step is visible, from the keys
being created to the exact bytes an attacker would see.

![Dashboard](docs/dashboard-preview.png)

It covers the two places data needs protecting:

- **Encryption in transit**: while data travels over a network (what HTTPS does)
- **Encryption at rest**: while data sits on a disk (what cloud storage does)

## Quick start

You need **Python 3.10 or newer**.

**1. Get the project and install it** (once):

```bash
git clone https://github.com/zahra418/Secure-Drop.git
cd Secure-Drop
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

On Windows, activate with `.venv\Scripts\activate` instead.

**2. Start the server** in that terminal and leave it running:

```bash
securedrop serve
```

**3. Open the dashboard** in a second terminal, from the same folder:

```bash
source .venv/bin/activate
securedrop dashboard
```

Your browser opens at http://127.0.0.1:8001. Type a message, press **Send it**, and
scroll through the journey. Press `Ctrl+C` in each terminal to stop.

## What the dashboard shows

| # | Stop | What you see |
|---|---|---|
| 1 | Your file | The original, readable |
| 2 | Handshake | The public keys that were sent, and the shared secret that never was |
| 3 | On the network | What a sniffer sees without encryption vs. with it, side by side |
| 4 | On the server's disk | Only encrypted bytes, plus the locked key that protects them |
| 5 | Downloaded back | Readable again, and checked identical to the original |
| 6 | Attacker changes one byte | The server detects it and refuses |

Nothing is simulated: the dashboard is a real client of your running server, and stop 4
reads the server's actual files.

## How it works

The project uses three techniques, one for each part of the journey.

### 1. Locking a file with a password

Used by the `lock` / `unlock` commands.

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
  a wrong password or a single flipped bit anywhere in the file is rejected.
- **Nonce**: random per encryption, so encrypting the same file twice gives different output.
- **Header as associated data**: the salt, nonce and settings must stay readable, so they
  aren't encrypted, but they're covered by the tag, so they can't be altered.

### 2. Sending a file securely (encryption in transit)

How the client and server agree on a secret key over a network anyone can watch.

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
  attacker in the middle can't swap in their own key. HTTPS certificates do this job;
  here the client remembers the server's key on first contact, like SSH does.
- **HKDF**: turns the shared secret into two AES keys, one per direction.
- **Sequence numbers**: each message carries a counter, so a recorded message can't be
  sent again later.
- **Fresh keys every connection**: old recorded traffic stays safe even if the server's
  identity key is stolen later ("forward secrecy").

### 3. Storing files securely on the server (envelope encryption)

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

Each upload gets its own random data key. The file is encrypted with it, and the data key
is itself encrypted ("wrapped") with the master key. This is the same pattern used by
AWS KMS, Google Cloud KMS and HashiCorp Vault. Why two layers:

- **Damage stays small**: one leaked data key exposes one file, not all of them.
- **The master key is rarely used**: it only touches 32-byte data keys, so in real systems
  it can stay locked inside special hardware.
- **Cheap rotation**: changing the master key re-wraps the small data keys. The files
  themselves aren't touched, even if there are terabytes of them.

### What's protected

| Attack | Result |
|---|---|
| Sniffing the network | Only random bytes; even file names are hidden |
| Changing a byte in transit | Rejected: the authentication tag doesn't match |
| Replaying a recorded request | Rejected: wrong sequence number |
| Pretending to be the server | Rejected: identity doesn't match the remembered one |
| Stealing the server's disk (without the keys) | Only ciphertext |
| Changing, renaming or swapping stored files | Rejected: the file name is authenticated too |
| Using an old master key after a rotation | Useless: files are wrapped with the new key |
| Wrong password on a `.vault` file | Rejected, and nothing is written |

## Using the command line

The dashboard runs everything for you, but each step also has its own command. Add `-v`
to most commands to print every step of the process.

| Command | What it does |
|---|---|
| `securedrop lock FILE` | Encrypt a file with a password, giving `FILE.vault` |
| `securedrop unlock FILE.vault` | Decrypt it again |
| `securedrop inspect FILE.vault` | Show what someone without the password can see |
| `securedrop serve` | Start the server (`--wiretap` prints the raw bytes of every request) |
| `securedrop send FILE` | Upload a file over the encrypted connection |
| `securedrop ls` | List files on the server |
| `securedrop get NAME` | Download a file (`-o` to choose where) |
| `securedrop store-inspect NAME` | Show how a file is stored on the server's disk |
| `securedrop rotate-key` | Replace the master key and re-wrap every file's data key |
| `securedrop dashboard` | Open the web dashboard |

### Try the password vault

```bash
echo "my secret message" > secret.txt
securedrop lock secret.txt -v
securedrop inspect secret.txt.vault
securedrop unlock secret.txt.vault -o unlocked.txt -v
```

When it asks for a password, nothing appears as you type. That's normal.

### Watch encryption in transit

Start the server with extra logging and the comparison mode switched on:

```bash
securedrop serve --wiretap --allow-plaintext
```

In a second terminal, send the same file with and without encryption:

```bash
securedrop send secret.txt -v
securedrop send secret.txt --name plain.txt --plaintext
```

The server log shows random bytes for the first and your readable message for the second.
To see it on the real network, run this in a third terminal before sending (on Linux, use
`lo` instead of `lo0`):

```bash
sudo tcpdump -i lo0 -A -s0 'tcp port 8000'
```

### Look at the server's storage

```bash
securedrop store-inspect secret.txt
securedrop rotate-key -v
securedrop get secret.txt -o after-rotation.txt
```

After rotation, the file has a new master key id but downloads exactly as before.

## Project layout

```
src/securedrop/
  cli.py             all commands
  core/
    crypto_core.py   Argon2id key derivation + AES-256-GCM
    tracer.py        step recorder that makes every stage visible
  at_rest/
    vault.py         password-protected .vault files
    storage.py       envelope-encrypted server storage + key rotation
  transit/
    channel.py       handshake, session keys, encrypted messages
    client.py        client + server identity pinning
    server.py        FastAPI server
  dashboard/
    app.py           runs the journey and returns every stop
    index.html       the web page
tests/               76 tests, including tampering, replay and impostor attacks
docs/
```

Built with Python's [`cryptography`](https://cryptography.io) library, FastAPI, uvicorn and httpx.

## Running the tests

```bash
pytest
```

## Good to know

- **This is for learning.** Stage 2 is a teaching version of what TLS does. A real
  deployment should use HTTPS and proven protocols, never a home-made one.
- **Keys live next to the data here.** The master keyring is in `server_data/keys/` to keep
  the demo simple. In production it would be in a key management service, so stealing the
  server's disk alone would give an attacker nothing.
- **Keep `server_data/` private.** It holds the server's private identity key and the master
  keyring. It's in `.gitignore`, so it never gets committed.
- **File names are visible on the server's disk** (`report.txt.sdenc`); only the contents are
  encrypted. They are hidden on the network.
- **Verbose mode prints keys** so you can follow the process. A real tool would never do that.
- **A forgotten vault password can't be recovered.** That's the point of encryption.
- **Files are processed in memory**, so this suits documents rather than multi-GB files.
- **`--allow-plaintext` is only for the comparison demo** and is off by default.
- **The dashboard must run on the same machine as the server**, because stop 4 reads the
  server's files (use `--data-dir` if they're in another folder).
- **Key rotation is crash-safe**: old master keys are deleted only after every file has moved,
  so if it's interrupted, just run it again.

<details>
<summary><b>File formats</b></summary>

**`.vault` (password-locked file)**

| Bytes | Field |
|---|---|
| 0–3 | magic `SDV1` |
| 4 | version |
| 5–13 | Argon2id memory (KiB), iterations, lanes |
| 14–29 | salt (16) |
| 30–41 | nonce (12) |
| 42– | ciphertext + 16-byte tag |

**`*.sdenc` (file stored on the server)**

| Bytes | Field |
|---|---|
| 0–3 | magic `SDE1` |
| 4 | version |
| 5–12 | master key id |
| 13–24 | nonce used to wrap the data key |
| 25–72 | wrapped data key (32 + 16-byte tag) |
| 73–84 | nonce used to encrypt the file |
| 85– | file ciphertext + 16-byte tag |

</details>