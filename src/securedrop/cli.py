"""Command line.

Stage 1, the vault (encryption at rest):
    securedrop lock    secret.txt            -> secret.txt.vault
    securedrop unlock  secret.txt.vault      -> secret.txt
    securedrop inspect secret.txt.vault      (what an attacker sees)

Stage 2, the secure channel (encryption in transit):
    securedrop serve                         start the server (another terminal)
    securedrop send    secret.txt            upload over the encrypted channel
    securedrop ls                            list files on the server
    securedrop get     secret.txt            download

Stage 3, encrypted storage on the server (envelope encryption):
    securedrop store-inspect secret.txt      what a stolen server disk reveals
    securedrop rotate-key                    new master key, re-wrap all data keys

Stage 4, the dashboard (follow one file through every stage in your browser):
    securedrop dashboard                     needs `securedrop serve` running

Add -v to any command (and --wiretap to serve) to watch every step.
"""

import argparse
import getpass
import os
import sys
from pathlib import Path

from .at_rest import vault
from .at_rest.storage import EncryptedFileStore, StoreError
from .core.tracer import Tracer
from .transit.channel import ChannelError
from .transit.client import DEFAULT_URL, ClientError, SecureDropClient


def _password(confirm: bool) -> str:
    # SECUREDROP_PASSWORD exists for scripts/demos; interactive prompt is preferred.
    env = os.environ.get("SECUREDROP_PASSWORD")
    if env is not None:
        return env
    pw = getpass.getpass("Password: ")
    if confirm and getpass.getpass("Confirm password: ") != pw:
        raise vault.VaultError("Passwords don't match.")
    return pw


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="securedrop", description="Encryption at rest and in transit, step by step.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    # stage 1
    for name, help_ in (("lock", "encrypt a file with a password"), ("unlock", "decrypt a .vault file")):
        p = sub.add_parser(name, help=help_)
        p.add_argument("file", type=Path)
        p.add_argument("-o", "--output", type=Path, help="output path")
        p.add_argument("-f", "--force", action="store_true", help="overwrite output if it exists")
        p.add_argument("-v", "--verbose", action="store_true", help="show every step")

    p = sub.add_parser("inspect", help="show what's visible in a .vault file without the password")
    p.add_argument("file", type=Path)

    # stage 2
    p = sub.add_parser("serve", help="run the SecureDrop server")
    p.add_argument("--host", default="127.0.0.1", help="default 127.0.0.1 (this computer only)")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--data-dir", type=Path, default=Path("server_data"))
    p.add_argument("--wiretap", action="store_true", help="print the raw bytes of every request")
    p.add_argument("--allow-plaintext", action="store_true", help="enable the insecure /plain demo endpoint")

    def client_opts(p):
        p.add_argument("--url", help="server URL (default $SECUREDROP_URL or http://127.0.0.1:8000)")
        p.add_argument("--plaintext", action="store_true", help="send WITHOUT encryption (demo)")
        p.add_argument("-v", "--verbose", action="store_true", help="show every step")

    p = sub.add_parser("send", help="upload a file to the server")
    p.add_argument("file", type=Path)
    p.add_argument("--name", help="name to store it under (default: file name)")
    client_opts(p)

    p = sub.add_parser("get", help="download a file from the server")
    p.add_argument("name")
    p.add_argument("-o", "--output", type=Path, help="output path (default: ./NAME)")
    p.add_argument("-f", "--force", action="store_true", help="overwrite output if it exists")
    client_opts(p)

    p = sub.add_parser("ls", help="list files on the server")
    client_opts(p)

    # stage 3 (run on the server machine; they read server_data directly)
    p = sub.add_parser("store-inspect", help="show what's stored on the server disk for a file")
    p.add_argument("name")
    p.add_argument("--data-dir", type=Path, default=Path("server_data"))

    p = sub.add_parser("rotate-key", help="create a new master key and re-wrap every file's data key")
    p.add_argument("--data-dir", type=Path, default=Path("server_data"))
    p.add_argument("-v", "--verbose", action="store_true", help="show every step")

    # stage 4
    p = sub.add_parser("dashboard", help="open a web page that follows a file through every stage")
    p.add_argument("--port", type=int, default=8001)
    p.add_argument("--url", help="server URL (default $SECUREDROP_URL or http://127.0.0.1:8000)")
    p.add_argument("--data-dir", type=Path, default=Path("server_data"), help="the server's data folder")
    p.add_argument("--no-browser", action="store_true", help="don't open the browser automatically")
    return ap


def _serve(args) -> int:
    import uvicorn

    from .transit.server import create_app

    app = create_app(args.data_dir, allow_plaintext=args.allow_plaintext, wiretap=args.wiretap)
    print(f"Server identity fingerprint: {app.state.identity_fingerprint}")
    print("Clients will see this the first time they connect; it should match.")
    if args.allow_plaintext:
        print("WARNING: plaintext mode is ON. /plain sends data unencrypted (demo only).")
    if app.state.legacy_plaintext_files:
        print(f"WARNING: {args.data_dir / 'files'} holds {len(app.state.legacy_plaintext_files)} unencrypted "
              "file(s) from stage 2. They are no longer served; re-upload what you need and delete that folder.")
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning" if args.wiretap else "info")
    return 0


def _client_cmd(args) -> int:
    tracer = Tracer(verbose=args.verbose)
    if args.cmd == "send" and not args.file.is_file():
        raise vault.VaultError(f"{args.file} is not a file.")
    if args.cmd == "get":
        out = args.output or Path(Path(args.name).name)
        if out.exists() and not args.force:
            raise vault.VaultError(f"{out} already exists (use --force to overwrite).")

    with SecureDropClient(args.url or DEFAULT_URL, plaintext=args.plaintext, tracer=tracer) as c:
        if args.cmd == "send":
            r = c.upload(args.file, args.name)
            print(f"\nUploaded {r['name']} ({r['size']} bytes)")
        elif args.cmd == "get":
            data = c.download(args.name)
            vault.atomic_write(out, data, args.force)
            print(f"\nDownloaded -> {out} ({len(data)} bytes)")
        else:
            files = c.list()
            if not files:
                print("No files on the server.")
            for f in files:
                print(f"{f['size']:>10}  {f['name']}")
    return 0


def _dashboard(args) -> int:
    import threading
    import webbrowser

    import uvicorn

    from .dashboard.app import create_dashboard_app

    if args.port == 8000 and not args.url:
        raise vault.VaultError("Port 8000 is the server's port; pick another with --port.")
    app = create_dashboard_app(args.url or DEFAULT_URL, args.data_dir)
    page = f"http://127.0.0.1:{args.port}"
    print(f"Dashboard: {page}   (server: {args.url or DEFAULT_URL}; press Ctrl+C to stop)")
    if not args.no_browser:
        threading.Timer(1.0, webbrowser.open, args=(page,)).start()
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")
    return 0


def _store_cmd(args) -> int:
    if not (args.data_dir / "keys" / "keyring.json").is_file():
        raise StoreError(f"No server data in {args.data_dir} (run `securedrop serve` there first, or pass --data-dir).")
    store = EncryptedFileStore(args.data_dir)
    if args.cmd == "store-inspect":
        for k, v in store.inspect(args.name).items():
            print(f"{k:>20}: {v}")
    else:
        r = store.rotate_master_key(Tracer(verbose=args.verbose))
        print(f"\nNew master key {r['new_key_id']}: re-wrapped {r['files_rewrapped']} file(s), "
              f"deleted {len(r['retired_keys'])} old key(s).")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.cmd == "serve":
            return _serve(args)
        if args.cmd in ("store-inspect", "rotate-key"):
            return _store_cmd(args)
        if args.cmd == "dashboard":
            return _dashboard(args)
        if args.cmd in ("send", "get", "ls"):
            return _client_cmd(args)
        if args.cmd == "inspect":
            for k, v in vault.inspect_file(args.file).items():
                print(f"{k:>20}: {v}")
            return 0

        tracer = Tracer(verbose=args.verbose)
        if not args.file.is_file():
            raise vault.VaultError(f"{args.file} is not a file.")
        if args.cmd == "lock":
            out = vault.lock_file(args.file, _password(confirm=True), args.output, args.force, tracer=tracer)
            print(f"\nLocked -> {out}")
        else:
            out = vault.unlock_file(args.file, _password(confirm=False), args.output, args.force, tracer=tracer)
            print(f"\nUnlocked -> {out}")
        return 0
    except (vault.VaultError, ChannelError, ClientError, StoreError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
