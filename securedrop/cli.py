"""Command line for the vault.

    python -m securedrop lock    secret.txt            -> secret.txt.vault
    python -m securedrop unlock  secret.txt.vault      -> secret.txt
    python -m securedrop inspect secret.txt.vault      (what an attacker sees)

Add -v to any command to watch every step of the process.
"""

import argparse
import getpass
import os
import sys
from pathlib import Path

from . import vault
from .tracer import Tracer


def _password(confirm: bool) -> str:
    # SECUREDROP_PASSWORD exists for scripts/demos; interactive prompt is preferred.
    env = os.environ.get("SECUREDROP_PASSWORD")
    if env is not None:
        return env
    pw = getpass.getpass("Password: ")
    if confirm and getpass.getpass("Confirm password: ") != pw:
        raise vault.VaultError("Passwords don't match.")
    return pw


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="securedrop", description="Password-protected file vault (AES-256-GCM + Argon2id).")
    sub = ap.add_subparsers(dest="cmd", required=True)

    for name, help_ in (("lock", "encrypt a file"), ("unlock", "decrypt a .vault file")):
        p = sub.add_parser(name, help=help_)
        p.add_argument("file", type=Path)
        p.add_argument("-o", "--output", type=Path, help="output path")
        p.add_argument("-f", "--force", action="store_true", help="overwrite output if it exists")
        p.add_argument("-v", "--verbose", action="store_true", help="show every step")

    p = sub.add_parser("inspect", help="show what's visible in a .vault file without the password")
    p.add_argument("file", type=Path)

    args = ap.parse_args(argv)
    try:
        if args.cmd == "inspect":
            for k, v in vault.inspect_file(args.file).items():
                print(f"{k:>20}: {v}")
            return 0

        tracer = Tracer(verbose=args.verbose)
        if args.cmd == "lock":
            out = vault.lock_file(args.file, _password(confirm=True), args.output, args.force, tracer=tracer)
            print(f"\nLocked -> {out}")
        else:
            out = vault.unlock_file(args.file, _password(confirm=False), args.output, args.force, tracer=tracer)
            print(f"\nUnlocked -> {out}")
        return 0
    except (vault.VaultError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
