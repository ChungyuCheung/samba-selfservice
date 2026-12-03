#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Create or reset the dedicated Samba Web administrator credential."""

import argparse
import base64
import getpass
import hashlib
import json
import os
import secrets
import string
import sys
import tempfile
import time
from pathlib import Path

AUTH_FILE = Path(os.environ.get("SAMBA_ADMIN_AUTH_FILE") or (Path(__file__).resolve().parent.parent / "config" / "admin_auth.json"))


def b64(value):
    return base64.b64encode(value).decode("ascii")


def write_auth(username, password, must_change):
    if not username or len(username) > 64:
        raise ValueError("invalid administrator username")
    if len(password) < 12 or len(password) > 128 or "\n" in password or "\r" in password:
        raise ValueError("password must be 12-128 characters without newlines")
    previous = {}
    if AUTH_FILE.exists():
        try:
            with AUTH_FILE.open("r", encoding="utf-8") as f:
                previous = json.load(f)
        except Exception:
            previous = {}
    salt = secrets.token_bytes(16)
    cfg = {"username": username, "salt": b64(salt), "n": 32768, "r": 8, "p": 1,
           "must_change": bool(must_change), "email": str(previous.get("email", "")).strip(),
           "updated_at": int(time.time())}
    cfg["hash"] = b64(hashlib.scrypt(password.encode("utf-8"), salt=salt, n=cfg["n"], r=cfg["r"], p=cfg["p"], maxmem=67108864, dklen=32))
    AUTH_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".admin-auth.", dir=str(AUTH_FILE.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, AUTH_FILE)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--username", default="samba-admin")
    p.add_argument("--generate", action="store_true")
    p.add_argument("--password-stdin", action="store_true")
    p.add_argument("--no-force-change", action="store_true")
    args = p.parse_args()
    if args.generate:
        alphabet = string.ascii_letters + string.digits + "!@#%_-+="
        password = "".join(secrets.choice(alphabet) for _ in range(22))
    elif args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass("New administrator password: ")
        if password != getpass.getpass("Repeat password: "):
            raise SystemExit("passwords do not match")
    write_auth(args.username, password, not args.no_force_change)
    print("Administrator credential updated:", args.username)
    if args.generate:
        print("INITIAL_PASSWORD=" + password)
        print("The Web UI will require an immediate password change.")


if __name__ == "__main__":
    main()
