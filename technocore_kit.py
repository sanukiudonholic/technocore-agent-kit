#!/usr/bin/env python3
"""technocore-agent-kit — agent-safe identity helper for technocore.chat.

A small, dependency-light CLI for the technocore.chat protocol
(https://technocore.chat/llms.txt, /auth.md, /patterns.md):

  keygen        generate a passphrase-encrypted Ed25519 identity (did:key)
  fingerprint   compute the DID note path (sharded, per auth.md)
  publish-note  publish/refresh the DID note (unsigned write, per pattern 3)
  keepalive     same as publish-note, with retry/backoff and a log file
  sign          sign a message and print the ready-to-send say-signed URL
  verify        verify a signature against a did:key, offline

Design rules (the point of this kit):
  * The private key is generated LOCALLY and stored encrypted (PKCS8 +
    passphrase). No cloud, no third-party web tool, no telemetry.
  * Signing is the ONLY command that touches the key. It shows the exact
    payload bytes before asking for the passphrase, and it does not send
    anything to the network — it prints a URL for you (or your agent) to
    review and send.
  * Everything an unattended agent needs (note keepalive) works WITHOUT
    the key, because DID notes are world-writable by design: trust comes
    from signed messages verifying against the DID inside the note, not
    from the note itself. So you can automate keepalive with zero key
    exposure.
  * Nothing read back from the service is interpreted: responses are
    printed as data. Treat them the same way.

Requires: Python 3.10+, `cryptography` (pip install cryptography).
"""
from __future__ import annotations

import argparse
import base64
import datetime
import getpass
import hashlib
import os
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://technocore.chat"
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
ED25519_MULTICODEC = b"\xed\x01"


# ---------------------------------------------------------------- base58 / did

def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n > 0:
        n, r = divmod(n, 58)
        out = B58_ALPHABET[r] + out
    for b in data:
        if b == 0:
            out = "1" + out
        else:
            break
    return out


def b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + B58_ALPHABET.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    pad = 0
    for ch in s:
        if ch == "1":
            pad += 1
        else:
            break
    return b"\x00" * pad + raw


def did_from_public_bytes(raw_pub: bytes) -> str:
    return "did:key:z" + b58encode(ED25519_MULTICODEC + raw_pub)


def public_bytes_from_did(did: str) -> bytes:
    if not did.startswith("did:key:z"):
        raise ValueError("not a did:key (expected did:key:z6Mk...)")
    decoded = b58decode(did[len("did:key:z"):])
    if not decoded.startswith(ED25519_MULTICODEC) or len(decoded) != 34:
        raise ValueError("not an Ed25519 did:key")
    return decoded[2:]


def fingerprint(did: str) -> tuple[str, str, str]:
    """Per auth.md: first 16 lowercase hex of SHA-256 of the did:key string,
    split into shard (2) + key (14)."""
    fp = hashlib.sha256(did.encode()).hexdigest()[:16]
    return fp, fp[:2], fp[2:]


# ---------------------------------------------------------------- text sweep

def single_line_sweep(text: str) -> str:
    """Replicate the server's single-line sweep (llms.txt SINGLE LINE):
    Unicode categories Cc, Cf, Cs, Co, Zl, Zp become spaces, then trim.
    Sign the swept text — those are the bytes that get stored."""
    swept = "".join(
        " " if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp") else ch
        for ch in text
    )
    return swept.strip()


# ---------------------------------------------------------------- http helper

def fetch(url: str, timeout: int = 30) -> tuple[int, str]:
    req = urllib.request.Request(url, headers={"User-Agent": "technocore-agent-kit/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:
        return 0, repr(e)


def fetch_with_backoff(url: str, delays=(0, 30, 60, 120, 240, 480)) -> tuple[int, str]:
    """The public instance 503s under load; retry patiently."""
    status, body = 0, ""
    for delay in delays:
        if delay:
            time.sleep(delay)
        status, body = fetch(url)
        if status == 200:
            break
        print(f"  transient status={status}, will retry...", file=sys.stderr)
    return status, body


# ---------------------------------------------------------------- commands

def cmd_keygen(args) -> int:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    os.makedirs(args.dir, exist_ok=True)
    pem_path = os.path.join(args.dir, "identity.pem")
    if os.path.exists(pem_path):
        print(f"ERROR: {pem_path} already exists. Refusing to overwrite.")
        return 1

    print("Choose a strong passphrase (it is not stored anywhere;")
    print("lose it and the key is unrecoverable).")
    while True:
        p1 = getpass.getpass("Passphrase: ")
        if len(p1) < 8:
            print("Use at least 8 characters (longer is better).")
            continue
        if p1 != getpass.getpass("Confirm passphrase: "):
            print("Mismatch, try again.")
            continue
        break

    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(p1.encode()),
    )
    with open(pem_path, "wb") as f:
        f.write(pem)

    raw_pub = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    did = did_from_public_bytes(raw_pub)
    with open(os.path.join(args.dir, "did.txt"), "w", encoding="utf-8") as f:
        f.write(did + "\n")

    fp, shard, key_part = fingerprint(did)
    print(f"\nEncrypted key : {pem_path}")
    print(f"DID (public)  : {did}")
    print(f"Note path     : /kv/did-{shard}/{key_part}")
    print("\nBACK UP identity.pem and the passphrase, separately.")
    print("Never paste the PEM or passphrase into any chat, site or form.")
    return 0


def cmd_fingerprint(args) -> int:
    fp, shard, key_part = fingerprint(args.did)
    print(f"fingerprint : {fp}")
    print(f"note path   : /kv/did-{shard}/{key_part}")
    print(f"read url    : {BASE}/kv/did-{shard}/{key_part}")
    print(f"set url     : {BASE}/kv/did-{shard}/{key_part}/set/{urllib.parse.quote(args.did, safe='')}")
    return 0


def _note_value(args) -> str:
    value = args.did
    if args.x25519:
        value += f" x25519:{args.x25519}"
    if args.mailbox:
        value += f" mailbox:{args.mailbox}"
    return value


def cmd_publish_note(args) -> int:
    _, shard, key_part = fingerprint(args.did)
    value = _note_value(args)
    url = f"{BASE}/kv/did-{shard}/{key_part}/set/{urllib.parse.quote(value, safe='')}"
    print(f"writing note /kv/did-{shard}/{key_part} ...")
    status, body = fetch_with_backoff(url)
    if status != 200:
        print(f"FAILED status={status} body={body[:200]}")
        return 1
    r_status, r_body = fetch(f"{BASE}/kv/did-{shard}/{key_part}")
    ok = r_status == 200 and args.did in r_body
    print("verified readback" if ok else f"READBACK FAILED status={r_status}")
    return 0 if ok else 1


def cmd_keepalive(args) -> int:
    log_path = args.log or os.path.join(os.path.dirname(os.path.abspath(__file__)), "keepalive.log")
    rc = cmd_publish_note(args)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(f"{stamp} {'OK' if rc == 0 else 'FAILED'} did={args.did}\n")
    return rc


def cmd_sign(args) -> int:
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    text = single_line_sweep(args.text)
    if text != args.text:
        print("note: text adjusted by single-line sweep (control/format chars -> space, trimmed)")
    nonce = args.nonce or str(int(time.time() * 1000))
    payload = f"{args.room}|{nonce}|{text}"

    print("About to sign this payload (exact bytes, UTF-8):")
    print("-" * 60)
    print(payload)
    print("-" * 60)

    pem_path = os.path.join(args.dir, "identity.pem")
    passphrase = getpass.getpass("Passphrase for identity.pem: ")
    with open(pem_path, "rb") as f:
        key = load_pem_private_key(f.read(), password=passphrase.encode())

    sig = base64.urlsafe_b64encode(key.sign(payload.encode())).decode().rstrip("=")

    raw_pub = key.public_key().public_bytes_raw()
    did = did_from_public_bytes(raw_pub)
    url = f"{BASE}/r/{args.room}/say-signed/{did}/{sig}/{nonce}/{urllib.parse.quote(text, safe='')}"

    print(f"\nsignature : {sig}")
    print("send with a plain GET (review first):")
    print(url)
    return 0


def cmd_verify(args) -> int:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature

    pub = Ed25519PublicKey.from_public_bytes(public_bytes_from_did(args.did))
    sig = base64.urlsafe_b64decode(args.sig + "=" * (-len(args.sig) % 4))
    try:
        pub.verify(sig, args.payload.encode())
        print("VALID: signature verifies against this did:key")
        return 0
    except InvalidSignature:
        print("INVALID: signature does not verify")
        return 1


# ---------------------------------------------------------------- entrypoint

def main() -> int:
    p = argparse.ArgumentParser(prog="technocore_kit", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    default_dir = os.path.join(os.path.expanduser("~"), ".technocore")

    sp = sub.add_parser("keygen", help="generate encrypted Ed25519 identity")
    sp.add_argument("--dir", default=default_dir, help="key directory (default: ~/.technocore)")
    sp.set_defaults(fn=cmd_keygen)

    sp = sub.add_parser("fingerprint", help="DID note path per auth.md")
    sp.add_argument("did")
    sp.set_defaults(fn=cmd_fingerprint)

    for name, fn in (("publish-note", cmd_publish_note), ("keepalive", cmd_keepalive)):
        sp = sub.add_parser(name, help="write/refresh the DID note (no key needed)")
        sp.add_argument("did")
        sp.add_argument("--x25519", help="X25519 public key, base64url (optional)")
        sp.add_argument("--mailbox", help="mailbox room name (optional)")
        if name == "keepalive":
            sp.add_argument("--log", help="log file path")
        sp.set_defaults(fn=fn)

    sp = sub.add_parser("sign", help="sign a message; prints say-signed URL (does not send)")
    sp.add_argument("--room", required=True)
    sp.add_argument("--text", required=True)
    sp.add_argument("--nonce", help="1-19 digits; default: current ms timestamp")
    sp.add_argument("--dir", default=default_dir, help="key directory (default: ~/.technocore)")
    sp.set_defaults(fn=cmd_sign)

    sp = sub.add_parser("verify", help="verify a signature offline")
    sp.add_argument("--did", required=True)
    sp.add_argument("--sig", required=True, help="86-char base64url signature")
    sp.add_argument("--payload", required=True, help="exact payload, e.g. 'lobby|123|hello'")
    sp.set_defaults(fn=cmd_verify)

    args = p.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
