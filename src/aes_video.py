"""Algoritma 1: Full Encryption AES-256-GCM untuk video.

Output .enc = nonce(12B) || ciphertext+tag(16B).
File terenkripsi TIDAK bisa diputar sebagai video (by design).
"""
import os
import secrets
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_SIZE = 12
KEY_SIZE = 32  # AES-256


def generate_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


@dataclass
class AESResult:
    out_path: str
    elapsed: float
    in_size: int
    out_size: int


def encrypt_file(in_path: str, out_path: str, key: bytes) -> AESResult:
    t0 = time.perf_counter()
    with open(in_path, "rb") as f:
        plaintext = f.read()
    nonce = secrets.token_bytes(NONCE_SIZE)
    ct = AESGCM(key).encrypt(nonce, plaintext, None)
    with open(out_path, "wb") as f:
        f.write(nonce + ct)
    el = time.perf_counter() - t0
    return AESResult(out_path, el, len(plaintext), NONCE_SIZE + len(ct))


def decrypt_file(in_path: str, out_path: str, key: bytes) -> AESResult:
    t0 = time.perf_counter()
    with open(in_path, "rb") as f:
        blob = f.read()
    nonce, ct = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    pt = AESGCM(key).decrypt(nonce, ct, None)  # raises jika dimodifikasi
    with open(out_path, "wb") as f:
        f.write(pt)
    el = time.perf_counter() - t0
    return AESResult(out_path, el, len(blob), len(pt))


def save_key(key: bytes, path: str) -> None:
    with open(path, "wb") as f:
        f.write(key)


def load_key(path: str) -> bytes:
    with open(path, "rb") as f:
        key = f.read()
    if len(key) != KEY_SIZE:
        raise ValueError(f"key harus {KEY_SIZE} byte, dapat {len(key)}")
    return key


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="AES-256-GCM video file encryption")
    ap.add_argument("mode", choices=["encrypt", "decrypt", "genkey"])
    ap.add_argument("--in", dest="inp", default="test.mp4")
    ap.add_argument("--out", dest="out", default="")
    ap.add_argument("--key", dest="key", default="aes.key")
    a = ap.parse_args()

    if a.mode == "genkey":
        save_key(generate_key(), a.key)
        print(f"key tersimpan: {a.key} ({KEY_SIZE*8}-bit)")
    elif a.mode == "encrypt":
        key = load_key(a.key)
        out = a.out or (a.inp + ".enc")
        r = encrypt_file(a.inp, out, key)
        print(f"encrypted {a.inp} ({r.in_size}B) -> {out} ({r.out_size}B) dalam {r.elapsed:.3f}s")
        print("Catatan: file .enc TIDAK bisa diputar sebagai video.")
    else:
        key = load_key(a.key)
        out = a.out or "decrypted.mp4"
        r = decrypt_file(a.inp, out, key)
        print(f"decrypted {a.inp} -> {out} dalam {r.elapsed:.3f}s")
