"""Super Encryption (Multiple Encryption): Vigenere Cipher + AES-256-GCM.

Alur Enkripsi:
  Plain Video (MP4) -> [Tahap 1: Byte-Vigenere (Key 1)] -> Ciphertext 1 -> [Tahap 2: AES-256-GCM (Key 2)] -> Cipher Video (.super.enc)

Alur Dekripsi:
  Cipher Video (.super.enc) -> [Tahap 1: Dekripsi AES-256-GCM (Key 2)] -> Ciphertext 1 -> [Tahap 2: Dekripsi Vigenere (Key 1)] -> Plain Video (MP4)
"""
import os
import secrets
import time
from dataclasses import dataclass
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vigenere_video import vigenere_encrypt_bytes, vigenere_decrypt_bytes

NONCE_SIZE = 12
KEY_SIZE = 32  # AES-256


@dataclass
class SuperEncryptionResult:
    out_path: str
    elapsed: float
    in_size: int
    out_size: int
    vigenere_elapsed: float
    aes_elapsed: float


def super_encrypt_file(in_path: str, out_path: str, vigenere_key: str, aes_key: bytes) -> SuperEncryptionResult:
    t_start = time.perf_counter()

    # 1. Baca Plaintext Video
    with open(in_path, "rb") as f:
        plaintext = f.read()

    # 2. Tahap 1: Vigenere Cipher
    t0 = time.perf_counter()
    vigenere_cipher = vigenere_encrypt_bytes(plaintext, vigenere_key)
    t_vigenere = time.perf_counter() - t0

    # 3. Tahap 2: AES-256-GCM
    t1 = time.perf_counter()
    nonce = secrets.token_bytes(NONCE_SIZE)
    aes_cipher = AESGCM(aes_key).encrypt(nonce, vigenere_cipher, None)
    t_aes = time.perf_counter() - t1

    # Tulis hasil: nonce (12B) + aes_ciphertext (termasuk 16B auth tag)
    with open(out_path, "wb") as f:
        f.write(nonce + aes_cipher)

    t_total = time.perf_counter() - t_start
    return SuperEncryptionResult(
        out_path=out_path,
        elapsed=t_total,
        in_size=len(plaintext),
        out_size=NONCE_SIZE + len(aes_cipher),
        vigenere_elapsed=t_vigenere,
        aes_elapsed=t_aes,
    )


def super_decrypt_file(in_path: str, out_path: str, vigenere_key: str, aes_key: bytes) -> SuperEncryptionResult:
    t_start = time.perf_counter()

    with open(in_path, "rb") as f:
        blob = f.read()

    if len(blob) < NONCE_SIZE + 16:
        raise ValueError("Berkas terenkripsi tidak valid atau rusak.")

    # 1. Tahap 1: Dekripsi AES-256-GCM
    t0 = time.perf_counter()
    nonce, ct = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    vigenere_cipher = AESGCM(aes_key).decrypt(nonce, ct, None)  # Verifikasi integritas via tag AEAD
    t_aes = time.perf_counter() - t0

    # 2. Tahap 2: Dekripsi Vigenere Cipher
    t1 = time.perf_counter()
    plaintext = vigenere_decrypt_bytes(vigenere_cipher, vigenere_key)
    t_vigenere = time.perf_counter() - t1

    with open(out_path, "wb") as f:
        f.write(plaintext)

    t_total = time.perf_counter() - t_start
    return SuperEncryptionResult(
        out_path=out_path,
        elapsed=t_total,
        in_size=len(blob),
        out_size=len(plaintext),
        vigenere_elapsed=t_vigenere,
        aes_elapsed=t_aes,
    )

