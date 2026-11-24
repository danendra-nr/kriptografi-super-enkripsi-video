"""Modul Vigenere Cipher untuk data biner (Extended/Byte Vigenere Modulo 256).

Setiap byte video dijumlahkan dengan byte kunci:
    C[i] = (P[i] + K[i % len(K)]) % 256
Dan didekripsi dengan:
    P[i] = (C[i] - K[i % len(K)]) % 256
"""
import numpy as np


def vigenere_encrypt_bytes(data: bytes, key: str | bytes) -> bytes:
    """Enkripsi byte data menggunakan Byte-Vigenere (modulo 256)."""
    if isinstance(key, str):
        key_bytes = key.encode('utf-8')
    else:
        key_bytes = bytes(key)

    if not key_bytes:
        raise ValueError("Kunci Vigenere tidak boleh kosong.")

    if not data:
        return b""

    # Optimasi vectorized dengan NumPy untuk kecepatan pemrosesan video berukuran megabyte
    data_arr = np.frombuffer(data, dtype=np.uint8)
    key_arr = np.frombuffer(key_bytes, dtype=np.uint8)

    # Replikasi pola kunci sesuai panjang data
    key_len = len(key_arr)
    data_len = len(data_arr)
    
    repeats = (data_len + key_len - 1) // key_len
    expanded_key = np.tile(key_arr, repeats)[:data_len]

    # Operasi modulo 256 otomatis terjadi pada tipe data uint8 dengan overflow addition
    # C = (P + K) % 256
    cipher_arr = data_arr + expanded_key
    return cipher_arr.tobytes()


def vigenere_decrypt_bytes(cipher_data: bytes, key: str | bytes) -> bytes:
    """Dekripsi byte data menggunakan Byte-Vigenere (modulo 256)."""
    if isinstance(key, str):
        key_bytes = key.encode('utf-8')
    else:
        key_bytes = bytes(key)

    if not key_bytes:
        raise ValueError("Kunci Vigenere tidak boleh kosong.")

    if not cipher_data:
        return b""

    data_arr = np.frombuffer(cipher_data, dtype=np.uint8)
    key_arr = np.frombuffer(key_bytes, dtype=np.uint8)

    key_len = len(key_arr)
    data_len = len(data_arr)

    repeats = (data_len + key_len - 1) // key_len
    expanded_key = np.tile(key_arr, repeats)[:data_len]

    # P = (C - K) % 256
    plain_arr = data_arr - expanded_key
    return plain_arr.tobytes()

