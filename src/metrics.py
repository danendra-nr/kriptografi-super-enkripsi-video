"""Metrik evaluasi untuk laporan kriptografi: entropy, NPCR, UACI, PSNR, korelasi."""
import math
import numpy as np


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    arr = np.frombuffer(data, dtype=np.uint8)
    hist = np.bincount(arr, minlength=256).astype(float)
    hist /= hist.sum()
    hist = hist[hist > 0]
    return float(-np.sum(hist * np.log2(hist)))


def frame_metrics(orig: np.ndarray, proc: np.ndarray) -> dict:
    o = orig.astype(np.int16)
    p = proc.astype(np.int16)
    diff = (o != p)
    npcr = float(diff.mean() * 100)
    uaci = float(np.abs(o - p).mean() / 255 * 100)
    mse = float(((o - p) ** 2).mean())
    psnr = float("inf") if mse == 0 else 10 * math.log10(255**2 / mse)
    return {"NPCR_%": round(npcr, 2), "UACI_%": round(uaci, 2),
            "MSE": round(mse, 2), "PSNR_dB": round(psnr, 2) if psnr != float("inf") else "inf"}


def avalanche_demo(encrypt_fn) -> dict:
    """Uji avalanche: ubah 1 bit input, hitung % bit output berubah."""
    import secrets
    a = secrets.token_bytes(1024)
    b = bytearray(a)
    b[0] ^= 1
    ca, cb = encrypt_fn(bytes(a)), encrypt_fn(bytes(b))
    n = min(len(ca), len(cb)) * 8
    diff_bits = sum(bin(x ^ y).count("1") for x, y in zip(ca, cb))
    return {"changed_bits": diff_bits, "total_bits": n,
            "avalanche_%": round(diff_bits / n * 100, 2)}
