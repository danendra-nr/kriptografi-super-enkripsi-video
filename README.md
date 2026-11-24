# KriptoVideo - Super Enkripsi Video (Vigenere + AES-256)

Aplikasi web interaktif berbasis **Streamlit** untuk pengamanan berkas video menggunakan teknik **Super-Enkripsi (Multiple Encryption)**: perpaduan algoritma kriptografi klasik (**Byte-Vigenere Cipher**) dan modern (**AES-256-GCM**).

> **Tugas Akhir Kriptografi**: Memenuhi kriteria **Poin D (Nilai Maksimal 100)** - Kriptografi file minimal 2 algoritma dengan ekstensi file video.

---

## Alur Enkripsi dan Dekripsi

### Enkripsi:
```text
[File Video Asli (Plaintext)]
           |
           v
   [ Tahap 1: Byte-Vigenere ]   --> Menggunakan Kunci Teks (Key 1)
           |                       C[i] = (P[i] + K[i mod len(K)]) mod 256
           v
     (Ciphertext 1)
           |
           v
   [ Tahap 2: AES-256-GCM ]     --> Menggunakan Kunci AES-256 (Key 2: 64 Hex)
           |                       Standar NIST AEAD + Nonce 12-byte
           v
[Cipher Video Akhir (.super.enc)]
```

### Dekripsi:
```text
[Cipher Video (.super.enc)] 
           |
           v
   [ Tahap 1: AES-256-GCM ]     --> Menggunakan Kunci AES-256 (Key 2)
           |                       Validasi otentikasi tag biner
           v
     (Ciphertext 1)
           |
           v
   [ Tahap 2: Byte-Vigenere ]   --> Menggunakan Kunci Teks (Key 1)
           |                       P[i] = (C[i] - K[i mod len(K)]) mod 256
           v
[File Video Asli (.mp4)]
```

---

## Cara Menjalankan Secara Lokal

### 1. Prasyarat
- Python 3.10+
- Pip

### 2. Install Dependensi
```bash
pip install -r requirements.txt
```

### 3. Jalankan Aplikasi
```bash
streamlit run app.py
```
Aplikasi akan otomatis terbuka di browser pada alamat: `http://localhost:8501`.

---

## Deploy Gratis di Streamlit Community Cloud (streamlit.io)

1. **Push** repositori ini ke GitHub:
   ```bash
   git add .
   git commit -m "feat: migrate to clean streamlit app for vigenere + aes super encryption"
   git push origin main
   ```
2. Buka [share.streamlit.io](https://share.streamlit.io/) dan login dengan akun GitHub.
3. Klik tombol **New app**.
4. Pilih repositori GitHub ini.
5. Pada kolom **Main file path**, masukkan: `app.py`.
6. Klik **Deploy!** - Aplikasi akan aktif online dan dapat diakses publik secara gratis.

---

## Struktur Repositori

```text
├── app.py                   # Aplikasi antarmuka Streamlit (UI Web)
├── requirements.txt         # Dependensi Python minimal (streamlit, cryptography, numpy)
├── src/
│   ├── vigenere_video.py    # Algoritma Byte-Vigenere Cipher (Modulo 256)
│   ├── aes_video.py         # Algoritma AES-256-GCM (NIST AEAD)
│   ├── super_encryption.py  # Pipeline penggabungan Vigenere + AES-256
│   └── metrics.py           # Analisis entropi Shannon
└── README.md                # Dokumentasi proyek
```
