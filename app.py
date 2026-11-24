import os
import sys
import tempfile
import time
from datetime import datetime
import streamlit as st

# Masukkan folder src ke path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SRC_DIR = os.path.join(BASE_DIR, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from aes_video import generate_key
from super_encryption import super_encrypt_file, super_decrypt_file
from metrics import shannon_entropy

# Konfigurasi Halaman Streamlit
st.set_page_config(
    page_title="KriptoVideo - Super Enkripsi Video (Vigenere + AES-256)",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS styling agar tampilan formal, bersih, dan profesional
st.markdown("""
<style>
    .main-header {
        font-size: 2rem;
        font-weight: 700;
        color: #0F172A;
        margin-bottom: 0.25rem;
    }
    .sub-header {
        font-size: 0.95rem;
        color: #475569;
        margin-bottom: 1.5rem;
        line-height: 1.5;
    }
    .badge-pill {
        background-color: #F1F5F9;
        color: #334155;
        font-weight: 600;
        padding: 4px 10px;
        border-radius: 4px;
        font-size: 0.75rem;
        display: inline-block;
        margin-bottom: 0.5rem;
        border: 1px solid #CBD5E1;
        letter-spacing: 0.05em;
        text-transform: uppercase;
    }
</style>
""", unsafe_allow_html=True)

# Format ukuran byte
def fmt_size(num_bytes: int) -> str:
    for unit in ['B', 'KB', 'MB', 'GB']:
        if abs(num_bytes) < 1024.0:
            return f"{num_bytes:3.1f} {unit}"
        num_bytes /= 1024.0
    return f"{num_bytes:.1f} TB"

# Sidebar: Identitas & Informasi Projek
with st.sidebar:
    st.markdown("### KriptoVideo")
    st.caption("Proyek Akhir Kriptografi - Poin D")
    
    st.markdown("---")
    st.markdown("#### Informasi Metode")
    st.info(
        "Super-Enkripsi 2 Algoritma:\n\n"
        "1. Tahap 1: Byte-Vigenere Cipher (Klasik)\n"
        "   Substitusi pergeseran byte modulo 256.\n\n"
        "2. Tahap 2: AES-256-GCM (Modern)\n"
        "   Enkripsi biner standar NIST + otentikasi integritas AEAD."
    )
    
    st.markdown("---")
    st.markdown("#### Spesifikasi Sistem:")
    st.markdown(
        "- Target Media: Berkas Video (MP4, MKV, AVI, MOV)\n"
        "- Berkas Keluaran: Berkas Sandi (.super.enc)\n"
        "- Karakteristik: Reversibel penuh (Lossless)"
    )

# Header Utama
st.caption("PROYEK AKHIR KRIPTOGRAFI • SUPER ENKRIPSI VIDEO")
st.title("Enkripsi dan Dekripsi Video (Vigenere + AES-256)")
st.write(
    "Sistem pengamanan berkas video menggunakan dua algoritma berantai: "
    "**Vigenere Cipher** (Kriptografi Klasik) dilanjutkan dengan **AES-256-GCM** (Kriptografi Modern)."
)
st.markdown("---")

tab1, tab2, tab3 = st.tabs(["Enkripsi Video", "Dekripsi Video", "Teori dan Cara Kerja"])

# -------------------------------------------------------------
# TAB 1: ENKRIPSI VIDEO
# -------------------------------------------------------------
with tab1:
    st.subheader("1. Unggah Berkas Video Asli")
    uploaded_video = st.file_uploader(
        "Pilih berkas video yang akan dienkripsi:",
        type=["mp4", "avi", "mkv", "mov", "webm"],
        help="Mendukung video berbagai format umum."
    )

    if uploaded_video:
        st.success(f"Berkas dipilih: {uploaded_video.name} ({fmt_size(uploaded_video.size)})")
        
        with st.expander("Pratinjau Video Asli", expanded=False):
            st.video(uploaded_video)

    st.markdown("---")
    st.subheader("2. Konfigurasi Kunci Enkripsi")
    
    col_k1, col_k2 = st.columns(2)
    with col_k1:
        st.markdown("**Lapisan 1: Kunci Teks Vigenere**")
        vigenere_key = st.text_input(
            "Kunci Teks (Key 1):",
            value="KRIPTOGRAFI2024",
            help="Kunci teks bebas untuk operasi pergeseran byte modulo 256."
        )
    
    with col_k2:
        st.markdown("**Lapisan 2: Kunci AES-256 (64 Karakter Hex)**")
        if "aes_key_input" not in st.session_state:
            st.session_state["aes_key_input"] = generate_key().hex()

        col_input, col_btn = st.columns([4, 1.3])
        with col_input:
            aes_key_hex = st.text_input(
                "Kunci AES-256 (Key 2):",
                value=st.session_state["aes_key_input"],
                help="Kunci 256-bit berformat heksadesimal."
            )
        with col_btn:
            st.write("")
            st.write("")
            if st.button("Generate Kunci", use_container_width=True):
                st.session_state["aes_key_input"] = generate_key().hex()
                st.rerun()

    st.markdown("---")
    btn_encrypt = st.button("Proses Super-Enkripsi", type="primary", use_container_width=True)

    if btn_encrypt:
        if not uploaded_video:
            st.error("Silakan pilih berkas video terlebih dahulu.")
        elif not vigenere_key.strip():
            st.error("Kunci Vigenere wajib diisi.")
        elif len(aes_key_hex.strip()) != 64:
            st.error("Kunci AES-256 harus terdiri dari 64 karakter heksadesimal.")
        else:
            try:
                aes_key_bytes = bytes.fromhex(aes_key_hex.strip())
            except ValueError:
                st.error("Format kunci AES heksadesimal tidak valid.")
                aes_key_bytes = None

            if aes_key_bytes:
                with st.spinner("Memproses Super-Enkripsi (Vigenere -> AES-256)..."):
                    with tempfile.TemporaryDirectory() as tmp_dir:
                        in_path = os.path.join(tmp_dir, uploaded_video.name)
                        out_name = f"{os.path.splitext(uploaded_video.name)[0]}.super.enc"
                        out_path = os.path.join(tmp_dir, out_name)

                        with open(in_path, "wb") as f:
                            f.write(uploaded_video.getbuffer())

                        with open(in_path, "rb") as f:
                            entropy_in = shannon_entropy(f.read())

                        res = super_encrypt_file(in_path, out_path, vigenere_key.strip(), aes_key_bytes)

                        with open(out_path, "rb") as f:
                            enc_bytes = f.read()

                        entropy_out = shannon_entropy(enc_bytes)

                st.success("Enkripsi Berhasil Diselesaikan.")

                # Tampilkan Metrik
                m1, m2, m3, m4 = st.columns(4)
                with m1:
                    st.metric("Total Waktu Komputasi", f"{res.elapsed:.4f} detik")
                with m2:
                    st.metric("Waktu Vigenere / AES", f"{res.vigenere_elapsed:.4f}s / {res.aes_elapsed:.4f}s")
                with m3:
                    st.metric("Ukuran Berkas Sandi", f"{fmt_size(res.out_size)}")
                with m4:
                    st.metric("Entropi Shannon", f"{entropy_in:.3f} -> {entropy_out:.3f}")

                st.markdown("### Unduh Berkas Sandi (Ciphertext)")
                st.download_button(
                    label=f"Unduh Berkas Sandi ({out_name})",
                    data=enc_bytes,
                    file_name=out_name,
                    mime="application/octet-stream",
                    type="primary"
                )
                
                st.warning(
                    f"Informasi Kunci Dekripsi:\n\n"
                    f"- Kunci Vigenere: {vigenere_key.strip()}\n"
                    f"- Kunci AES-256: {aes_key_hex.strip()}\n\n"
                    f"Simpan kedua kunci ini untuk proses dekripsi."
                )

# -------------------------------------------------------------
# TAB 2: DEKRIPSI VIDEO
# -------------------------------------------------------------
with tab2:
    st.subheader("1. Unggah Berkas Terenkripsi (.super.enc)")
    uploaded_enc = st.file_uploader(
        "Pilih berkas terenkripsi (.super.enc atau .enc):",
        type=["enc"],
        help="Upload berkas hasil enkripsi."
    )

    st.markdown("---")
    st.subheader("2. Masukkan Kunci Dekripsi")
    
    col_d1, col_d2 = st.columns(2)
    with col_d1:
        st.markdown("**Kunci Teks Vigenere (Tahap 2)**")
        dec_vigenere_key = st.text_input(
            "Kunci Teks Vigenere:",
            value="KRIPTOGRAFI2024",
            key="dec_vig_key",
            help="Kunci teks yang sama saat melakukan enkripsi."
        )
    
    with col_d2:
        st.markdown("**Kunci AES-256 (Tahap 1)**")
        dec_aes_key_hex = st.text_input(
            "Kunci AES-256 (64 Karakter Hex):",
            value="",
            placeholder="Masukkan 64 karakter heksadesimal...",
            key="dec_aes_key",
            help="Kunci AES-256 saat melakukan enkripsi."
        )

    st.markdown("---")
    btn_decrypt = st.button("Proses Dekripsi Video", type="primary", use_container_width=True)

    if btn_decrypt:
        if not uploaded_enc:
            st.error("Silakan pilih berkas terenkripsi (.enc) terlebih dahulu.")
        elif not dec_vigenere_key.strip():
            st.error("Kunci Vigenere wajib diisi.")
        elif len(dec_aes_key_hex.strip()) != 64:
            st.error("Kunci AES-256 harus 64 karakter heksadesimal.")
        else:
            try:
                dec_aes_bytes = bytes.fromhex(dec_aes_key_hex.strip())
            except ValueError:
                st.error("Format kunci AES heksadesimal tidak valid.")
                dec_aes_bytes = None

            if dec_aes_bytes:
                with st.spinner("Memproses Dekripsi (AES-256 -> Vigenere)..."):
                    with tempfile.TemporaryDirectory() as tmp_dir:
                        in_path = os.path.join(tmp_dir, uploaded_enc.name)
                        base_clean = uploaded_enc.name.replace(".super.enc", "").replace(".enc", "")
                        out_name = f"{base_clean}_restored.mp4"
                        out_path = os.path.join(tmp_dir, out_name)

                        with open(in_path, "wb") as f:
                            f.write(uploaded_enc.getbuffer())

                        try:
                            res = super_decrypt_file(in_path, out_path, dec_vigenere_key.strip(), dec_aes_bytes)
                            
                            with open(out_path, "rb") as f:
                                dec_bytes = f.read()

                            st.success("Berkas Video Berhasil Dipulihkan.")
                            
                            c1, c2, c3 = st.columns(3)
                            with c1:
                                st.metric("Total Waktu Dekripsi", f"{res.elapsed:.4f} detik")
                            with c2:
                                st.metric("Waktu AES / Vigenere", f"{res.aes_elapsed:.4f}s / {res.vigenere_elapsed:.4f}s")
                            with c3:
                                st.metric("Ukuran Video Pulih", f"{fmt_size(res.out_size)}")

                            st.markdown("### Pratinjau Video Hasil Dekripsi")
                            st.video(dec_bytes)

                            st.download_button(
                                label=f"Unduh Video Pulih ({out_name})",
                                data=dec_bytes,
                                file_name=out_name,
                                mime="video/mp4",
                                type="primary"
                            )

                        except Exception as e:
                            st.error(f"Dekripsi Gagal. Pastikan kunci AES dan Vigenere yang dimasukkan sesuai. Keterangan error: {e}")

# -------------------------------------------------------------
# TAB 3: CARA KERJA & TEORI KRIPTOGRAFI
# -------------------------------------------------------------
with tab3:
    st.markdown("### Landasan Teori Super-Enkripsi Video")
    st.markdown(
        """
        Aplikasi ini menggunakan teknik **Super-Enkripsi** (Multiple Encryption / Cascading Cipher) 
        yang menggabungkan dua paradigma kriptografi: **Kriptografi Simetris Klasik** dan **Kriptografi Modern**.
        """
    )
    
    st.code("""
    [File Video Asli (Plaintext)]
                |
                v
      [ Tahap 1: Byte-Vigenere ]   --> Menggunakan Kunci Teks (Key 1)
                |                     C[i] = (P[i] + K[i mod len(K)]) mod 256
                v
        (Ciphertext 1)
                |
                v
      [ Tahap 2: AES-256-GCM ]     --> Menggunakan Kunci AES-256 (Key 2)
                |                     Galois/Counter Mode (AEAD) + 12-byte Nonce
                v
    [Cipher Video Akhir (.super.enc)]
    """, language="text")

    st.markdown("#### Karakteristik dan Keunggulan:")
    st.markdown(
        """
        1. **Keamanan Berlapis (Defense in Depth)**: Mengeliminasi kelemahan pola pada satu algoritma dengan algoritma berikutnya.
        2. **Ketahanan Analisis Frekuensi**: Algoritma Vigenere mengacak pola byte awal, lalu AES-256 melakukan difusi dan konfusi mendalam melalui putaran substitusi (S-Box) dan permutasi.
        3. **Integritas Data Terjamin (AEAD)**: Menggunakan mode GCM (Galois/Counter Mode) yang menghasilkan tag otentikasi 16-byte untuk memastikan berkas tidak mengalami manipulasi data.
        """
    )
