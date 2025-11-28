import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog
from PIL import Image, ImageTk
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
import os
import io
import tempfile

# -----------------------------
# Tkinter Image Encryption App
# Features added:
# - Preview images (encrypted -> decrypted in-memory if key available)
# - List encrypted images in a folder
# - Key management (generate, load, export, delete)
# - Encrypt / Decrypt images
# -----------------------------

APP_TITLE = "Resim Şifreleme - Hibrit (RSA + Fernet)"
DEFAULT_DIR = os.path.expanduser(".")

# Global keys in memory
_loaded_private_key = None
_loaded_public_key = None

# --- Key Management ---

def generate_keys():
    global _loaded_private_key, _loaded_public_key
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    # Ask user where to save
    folder = filedialog.askdirectory(title="Anahtarları kaydetmek için klasör seçin")
    if not folder:
        return

    priv_path = os.path.join(folder, "private.pem")
    pub_path = os.path.join(folder, "public.pem")

    with open(priv_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))

    with open(pub_path, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

    _loaded_private_key = private_key
    _loaded_public_key = public_key
    messagebox.showinfo("Anahtarlar", f"RSA anahtarları oluşturuldu ve kaydedildi:\n{priv_path}\n{pub_path}")
    refresh_key_status()


def load_keys():
    global _loaded_private_key, _loaded_public_key
    folder = filedialog.askdirectory(title="Anahtarların bulunduğu klasörü seçin (private.pem ve public.pem)")
    if not folder:
        return

    priv_path = os.path.join(folder, "private.pem")
    pub_path = os.path.join(folder, "public.pem")

    if not os.path.exists(priv_path) or not os.path.exists(pub_path):
        messagebox.showerror("Hata", "private.pem ve public.pem bulunamadı bu klasörde")
        return

    with open(priv_path, "rb") as f:
        _loaded_private_key = serialization.load_pem_private_key(f.read(), password=None)

    with open(pub_path, "rb") as f:
        _loaded_public_key = serialization.load_pem_public_key(f.read())

    messagebox.showinfo("Anahtarlar", "Anahtarlar başarıyla yüklendi")
    refresh_key_status()


def unload_keys():
    global _loaded_private_key, _loaded_public_key
    _loaded_private_key = None
    _loaded_public_key = None
    messagebox.showinfo("Anahtarlar", "Anahtarlar bellekten temizlendi")
    refresh_key_status()


def export_public_key():
    global _loaded_public_key
    if _loaded_public_key is None:
        messagebox.showerror("Hata", "Önce public key yüklemelisiniz veya oluşturmalısınız")
        return
    path = filedialog.asksaveasfilename(title="Public key olarak kaydet", defaultextension=".pem", filetypes=[("PEM", "*.pem")])
    if not path:
        return
    with open(path, "wb") as f:
        f.write(_loaded_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    messagebox.showinfo("Export", f"Public key kaydedildi: {path}")

# --- Helpers ---

def refresh_key_status():
    status = []
    if _loaded_private_key is not None:
        lbl_key_status.config(text="Anahtar yüklü: Private + Public")
    elif _loaded_public_key is not None:
        lbl_key_status.config(text="Anahtar yüklü: Sadece Public")
    else:
        lbl_key_status.config(text="Anahtar yüklü: Yok")


# --- Listing encrypted files ---

def list_encrypted_files(folder):
    files = []
    for fname in os.listdir(folder):
        if fname.lower().endswith('.enc'):
            files.append(os.path.join(folder, fname))
    return sorted(files)


def refresh_file_list():
    folder = entry_dir.get()
    if not os.path.isdir(folder):
        messagebox.showerror("Hata", "Geçerli bir klasör seçin")
        return
    lb_files.delete(0, tk.END)
    files = list_encrypted_files(folder)
    for f in files:
        lb_files.insert(tk.END, f)

# --- Encrypt / Decrypt ---

def encrypt_image_file():
    global _loaded_public_key
    if _loaded_public_key is None:
        messagebox.showerror("Hata", "Önce public key yüklemeli veya oluşturmalısınız")
        return

    file_path = filedialog.askopenfilename(title="Resim Seç", filetypes=[("Images", "*.png;*.jpg;*.jpeg;*.bmp")])
    if not file_path:
        return

    symmetric_key = Fernet.generate_key()
    cipher = Fernet(symmetric_key)

    with open(file_path, "rb") as img:
        data = img.read()

    encrypted_data = cipher.encrypt(data)

    encrypted_sym_key = _loaded_public_key.encrypt(
        symmetric_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

    out_enc = file_path + ".enc"
    out_key = file_path + ".key"

    with open(out_enc, "wb") as f:
        f.write(encrypted_data)
    with open(out_key, "wb") as f:
        f.write(encrypted_sym_key)

    messagebox.showinfo("Başarılı", f"Şifreleme tamamlandı:\n{out_enc}\n{out_key}")
    refresh_file_list()


def decrypt_selected_file(show_preview=True):
    sel = lb_files.curselection()
    if not sel:
        messagebox.showerror("Hata", "Önce listeden bir .enc dosyası seçin")
        return
    enc_path = lb_files.get(sel[0])
    key_path = enc_path.replace('.enc', '.key')

    if not os.path.exists(key_path):
        messagebox.showerror("Hata", ".key dosyası bulunamadı: " + key_path)
        return
    if _loaded_private_key is None:
        messagebox.showerror("Hata", "Private key yüklü değil. Önce load veya generate yapın.")
        return

    with open(key_path, 'rb') as f:
        encrypted_sym_key = f.read()

    try:
        symmetric_key = _loaded_private_key.decrypt(
            encrypted_sym_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
    except Exception as e:
        messagebox.showerror("Hata", f"Simetrik anahtar çözülemedi: {e}")
        return

    cipher = Fernet(symmetric_key)

    with open(enc_path, 'rb') as f:
        encrypted_data = f.read()

    try:
        decrypted_data = cipher.decrypt(encrypted_data)
    except Exception as e:
        messagebox.showerror("Hata", f"Dosya çözülemedi: {e}")
        return

    out_path = enc_path.replace('.enc', '_cozulmus.png')
    with open(out_path, 'wb') as f:
        f.write(decrypted_data)

    messagebox.showinfo("Başarılı", f"Dosya çözüldü: {out_path}")

    if show_preview:
        show_image_from_bytes(decrypted_data)

# --- Preview helpers ---

def show_image_from_bytes(img_bytes):
    try:
        img = Image.open(io.BytesIO(img_bytes))
        img.thumbnail((400, 400))
        tk_img = ImageTk.PhotoImage(img)

        preview_label.config(image=tk_img)
        preview_label.image = tk_img
    except Exception as e:
        messagebox.showerror("Hata", f"Resim gösterilemedi: {e}")


def preview_selected():
    # If selected file is a regular image (not .enc) show directly
    sel = lb_files.curselection()
    if not sel:
        messagebox.showerror("Hata", "Önce listeden bir dosya seçin")
        return
    enc_path = lb_files.get(sel[0])
    # Try to decrypt and preview in-memory
    key_path = enc_path.replace('.enc', '.key')
    if not os.path.exists(key_path):
        messagebox.showerror("Hata", ".key yoksa önizleme yapılamaz. Önce .key oluşturulmalı")
        return
    if _loaded_private_key is None:
        messagebox.showerror("Hata", "Önizleme için private key yüklü olmalı")
        return

    with open(key_path, 'rb') as f:
        encrypted_sym_key = f.read()

    try:
        symmetric_key = _loaded_private_key.decrypt(
            encrypted_sym_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        cipher = Fernet(symmetric_key)

        with open(enc_path, 'rb') as f:
            enc_data = f.read()
        dec_data = cipher.decrypt(enc_data)
        show_image_from_bytes(dec_data)
    except Exception as e:
        messagebox.showerror("Hata", f"Önizleme başarısız: {e}")

# --- UI Setup ---
root = tk.Tk()
root.title(APP_TITLE)
root.geometry('900x600')

# Left: controls
frame_left = tk.Frame(root, padx=10, pady=10)
frame_left.pack(side=tk.LEFT, fill=tk.Y)

lbl_key = tk.Label(frame_left, text="Anahtar Yönetimi", font=(None, 12, 'bold'))
lbl_key.pack(pady=(0,5))

btn_gen = tk.Button(frame_left, text="Anahtar Oluştur", width=20, command=generate_keys)
btn_gen.pack(pady=4)

btn_load = tk.Button(frame_left, text="Anahtar Yükle", width=20, command=load_keys)
btn_load.pack(pady=4)

btn_unload = tk.Button(frame_left, text="Anahtarları Kaldır", width=20, command=unload_keys)
btn_unload.pack(pady=4)

btn_export_pub = tk.Button(frame_left, text="Public Key Dışa Aktar", width=20, command=export_public_key)
btn_export_pub.pack(pady=4)

lbl_key_status = tk.Label(frame_left, text="Anahtar yüklü: Yok")
lbl_key_status.pack(pady=(8,20))

lbl_files = tk.Label(frame_left, text="Klasör (encrypted .enc dosyaları):")
lbl_files.pack(anchor='w')

entry_dir = tk.Entry(frame_left, width=30)
entry_dir.insert(0, DEFAULT_DIR)
entry_dir.pack(pady=4)

btn_browse = tk.Button(frame_left, text="Klasör Seç", width=20, command=lambda: entry_dir.delete(0, tk.END) or entry_dir.insert(0, filedialog.askdirectory()))
btn_browse.pack(pady=4)

btn_refresh = tk.Button(frame_left, text="Listeyi Yenile", width=20, command=refresh_file_list)
btn_refresh.pack(pady=6)

btn_encrypt = tk.Button(frame_left, text="Resim Şifrele", width=20, command=encrypt_image_file)
btn_encrypt.pack(pady=(20,4))

btn_decrypt = tk.Button(frame_left, text="Seçiliyi Çöz ve Önizle", width=20, command=lambda: decrypt_selected_file(show_preview=True))
btn_decrypt.pack(pady=4)

# Right: file list + preview
frame_right = tk.Frame(root, padx=10, pady=10)
frame_right.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

lb_files = tk.Listbox(frame_right, width=70, height=20)
lb_files.pack(side=tk.TOP, fill=tk.BOTH, expand=False)

btn_preview = tk.Button(frame_right, text="Önizle (Seçili .enc için)", command=preview_selected)
btn_preview.pack(pady=6)

preview_label = tk.Label(frame_right, text="Önizleme alanı", width=50, height=25, relief=tk.SUNKEN)
preview_label.pack(fill=tk.BOTH, expand=True)

# Initialize
refresh_key_status()
refresh_file_list()

root.mainloop()