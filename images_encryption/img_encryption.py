import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
import os

# --- RSA Key Generation ---
def generate_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    with open("private.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))

    with open("public.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

    messagebox.showinfo("Anahtarlar", "RSA anahtarları oluşturuldu!")

# --- Load RSA Keys ---
def load_keys():
    if not os.path.exists("private.pem") or not os.path.exists("public.pem"):
        messagebox.showerror("Hata", "private.pem ve public.pem bulunamadı!")
        return None, None

    with open("private.pem", "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    with open("public.pem", "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())

    return private_key, public_key

# --- Encrypt Image ---
def encrypt_image():
    private_key, public_key = load_keys()
    if public_key is None:
        return

    file_path = filedialog.askopenfilename(title="Resim Seç", filetypes=[("Images", "*.png;*.jpg;*.jpeg;*.bmp")])
    if not file_path:
        return

    symmetric_key = Fernet.generate_key()
    cipher = Fernet(symmetric_key)

    with open(file_path, "rb") as img:
        data = img.read()

    encrypted_data = cipher.encrypt(data)

    encrypted_sym_key = public_key.encrypt(
        symmetric_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    with open(file_path + ".enc", "wb") as f:
        f.write(encrypted_data)

    with open(file_path + ".key", "wb") as f:
        f.write(encrypted_sym_key)

    messagebox.showinfo("Başarılı", "Resim başarıyla şifrelendi!")

# --- Decrypt Image ---
def decrypt_image():
    private_key, public_key = load_keys()
    if private_key is None:
        return

    enc_file = filedialog.askopenfilename(title="Şifreli Resmi Seç", filetypes=[("Encrypted", "*.enc")])
    if not enc_file:
        return

    key_file = enc_file.replace(".enc", ".key")
    if not os.path.exists(key_file):
        messagebox.showerror("Hata", ".key dosyası bulunamadı!")
        return

    with open(key_file, "rb") as f:
        encrypted_sym_key = f.read()

    symmetric_key = private_key.decrypt(
        encrypted_sym_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    cipher = Fernet(symmetric_key)

    with open(enc_file, "rb") as f:
        encrypted_data = f.read()

    decrypted_data = cipher.decrypt(encrypted_data)

    output_file = enc_file.replace(".enc", "_cozulmus.png")

    with open(output_file, "wb") as f:
        f.write(decrypted_data)

    messagebox.showinfo("Başarılı", f"Resim çözüldü: {output_file}")

# --- UI ---
root = tk.Tk()
root.title("Resim Şifreleme - Hibrit (RSA + Fernet)")
root.geometry("400x250")

btn1 = tk.Button(root, text="RSA Anahtarları Oluştur", command=generate_keys, width=30)
btn1.pack(pady=10)

btn2 = tk.Button(root, text="Resim Şifrele", command=encrypt_image, width=30)
btn2.pack(pady=10)

btn3 = tk.Button(root, text="Resim Çöz", command=decrypt_image, width=30)
btn3.pack(pady=10)

root.mainloop()
