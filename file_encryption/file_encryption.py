from cryptography.fernet import Fernet

def encrypt_file(input_path, encrypted_file_path, encrypted_key_path, public_key):
    # 1. Simetrik anahtar üret
    symmetric_key = Fernet.generate_key()
    fernet = Fernet(symmetric_key)

    # 2. Dosyayı oku
    with open(input_path, "rb") as file:
        data = file.read()

    # 3. Dosyayı simetrik anahtarla şifrele
    encrypted_data = fernet.encrypt(data)

    # 4. Simetrik anahtarı RSA public key ile şifrele
    encrypted_sym_key = public_key.encrypt(
        symmetric_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # 5. Şifrelenmiş dosyayı kaydet
    with open(encrypted_file_path, "wb") as f:
        f.write(encrypted_data)

    # 6. Şifrelenmiş simetrik anahtarı kaydet
    with open(encrypted_key_path, "wb") as f:
        f.write(encrypted_sym_key)

    print("Dosya ve anahtar başarıyla şifrelendi.")
