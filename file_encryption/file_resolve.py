def decrypt_file(encrypted_file_path, encrypted_key_path, output_path, private_key):
    # 1. Şifrelenmiş simetrik anahtarı oku
    with open(encrypted_key_path, "rb") as f:
        encrypted_sym_key = f.read()

    # 2. RSA private key ile anahtarı çöz
    symmetric_key = private_key.decrypt(
        encrypted_sym_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    fernet = Fernet(symmetric_key)

    # 3. Şifreli dosyayı oku
    with open(encrypted_file_path, "rb") as f:
        encrypted_data = f.read()

    # 4. Dosyayı çöz
    decrypted_data = fernet.decrypt(encrypted_data)

    # 5. Çözülen dosyayı yaz
    with open(output_path, "wb") as f:
        f.write(decrypted_data)

    print("Dosya başarıyla çözüldü.")
