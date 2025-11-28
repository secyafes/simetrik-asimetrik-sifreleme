# Dosyaları şifrele
encrypt_file(
    input_path="ornek.txt",
    encrypted_file_path="ornek.enc",
    encrypted_key_path="symkey.enc",
    public_key=public_key
)

# Dosyayı çöz
decrypt_file(
    encrypted_file_path="ornek.enc",
    encrypted_key_path="symkey.enc",
    output_path="ornek_cozulmus.txt",
    private_key=private_key
)