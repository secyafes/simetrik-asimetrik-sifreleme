from cryptography.fernet import Fernet

# 1. Anahtar oluştur
key = Fernet.generate_key()
cipher = Fernet(key)

# 2. Şifrelenecek veri
message = "Gizli mesaj buradadır".encode()

# 3. Şifreleme
encrypted = cipher.encrypt(message)
print("Şifrelenmiş:", encrypted)

# 4. Çözme
decrypted = cipher.decrypt(encrypted)
print("Çözülmüş:", decrypted.decode())
