from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

#########################################################
# 1. RSA PUBLIC/PRIVATE KEY OLUŞTURMA
#########################################################

private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
public_key = private_key.public_key()

#########################################################
# 2. SIMETRIK (FERNET) ANAHTARI VE MESAJI HAZIRLAMA
#########################################################

# Simetrik AES tabanlı anahtar
symmetric_key = Fernet.generate_key()
fernet = Fernet(symmetric_key)

message = b"Bu mesaj hibrit sifreleme ile korunuyor."

# Mesajı simetrik anahtarla şifrele
encrypted_message = fernet.encrypt(message)

#########################################################
# 3. SIMETRIK ANAHTARIN RSA PUBLIC KEY ILE ŞİFRELENMESİ
#########################################################

encrypted_symmetric_key = public_key.encrypt(
    symmetric_key,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

print("Şifrelenmiş Mesaj:", encrypted_message)
print("Şifrelenmiş Simetrik Anahtar:", encrypted_symmetric_key)

#########################################################
# 4. ALICI TARAFINDA ÇÖZME İŞLEMLERİ
#########################################################

# RSA private key ile simetrik anahtarı çöz
decrypted_symmetric_key = private_key.decrypt(
    encrypted_symmetric_key,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

# Simetrik anahtar geri alındı → mesajı çöz
fernet_receiver = Fernet(decrypted_symmetric_key)
decrypted_message = fernet_receiver.decrypt(encrypted_message)

print("Çözülmüş Mesaj:", decrypted_message.decode())
