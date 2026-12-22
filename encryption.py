
import os
import base64
from cryptography.fernet import Fernet

# Generate Encryption Key
KEY_FILE = "secret.key"


def load_key():
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "rb") as file:
            return file.read()

    key = Fernet.generate_key()

    with open(KEY_FILE, "wb") as file:
        file.write(key)

    return key


key = load_key()
cipher = Fernet(key)


# Encryption Function
def encrypt_text(plain_text):
    encrypted = cipher.encrypt(plain_text.encode())
    return encrypted.decode()


# Decryption Function
def decrypt_text(encrypted_text):
    decrypted = cipher.decrypt(encrypted_text.encode())
    return decrypted.decode()


# Test Program
if __name__ == "__main__":

    message = input("Enter text to encrypt: ")

    encrypted_message = encrypt_text(message)

    print("\nEncrypted Text:")
    print(encrypted_message)

    decrypted_message = decrypt_text(encrypted_message)

    print("\nDecrypted Text:")
    print(decrypted_message)
