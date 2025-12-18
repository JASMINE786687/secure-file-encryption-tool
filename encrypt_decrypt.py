import os
import sys
import getpass
import logging
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives import constant_time
import secrets

# Logging
logging.basicConfig(filename="encryption.log",
                    level=logging.INFO,
                    format="%(asctime)s - %(message)s")

def generate_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    return kdf.derive(password.encode())

def encrypt_file(filename):
    password = getpass.getpass("Enter password: ")
    salt = secrets.token_bytes(16)
    key = generate_key(password, salt)
    iv = secrets.token_bytes(16)

    with open(filename, 'rb') as f:
        data = f.read()

    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(data) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    encrypted = encryptor.update(padded_data) + encryptor.finalize()

    with open(filename + ".enc", 'wb') as f:
        f.write(salt + iv + encrypted)

    logging.info(f"Encrypted file: {filename}")
    print("✅ File encrypted successfully!")

def decrypt_file(filename):
    password = getpass.getpass("Enter password: ")

    with open(filename, 'rb') as f:
        salt = f.read(16)
        iv = f.read(16)
        encrypted_data = f.read()

    key = generate_key(password, salt)

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_plain = decryptor.update(encrypted_data) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    data = unpadder.update(padded_plain) + unpadder.finalize()

    output_file = filename.replace(".enc", "_decrypted")
    with open(output_file, 'wb') as f:
        f.write(data)

    logging.info(f"Decrypted file: {filename}")
    print("✅ File decrypted successfully!")

def main():
    if len(sys.argv) != 3:
        print("Usage:")
        print("Encrypt: python encrypt_decrypt.py encrypt <filename>")
        print("Decrypt: python encrypt_decrypt.py decrypt <filename.enc>")
        return

    action = sys.argv[1]
    filename = sys.argv[2]

    if action == "encrypt":
        encrypt_file(filename)
    elif action == "decrypt":
        decrypt_file(filename)
    else:
        print("❌ Invalid action")

if __name__ == "__main__":
    main()
