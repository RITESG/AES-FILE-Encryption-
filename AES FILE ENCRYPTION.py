import os
import tkinter as tk
from tkinter import filedialog

# CRYPTOGRAPHIC PRIMITIVES
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# KEY GENERATION

# Sender Diffie-Hellman (ECDH) key pair
sender_dh_private_key = ec.generate_private_key(ec.SECP256R1())
sender_dh_public_key = sender_dh_private_key.public_key()

# Sender signing key pair (ECDSA)
sender_signing_private_key = ec.generate_private_key(ec.SECP256R1())
sender_signing_public_key = sender_signing_private_key.public_key()

# Receiver Diffie-Hellman (ECDH) key pair
receiver_dh_private_key = ec.generate_private_key(ec.SECP256R1())
receiver_dh_public_key = receiver_dh_private_key.public_key()


# FILE SELECTION FUNCTION

def select_file():
    
    env_input = os.environ.get("AES_INPUT")
    if env_input and os.path.exists(env_input):
        return env_input

    root = tk.Tk()
    root.withdraw()

    return filedialog.askopenfilename(
        title="Select file to encrypt",
        filetypes=[("All Files", ".")]
    )


# ECDH + HKDF KEY DERIVATION

def derive_symmetric_key(private_key, peer_public_key):

       # Perform Elliptic Curve Diffie-Hellman
    shared_secret = private_key.exchange(ec.ECDH(), peer_public_key)

# Derive AES key using HKDF
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,  # AES-256 key size
        salt=None,
        info=b"secure-file-encryption",
    ).derive(shared_secret)


# AES-GCM FILE ENCRYPTION
def encrypt_file(filepath, aes_key):
    
    nonce = os.urandom(12)  # Recommended nonce length for GCM 
    aesgcm = AESGCM(aes_key)

    with open(filepath, "rb") as f:
        plaintext = f.read()

    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce, ciphertext


# AES-GCM DECRYPTION
def decrypt_file(nonce, ciphertext, aes_key):
    
    aesgcm = AESGCM(aes_key)
    return aesgcm.decrypt(nonce, ciphertext, None)


# DIGITAL SIGNATURE FUNCTIONS (ECDSA)
def sign_payload(private_key, data):
    
    return private_key.sign(data, ec.ECDSA(hashes.SHA256()))

# Verifies an ECDSA signature
def verify_payload_signature(public_key, signature, data):
    
    public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))


# MANUAL DECRYPTION MODE
def manual_decryption(receiver_private_key, sender_public_key):
    
    print("\n=== MANUAL DECRYPTION MODE ===")

    nonce_hex = input("Enter Nonce (hex): ")
    ciphertext_hex = input("Enter Ciphertext (hex): ")

    nonce = bytes.fromhex(nonce_hex)
    ciphertext = bytes.fromhex(ciphertext_hex)

    aes_key = derive_symmetric_key(
        receiver_private_key,
        sender_public_key
    )

    try:
        plaintext = decrypt_file(nonce, ciphertext, aes_key)
        print("\n✔ Decryption Successful")
        print("Decrypted Data:\n")
        print(plaintext.decode(errors="ignore"))
    except Exception as e:
        print("\n❌ Decryption Failed:", e)


# MAIN  
def main():
    print("\n=== SECURE FILE ENCRYPTION SYSTEM (MANUAL DECRYPTION ONLY) ===\n")

    # FILE SELECTION
    file_path = select_file()
    if not file_path or not os.path.exists(file_path):
        print("❌ No file selected")
        return

    print("✔ File selected:", file_path)

    # SENDER SIDE — ENCRYPTION
    sender_aes_key = derive_symmetric_key(
        sender_dh_private_key,
        receiver_dh_public_key
    )

    nonce, ciphertext = encrypt_file(file_path, sender_aes_key)
    
    # Sign nonce + ciphertext to prevent tampering
    data_to_sign = nonce + ciphertext

    signature = sign_payload(
        sender_signing_private_key,
        data_to_sign
    )
    # Serialize sender's signing public key
    sender_signing_public_bytes = sender_signing_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    print("\n✔ File encrypted and signed")

    # SAVE ENCRYPTED FILE
    with open("encrypted_output.bin", "wb") as f:
        f.write(nonce + ciphertext)

    print("✔ Encrypted file saved as 'encrypted_output.bin'")

    # PRINT VALUES FOR MANUAL DECRYPTION
    print("\n--- VALUES FOR MANUAL DECRYPTION ---")
    print("Nonce (hex):", nonce.hex())
    print("Ciphertext (hex):", ciphertext.hex())

    # RECEIVER SIDE 
    trusted_sender_public_key = serialization.load_pem_public_key(
        sender_signing_public_bytes
    )

    try:
        verify_payload_signature(
            trusted_sender_public_key,
            signature,
            data_to_sign
        )
        print("✔ Signature verified (Sender authenticated)")
    except Exception:
        print("❌ Signature verification failed")
        return

    # MANUAL DECRYPTION
    manual_decryption(
        receiver_dh_private_key,
        sender_dh_public_key
    )


# PROGRAM MAIN ENTRY POINT

if _name_ == "_main_":
    main()