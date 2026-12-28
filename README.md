# AES
# AES-256 Encrypt / Decrypt

Cryptology Course Work 1: a web interface for AES encryption and decryption.

**Live app:** https://aes-encryption.streamlit.app/
If the app is asleep, click the wake-up button and wait a moment.

## Features
- Encrypts and decrypts text with AES-256 in GCM mode
- Accepts a secret key of at least 16 characters, or generates a random one
- Derives the AES key with PBKDF2-HMAC-SHA256 and a random salt
- Detects a wrong key or altered ciphertext
- No hard-coded keys

## Run locally
```
pip install -r requirements.txt
streamlit run aes.py
```

## How to test
1. Enter a message and a secret key (or generate one).
2. Click **Encrypt**, then **Decrypt**. The original message appears.
3. Change the key and click **Decrypt** again. It fails.

## Libraries
Python, Streamlit, PyCryptodome

## Note
This is a coursework demo. Do not enter real secrets.
