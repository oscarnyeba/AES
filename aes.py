"""
AES-256 encryption and decryption, web interface.
Run locally:  streamlit run streamlit_app.py
No key is hard-coded: the user types or generates it at run time.
"""

import base64
import streamlit as st

from Crypto.Cipher import AES                # the AES block cipher
from Crypto.Hash import SHA256               # hash function used inside PBKDF2
from Crypto.Protocol.KDF import PBKDF2       # turns a passphrase into a key
from Crypto.Random import get_random_bytes   # cryptographically secure randomness

SALT_LEN, NONCE_LEN, TAG_LEN = 16, 12, 16    # sizes in bytes
KEY_LEN = 32                                 # 32 bytes = AES-256
MIN_KEY_BYTES = 16                           # 16 bytes = 128 bits
ITERATIONS = 600_000                         # slows down password guessing


def derive_key(passphrase: str, salt: bytes) -> bytes:
    """Turn the user's secret key into a 256-bit AES key.

    PBKDF2 hashes the passphrase with the salt many times (HMAC-SHA256).
    The salt makes the same passphrase give a different key each time.
    """
    secret = passphrase.encode("utf-8")
    if len(secret) < MIN_KEY_BYTES:
        raise ValueError("Secret key must be at least 16 characters (128 bits).")
    return PBKDF2(secret, salt, dkLen=KEY_LEN, count=ITERATIONS,
                  hmac_hash_module=SHA256)


def encrypt(plaintext: str, passphrase: str) -> str:
    """Encrypt text with AES in GCM mode.

    get_random_bytes() creates a fresh salt and nonce.
    AES.new() creates the cipher object.
    encrypt_and_digest() returns the ciphertext and an authentication tag,
    which later reveals any tampering.
    b64encode() turns the raw bytes into copyable text.
    """
    salt = get_random_bytes(SALT_LEN)
    nonce = get_random_bytes(NONCE_LEN)
    cipher = AES.new(derive_key(passphrase, salt), AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
    return base64.b64encode(salt + nonce + tag + ciphertext).decode("ascii")


def decrypt(token: str, passphrase: str) -> str:
    """Reverse encrypt().

    b64decode() recovers the bytes, which are split back into their parts.
    decrypt_and_verify() decrypts and checks the tag. It raises ValueError
    if the key is wrong or the ciphertext was changed.
    """
    data = base64.b64decode("".join(token.split()), validate=True)
    header = SALT_LEN + NONCE_LEN + TAG_LEN
    if len(data) < header:
        raise ValueError("Ciphertext is too short.")
    salt = data[:SALT_LEN]
    nonce = data[SALT_LEN:SALT_LEN + NONCE_LEN]
    tag = data[SALT_LEN + NONCE_LEN:header]
    cipher = AES.new(derive_key(passphrase, salt), AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(data[header:], tag).decode("utf-8")


# ----- button actions -----
# st.session_state keeps values between clicks (Streamlit reruns the script).
state = st.session_state


def generate_key():
    """16 random bytes (128 bits), shown as 32 hex characters."""
    state.key = get_random_bytes(16).hex()


def on_encrypt():
    state.pop("result", None)
    if not state.plain:
        st.error("Enter a message to encrypt.")
        return
    try:
        state.token = encrypt(state.plain, state.key)
    except ValueError as error:
        st.error(str(error))


def on_decrypt():
    state.pop("result", None)
    try:
        state.result = decrypt(state.token, state.key)
    except ValueError:
        st.error("Decryption failed: wrong key, or the ciphertext is "
                 "incomplete or was changed.")


# ----- interface -----
st.title("AES-256 Encrypt / Decrypt")
st.caption("Demo only: do not enter real secrets.")

st.text_area("1. Plaintext message", key="plain")
st.text_input("2. Secret key (at least 16 characters)", type="password", key="key")
st.button("Generate random key", on_click=generate_key)
if state.key:
    with st.expander("Show key"):
        st.code(state.key, language=None)

st.button("Encrypt", on_click=on_encrypt, type="primary")
st.text_area("3. Ciphertext (Base64)", key="token")
st.button("Decrypt", on_click=on_decrypt, type="primary")

if "result" in state:
    st.success("4. Decrypted message")
    st.code(state.result, language=None)