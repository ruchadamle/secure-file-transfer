import base64
import os
from pathlib import Path
from urllib.parse import urlparse

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


NONCE_SIZE = 12
KEY_SIZE = 32


def generate_private_key() -> x25519.X25519PrivateKey:
    return x25519.X25519PrivateKey.generate()


def public_bytes(private_key: x25519.X25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def private_bytes(private_key: x25519.X25519PrivateKey) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def derive_shared_key(private_key: x25519.X25519PrivateKey, peer_public_key_bytes: bytes) -> bytes:
    peer_public_key = x25519.X25519PublicKey.from_public_bytes(peer_public_key_bytes)
    shared_secret = private_key.exchange(peer_public_key)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=None,
        info=b"secure-one-time-file-share",
    ).derive(shared_secret)


def generate_aes_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def encrypt_bytes(plaintext: bytes, key: bytes) -> bytes:
    if len(key) != KEY_SIZE:
        raise ValueError("AES-256-GCM requires a 32-byte key.")
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return nonce + ciphertext


def decrypt_bytes(payload: bytes, key: bytes) -> bytes:
    if len(key) != KEY_SIZE:
        raise ValueError("AES-256-GCM requires a 32-byte key.")
    if len(payload) <= NONCE_SIZE:
        raise ValueError("Encrypted payload is too short.")
    nonce = payload[:NONCE_SIZE]
    ciphertext = payload[NONCE_SIZE:]
    return AESGCM(key).decrypt(nonce, ciphertext, None)


def encode_public_key(public_key_bytes: bytes) -> str:
    return base64.b64encode(public_key_bytes).decode("ascii")


def decode_public_key(encoded_public_key: str) -> bytes:
    return base64.b64decode(encoded_public_key.strip())


def load_private_key(path: str | Path) -> x25519.X25519PrivateKey:
    raw = Path(path).read_text(encoding="utf-8").strip()
    return x25519.X25519PrivateKey.from_private_bytes(base64.b64decode(raw))


def save_private_key(path: str | Path, private_key: x25519.X25519PrivateKey) -> None:
    Path(path).write_text(base64.b64encode(private_bytes(private_key)).decode("ascii"), encoding="utf-8")


def save_public_key(path: str | Path, public_key_bytes: bytes) -> None:
    Path(path).write_text(encode_public_key(public_key_bytes), encoding="utf-8")


def extract_token(token_or_url: str) -> str:
    value = (token_or_url or "").strip()
    if not value:
        raise ValueError("A token or download URL is required.")
    if "://" not in value:
        return value
    parsed = urlparse(value)
    token = parsed.path.rstrip("/").split("/")[-1]
    if not token:
        raise ValueError("Could not extract a token from the provided URL.")
    return token


def build_download_url(server: str, token: str) -> str:
    return f"{server.rstrip('/')}/api/download/{token}"


def auth_headers(auth_token: str | None) -> dict[str, str]:
    if not auth_token:
        return {}
    return {"Authorization": f"Bearer {auth_token}"}


def register_user(server: str, username: str, password: str, public_key: str, timeout: int = 30) -> dict:
    response = requests.post(
        f"{server.rstrip('/')}/api/register",
        json={"username": username, "password": password, "public_key": public_key},
        timeout=timeout,
    )
    response.raise_for_status()
    return response.json()


def login_user(server: str, username: str, password: str, timeout: int = 30) -> dict:
    response = requests.post(
        f"{server.rstrip('/')}/api/login",
        json={"username": username, "password": password},
        timeout=timeout,
    )
    response.raise_for_status()
    return response.json()


def fetch_recipient_public_key(server: str, username: str, auth_token: str, timeout: int = 30) -> str:
    response = requests.get(
        f"{server.rstrip('/')}/api/users/{username.strip().lower()}/public-key",
        headers=auth_headers(auth_token),
        timeout=timeout,
    )
    response.raise_for_status()
    return response.json()["public_key"]


def encrypt_and_upload_file(
    plaintext_path: str | Path,
    server: str = "http://localhost:5000",
    upload_name: str | None = None,
    recipient_username: str | None = None,
    auth_token: str | None = None,
    timeout: int = 60,
    sender_private_key=None,
    receiver_public_key_bytes: bytes | None = None,
) -> dict:
    plaintext_path = Path(plaintext_path)
    plaintext = plaintext_path.read_bytes()
    if sender_private_key is None or receiver_public_key_bytes is None:
        raise ValueError("Sender private key and receiver public key are required.")
    key = derive_shared_key(sender_private_key, receiver_public_key_bytes)
    encrypted_blob = encrypt_bytes(plaintext, key)
    upload_name = upload_name or f"{plaintext_path.stem}.bin"

    response = requests.post(
        f"{server.rstrip('/')}/api/upload",
        headers=auth_headers(auth_token),
        data={
            "recipient_username": recipient_username or "",
            "sender_public_key": encode_public_key(public_bytes(sender_private_key)),
        },
        files={"file": (upload_name, encrypted_blob, "application/octet-stream")},
        timeout=timeout,
    )
    response.raise_for_status()
    return response.json()


def download_and_decrypt_file(
    token_or_url: str,
    output_path: str | Path,
    server: str = "http://localhost:5000",
    timeout: int = 60,
    auth_token: str | None = None,
    receiver_private_key=None,
    sender_public_key_bytes: bytes | None = None,
) -> Path:
    token = extract_token(token_or_url)
    url = token_or_url.strip() if "://" in token_or_url else build_download_url(server, token)
    if receiver_private_key is None:
        raise ValueError("Receiver private key is required.")
    key = derive_shared_key(receiver_private_key, sender_public_key_bytes) if sender_public_key_bytes else None

    try:
        response = requests.get(url, headers=auth_headers(auth_token), timeout=timeout)
    except requests.Timeout as error:
        raise RuntimeError(
            "The local server did not respond in time. Try again with a fresh link, and do not open the link in a browser first."
        ) from error
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        message = None
        try:
            payload = response.json()
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            message = payload.get("error")
        raise RuntimeError(message or f"Download failed with status {response.status_code}.") from error

    if sender_public_key_bytes is None:
        sender_public_key = response.headers.get("X-Sender-Public-Key", "").strip()
        if not sender_public_key:
            raise ValueError("Sender public key was not provided and was not returned by the server.")
        sender_public_key_bytes = decode_public_key(sender_public_key)
        key = derive_shared_key(receiver_private_key, sender_public_key_bytes)

    if key is None:
        raise ValueError("Sender public key was not provided and was not returned by the server.")

    plaintext = decrypt_bytes(response.content, key)
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(plaintext)
    return output_path
