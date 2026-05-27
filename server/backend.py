import base64
import binascii
import secrets
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import x25519
from pymongo import MongoClient, ReturnDocument
from werkzeug.security import check_password_hash, generate_password_hash


def create_client(uri: str) -> MongoClient:
    return MongoClient(uri, tz_aware=True)


def get_collection(client: MongoClient, db_name: str, collection_name: str):
    return client[db_name][collection_name]


def get_tokens_collection(client: MongoClient, db_name: str, collection_name: str):
    return get_collection(client, db_name, collection_name)


def init_indexes(tokens_collection, users_collection=None) -> None:
    tokens_collection.create_index("token", unique=True)
    tokens_collection.create_index("expires_at", expireAfterSeconds=0)
    if users_collection is not None:
        users_collection.create_index("username", unique=True)
        users_collection.create_index("auth_token", unique=True, sparse=True)


def hash_password(password: str) -> str:
    return generate_password_hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    return check_password_hash(password_hash, password)


def issue_auth_token() -> str:
    return secrets.token_urlsafe(24)


def validate_public_key(encoded_public_key: str) -> str:
    try:
        raw = base64.b64decode(encoded_public_key.strip(), validate=True)
        x25519.X25519PublicKey.from_public_bytes(raw)
    except (ValueError, binascii.Error) as error:
        raise ValueError("Public key must be a valid base64-encoded X25519 public key.") from error
    return base64.b64encode(raw).decode("ascii")


def find_user_by_username(users_collection, username: str):
    return users_collection.find_one({"username": username})


def find_user_by_auth_token(users_collection, auth_token: str):
    return users_collection.find_one({"auth_token": auth_token})


def claim_token_for_recipient(tokens_collection, token: str, recipient_username: str, now: datetime):
    return tokens_collection.find_one_and_update(
        {
            "token": token,
            "recipient_username": recipient_username,
            "used": False,
            "expires_at": {"$gt": now},
        },
        {
            "$set": {
                "used": True,
                "downloaded_at": now,
            }
        },
        return_document=ReturnDocument.AFTER,
    )


class FileStorage:
    def __init__(self, base_dir: str | Path):
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def save_bytes(self, payload: bytes) -> tuple[str, Path]:
        storage_id = secrets.token_urlsafe(24)
        path = self.base_dir / f"{storage_id}.bin"
        path.write_bytes(payload)
        return storage_id, path

    def read_bytes(self, relative_path: str | Path) -> bytes:
        return self._resolve(relative_path).read_bytes()

    def delete(self, relative_path: str | Path) -> None:
        path = self._resolve(relative_path)
        if path.exists():
            path.unlink()

    def exists(self, relative_path: str | Path) -> bool:
        return self._resolve(relative_path).exists()

    def _resolve(self, relative_path: str | Path) -> Path:
        path = Path(relative_path)
        if not path.is_absolute():
            path = self.base_dir.parent / path
        resolved = path.resolve()
        base = self.base_dir.resolve()
        if base not in resolved.parents and resolved != base:
            raise ValueError("Resolved path escapes storage directory.")
        return resolved
