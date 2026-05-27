from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path

import pytest
from pymongo import ReturnDocument
from werkzeug.security import generate_password_hash

from client.secure_transfer import encode_public_key, generate_private_key, public_bytes
from server.app import create_app
from server.backend import FileStorage


def make_valid_public_key() -> str:
    return encode_public_key(public_bytes(generate_private_key()))


class FakeTokensCollection:
    def __init__(self):
        self.documents = []

    def insert_one(self, document):
        self.documents.append(document.copy())

    def find_one(self, query):
        for document in self.documents:
            if all(document.get(key) == value for key, value in query.items()):
                return document.copy()
        return None

    def find_one_and_update(self, query, update, return_document=None):
        now = query["expires_at"]["$gt"]
        for document in self.documents:
            if (
                document["token"] == query["token"]
                and document["recipient_username"] == query["recipient_username"]
                and document["used"] is query["used"]
                and document["expires_at"] > now
            ):
                document.update(update["$set"])
                if return_document == ReturnDocument.AFTER:
                    return document.copy()
        return None


class FakeUsersCollection:
    def __init__(self):
        self.documents = []

    def find_one(self, query):
        for document in self.documents:
            matches = True
            for key, value in query.items():
                if document.get(key) != value:
                    matches = False
                    break
            if matches:
                return document.copy()
        return None

    def insert_one(self, document):
        self.documents.append(document.copy())

    def update_one(self, query, update):
        for document in self.documents:
            if all(document.get(key) == value for key, value in query.items()):
                document.update(update["$set"])
                return


@pytest.fixture()
def client(tmp_path):
    tokens = FakeTokensCollection()
    users = FakeUsersCollection()
    alice_public_key = make_valid_public_key()
    bob_public_key = make_valid_public_key()
    users.documents.extend(
        [
            {
                "username": "alice",
                "password_hash": generate_password_hash("wonderland"),
                "public_key": alice_public_key,
                "auth_token": "alice-token",
            },
            {
                "username": "bob",
                "password_hash": generate_password_hash("builder"),
                "public_key": bob_public_key,
                "auth_token": "bob-token",
            },
        ]
    )
    storage = FileStorage(tmp_path / "storage")
    app = create_app(
        {
            "TESTING": True,
            "BASE_URL": "http://localhost:5000",
            "STORAGE_DIR": str((tmp_path / "storage").resolve()),
            "TOKEN_EXPIRATION_MINUTES": 10,
            "MAX_CONTENT_LENGTH": 1024 * 1024,
        },
        tokens_collection=tokens,
        users_collection=users,
        storage_backend=storage,
    )
    app.extensions["fake_tokens"] = tokens
    app.extensions["fake_users"] = users
    return app.test_client()


def test_home_upload_and_download_pages_load(client):
    response = client.get("/")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["project"] == "Secure One-Time File Share"
    assert "tkinter client" in payload["message"].lower()


def test_upload_then_single_use_download(client):
    sender_public_key = make_valid_public_key()
    upload = client.post(
        "/api/upload",
        headers={"Authorization": "Bearer alice-token"},
        data={
            "recipient_username": "bob",
            "sender_public_key": sender_public_key,
            "file": (BytesIO(b"encrypted-payload"), "cipher.bin"),
        },
        content_type="multipart/form-data",
    )

    assert upload.status_code == 201
    payload = upload.get_json()
    token = payload["token"]

    first_download = client.get(f"/api/download/{token}", headers={"Authorization": "Bearer bob-token"})
    second_download = client.get(f"/api/download/{token}", headers={"Authorization": "Bearer bob-token"})

    assert first_download.status_code == 200
    assert first_download.data == b"encrypted-payload"
    assert first_download.headers["X-Sender-Public-Key"] == sender_public_key
    assert second_download.status_code == 410

    stored_entry = client.application.extensions["fake_tokens"].find_one({"token": token})
    assert stored_entry is not None
    assert not client.application.extensions["storage"].exists(stored_entry["path"])


def test_wrong_recipient_cannot_download(client):
    sender_public_key = make_valid_public_key()
    upload = client.post(
        "/api/upload",
        headers={"Authorization": "Bearer alice-token"},
        data={
            "recipient_username": "bob",
            "sender_public_key": sender_public_key,
            "file": (BytesIO(b"encrypted-payload"), "cipher.bin"),
        },
        content_type="multipart/form-data",
    )
    token = upload.get_json()["token"]

    response = client.get(f"/api/download/{token}", headers={"Authorization": "Bearer alice-token"})
    assert response.status_code == 403
    assert response.get_json()["error"] == "This file was shared with a different recipient account."


def test_register_and_login(client):
    charlie_public_key = make_valid_public_key()
    register = client.post(
        "/api/register",
        json={"username": "charlie", "password": "secret123", "public_key": charlie_public_key},
    )
    assert register.status_code == 201
    assert register.get_json()["auth_token"]

    login = client.post("/api/login", json={"username": "charlie", "password": "secret123"})
    assert login.status_code == 200
    assert login.get_json()["username"] == "charlie"


def test_fetch_public_key(client):
    expected_public_key = client.application.extensions["fake_users"].find_one({"username": "bob"})["public_key"]
    public_key = client.get("/api/users/bob/public-key", headers={"Authorization": "Bearer alice-token"})
    assert public_key.status_code == 200
    assert public_key.get_json()["public_key"] == expected_public_key


def test_register_rejects_invalid_public_key(client):
    response = client.post(
        "/api/register",
        json={"username": "charlie", "password": "secret123", "public_key": "not-a-real-key"},
    )
    assert response.status_code == 400
    assert "valid base64-encoded X25519 public key" in response.get_json()["error"]


def test_upload_rejects_invalid_sender_public_key(client):
    response = client.post(
        "/api/upload",
        headers={"Authorization": "Bearer alice-token"},
        data={
            "recipient_username": "bob",
            "sender_public_key": "broken-key",
            "file": (BytesIO(b"encrypted-payload"), "cipher.bin"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 400
    assert "valid base64-encoded X25519 public key" in response.get_json()["error"]


def test_expired_link_returns_410(client):
    tokens = client.application.extensions["fake_tokens"]
    storage_backend = client.application.extensions["storage"]
    sender_public_key = make_valid_public_key()

    storage_id, absolute_path = storage_backend.save_bytes(b"expired-payload")
    relative_path = f"{Path(client.application.config['STORAGE_DIR']).name}/{absolute_path.name}"
    tokens.documents.append(
        {
            "token": "expired",
            "storage_id": storage_id,
            "path": relative_path,
            "used": False,
            "created_at": datetime.now(timezone.utc) - timedelta(minutes=15),
            "expires_at": datetime.now(timezone.utc) - timedelta(minutes=5),
            "downloaded_at": None,
            "original_filename": "cipher.bin",
            "ciphertext_size": 15,
            "content_type": "application/octet-stream",
            "recipient_username": "bob",
            "sender_username": "alice",
            "sender_public_key": sender_public_key,
        }
    )

    response = client.get("/api/download/expired", headers={"Authorization": "Bearer bob-token"})
    assert response.status_code == 410
    assert response.get_json()["error"] == "This link has expired."


def test_used_link_returns_clear_410(client):
    tokens = client.application.extensions["fake_tokens"]
    storage_backend = client.application.extensions["storage"]
    sender_public_key = make_valid_public_key()

    storage_id, absolute_path = storage_backend.save_bytes(b"used-payload")
    relative_path = f"{Path(client.application.config['STORAGE_DIR']).name}/{absolute_path.name}"
    tokens.documents.append(
        {
            "token": "used-token",
            "storage_id": storage_id,
            "path": relative_path,
            "used": True,
            "created_at": datetime.now(timezone.utc) - timedelta(minutes=2),
            "expires_at": datetime.now(timezone.utc) + timedelta(minutes=8),
            "downloaded_at": datetime.now(timezone.utc) - timedelta(minutes=1),
            "original_filename": "cipher.bin",
            "ciphertext_size": 12,
            "content_type": "application/octet-stream",
            "recipient_username": "bob",
            "sender_username": "alice",
            "sender_public_key": sender_public_key,
        }
    )

    response = client.get("/api/download/used-token", headers={"Authorization": "Bearer bob-token"})
    assert response.status_code == 410
    assert response.get_json()["error"] == "This link has already been used."


def test_auth_required(client):
    response = client.get("/api/users/bob/public-key")
    assert response.status_code == 401


def test_missing_route_returns_json_404(client):
    response = client.get("/upload")
    assert response.status_code == 404
    assert response.get_json()["error"] == "Page not found."
