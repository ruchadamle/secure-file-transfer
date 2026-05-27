import mimetypes
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from flask import Blueprint, current_app, jsonify, make_response, request
from werkzeug.datastructures import FileStorage as WerkzeugFileStorage
from werkzeug.exceptions import RequestEntityTooLarge

from server.backend import (
    claim_token_for_recipient,
    find_user_by_auth_token,
    find_user_by_username,
    hash_password,
    issue_auth_token,
    validate_public_key,
    verify_password,
)

bp = Blueprint("main", __name__)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def allowed_upload(file_storage: WerkzeugFileStorage) -> bool:
    return bool(file_storage and file_storage.filename)


def get_bearer_token() -> str | None:
    header = request.headers.get("Authorization", "").strip()
    if not header.startswith("Bearer "):
        return None
    token = header[7:].strip()
    return token or None


def get_authenticated_user():
    auth_token = get_bearer_token()
    if not auth_token:
        return None
    users = current_app.extensions["users_collection"]
    return find_user_by_auth_token(users, auth_token)


def require_authenticated_user():
    user = get_authenticated_user()
    if user is None:
        return None, (jsonify({"error": "Authentication required."}), 401)
    return user, None


def parse_json_body() -> dict:
    return request.get_json(silent=True) or {}


@bp.get("/")
def index():
    return jsonify(
        {
            "project": "Secure One-Time File Share",
            "message": "Server is running. Use the local tkinter client for encrypted upload and download.",
            "desktop_client": "python -m client.gui_client",
            "health_url": "/api/health",
        }
    )


@bp.get("/api/health")
def health():
    return jsonify({"status": "ok"})


@bp.post("/api/register")
def api_register():
    payload = parse_json_body()
    username = (payload.get("username") or "").strip().lower()
    password = payload.get("password") or ""
    public_key = (payload.get("public_key") or "").strip()

    if not username or not password or not public_key:
        return jsonify({"error": "Username, password, and public key are required."}), 400
    try:
        public_key = validate_public_key(public_key)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    users = current_app.extensions["users_collection"]
    if find_user_by_username(users, username):
        return jsonify({"error": "That username is already taken."}), 409

    auth_token = issue_auth_token()
    users.insert_one(
        {
            "username": username,
            "password_hash": hash_password(password),
            "public_key": public_key,
            "auth_token": auth_token,
            "created_at": utc_now(),
        }
    )
    return jsonify({"username": username, "auth_token": auth_token}), 201


@bp.post("/api/login")
def api_login():
    payload = parse_json_body()
    username = (payload.get("username") or "").strip().lower()
    password = payload.get("password") or ""
    users = current_app.extensions["users_collection"]
    user = find_user_by_username(users, username)
    if not user or not verify_password(user["password_hash"], password):
        return jsonify({"error": "Invalid username or password."}), 401

    auth_token = issue_auth_token()
    users.update_one({"username": username}, {"$set": {"auth_token": auth_token}})
    return jsonify({"username": username, "auth_token": auth_token}), 200


@bp.get("/api/users/<username>/public-key")
def api_user_public_key(username: str):
    _user, error = require_authenticated_user()
    if error:
        return error
    users = current_app.extensions["users_collection"]
    target = find_user_by_username(users, username.strip().lower())
    if not target:
        return jsonify({"error": "Recipient not found."}), 404
    return jsonify({"username": target["username"], "public_key": target["public_key"]})


@bp.post("/api/upload")
def api_upload():
    user, error = require_authenticated_user()
    if error:
        return error

    uploaded = request.files.get("file")
    if not allowed_upload(uploaded):
        return jsonify({"error": "Encrypted file is required."}), 400
    recipient_username = (request.form.get("recipient_username") or "").strip().lower()
    sender_public_key = (request.form.get("sender_public_key") or "").strip()
    if not recipient_username or not sender_public_key:
        return jsonify({"error": "Recipient username and sender public key are required."}), 400
    try:
        sender_public_key = validate_public_key(sender_public_key)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    payload = uploaded.read()
    if not payload:
        return jsonify({"error": "Uploaded file is empty."}), 400

    max_size = current_app.config["MAX_CONTENT_LENGTH"]
    if len(payload) > max_size:
        raise RequestEntityTooLarge()

    storage_backend = current_app.extensions["storage"]
    tokens = current_app.extensions["tokens_collection"]
    users = current_app.extensions["users_collection"]
    recipient = find_user_by_username(users, recipient_username)
    if recipient is None:
        return jsonify({"error": "Recipient not found."}), 404

    storage_id, absolute_path = storage_backend.save_bytes(payload)
    relative_path = str(Path(current_app.config["STORAGE_DIR"]).name + f"/{absolute_path.name}")

    now = utc_now()
    expires_at = now + timedelta(minutes=current_app.config["TOKEN_EXPIRATION_MINUTES"])
    token = secrets.token_urlsafe(24)
    safe_name = Path(uploaded.filename).name or "encrypted_file.bin"

    document = {
        "token": token,
        "storage_id": storage_id,
        "path": relative_path,
        "used": False,
        "created_at": now,
        "expires_at": expires_at,
        "downloaded_at": None,
        "original_filename": safe_name,
        "ciphertext_size": len(payload),
        "content_type": uploaded.mimetype or "application/octet-stream",
        "recipient_username": recipient["username"],
        "sender_username": user["username"],
        "sender_public_key": sender_public_key,
    }
    tokens.insert_one(document)

    download_url = f"{current_app.config['BASE_URL']}/api/download/{token}"
    return (
        jsonify(
            {
                "token": token,
                "download_url": download_url,
                "expires_at": expires_at.isoformat(),
                "recipient_username": recipient["username"],
            }
        ),
        201,
    )


@bp.get("/api/download/<token>")
def api_download(token: str):
    user, error = require_authenticated_user()
    if error:
        return error

    tokens = current_app.extensions["tokens_collection"]
    storage_backend = current_app.extensions["storage"]
    now = utc_now()
    existing = tokens.find_one({"token": token})
    if not existing:
        return jsonify({"error": "This link is invalid."}), 410
    if existing.get("recipient_username") != user["username"]:
        return jsonify({"error": "This file was shared with a different recipient account."}), 403
    if existing.get("used"):
        return jsonify({"error": "This link has already been used."}), 410
    if normalize_utc(existing.get("expires_at")) <= now:
        return jsonify({"error": "This link has expired."}), 410

    entry = claim_token_for_recipient(tokens, token, user["username"], now)
    if not entry:
        return jsonify({"error": "This link is no longer available. It may have just been used or expired."}), 410

    if not storage_backend.exists(entry["path"]):
        return jsonify({"error": "Ciphertext file is missing."}), 410

    guessed_name = Path(entry.get("original_filename") or "encrypted_file.bin").name
    mime_type = entry.get("content_type") or mimetypes.guess_type(guessed_name)[0] or "application/octet-stream"
    payload = storage_backend.read_bytes(entry["path"])
    response = make_response(payload)
    response.headers["Content-Type"] = mime_type
    response.headers["Content-Length"] = str(len(payload))
    response.headers["Content-Disposition"] = f'attachment; filename="{guessed_name}"'
    response.headers["X-Sender-Public-Key"] = entry.get("sender_public_key") or ""
    response.headers["X-Sender-Username"] = entry.get("sender_username") or ""
    try:
        storage_backend.delete(entry["path"])
    except ValueError:
        current_app.logger.warning("Could not delete ciphertext for token %s due to an invalid stored path.", token)
    return response
