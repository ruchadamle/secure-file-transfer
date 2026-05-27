import os
from pathlib import Path

from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _get_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


class Config:
    BASE_DIR = BASE_DIR
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key")
    FLASK_ENV = os.getenv("FLASK_ENV", "development")
    DEBUG = _get_bool("FLASK_DEBUG", True)

    SERVER_HOST = os.getenv("SERVER_HOST", "127.0.0.1")
    SERVER_PORT = int(os.getenv("SERVER_PORT", "5000"))

    MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
    MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "secure_file_share")
    MONGO_TOKENS_COLLECTION = os.getenv("MONGO_TOKENS_COLLECTION", "tokens")
    MONGO_USERS_COLLECTION = os.getenv("MONGO_USERS_COLLECTION", "users")

    STORAGE_DIR = str((BASE_DIR / os.getenv("STORAGE_DIR", "storage")).resolve())
    TOKEN_EXPIRATION_MINUTES = int(os.getenv("TOKEN_EXPIRATION_MINUTES", "10"))
    MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "25"))
    MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024
    BASE_URL = os.getenv("BASE_URL", "http://localhost:5000").rstrip("/")

    JSON_SORT_KEYS = False
    TESTING = False
