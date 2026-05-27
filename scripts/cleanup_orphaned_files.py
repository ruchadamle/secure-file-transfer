from pathlib import Path

from server.backend import create_client, get_tokens_collection
from server.config import Config


def main() -> None:
    client = create_client(Config.MONGO_URI)
    token_collection = get_tokens_collection(
        client,
        Config.MONGO_DB_NAME,
        Config.MONGO_TOKENS_COLLECTION,
    )

    known_paths = {
        doc["path"]
        for doc in token_collection.find({}, {"path": 1})
        if doc.get("path")
    }
    storage_dir = Path(Config.STORAGE_DIR)
    removed = 0

    for candidate in storage_dir.glob("*.bin"):
        relative = f"{storage_dir.name}/{candidate.name}"
        if relative not in known_paths:
            candidate.unlink()
            removed += 1

    print(f"Removed {removed} orphaned file(s).")


if __name__ == "__main__":
    main()
