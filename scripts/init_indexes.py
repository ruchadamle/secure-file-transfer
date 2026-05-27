from server.backend import create_client, get_collection, get_tokens_collection, init_indexes
from server.config import Config


def main() -> None:
    client = create_client(Config.MONGO_URI)
    token_collection = get_tokens_collection(
        client,
        Config.MONGO_DB_NAME,
        Config.MONGO_TOKENS_COLLECTION,
    )
    users = get_collection(client, Config.MONGO_DB_NAME, Config.MONGO_USERS_COLLECTION)
    init_indexes(token_collection, users)
    print("MongoDB indexes initialized.")


if __name__ == "__main__":
    main()
