from flask import Flask, jsonify
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

from server.backend import FileStorage, create_client, get_collection, get_tokens_collection
from server.config import Config
from server.routes import bp


def create_app(
    test_config: dict | None = None,
    db_client=None,
    tokens_collection=None,
    users_collection=None,
    storage_backend=None,
) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    if tokens_collection is None:
        db_client = db_client or create_client(app.config["MONGO_URI"])
        tokens_collection = get_tokens_collection(
            db_client,
            app.config["MONGO_DB_NAME"],
            app.config["MONGO_TOKENS_COLLECTION"],
        )
    if users_collection is None:
        db_client = db_client or create_client(app.config["MONGO_URI"])
        users_collection = get_collection(
            db_client,
            app.config["MONGO_DB_NAME"],
            app.config["MONGO_USERS_COLLECTION"],
        )

    if storage_backend is None:
        storage_backend = FileStorage(app.config["STORAGE_DIR"])

    app.extensions["tokens_collection"] = tokens_collection
    app.extensions["users_collection"] = users_collection
    app.extensions["storage"] = storage_backend
    app.register_blueprint(bp)

    @app.errorhandler(RequestEntityTooLarge)
    def handle_large_upload(_error):
        return jsonify({"error": "Upload exceeds the configured size limit."}), 413

    @app.errorhandler(HTTPException)
    def handle_http_error(error: HTTPException):
        if error.code == 404:
            return jsonify({"error": "Page not found."}), 404
        return error

    return app


def main() -> None:
    app = create_app()
    app.run(
        host=app.config["SERVER_HOST"],
        port=app.config["SERVER_PORT"],
        debug=app.config["DEBUG"],
    )


if __name__ == "__main__":
    main()
