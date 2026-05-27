from datetime import datetime, timedelta, timezone

from pymongo import ReturnDocument
from server.backend import claim_token_for_recipient


class FakeTokensCollection:
    def __init__(self, documents):
        self.documents = documents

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
                    return document
        return None


def test_token_can_only_be_claimed_once():
    now = datetime.now(timezone.utc)
    documents = [
        {
            "token": "abc123",
            "recipient_username": "bob",
            "used": False,
            "expires_at": now + timedelta(minutes=5),
            "downloaded_at": None,
        }
    ]
    tokens_collection = FakeTokensCollection(documents)

    first = claim_token_for_recipient(tokens_collection, "abc123", "bob", now)
    second = claim_token_for_recipient(tokens_collection, "abc123", "bob", now)

    assert first is not None
    assert first["used"] is True
    assert second is None


def test_expired_token_cannot_be_claimed():
    now = datetime.now(timezone.utc)
    documents = [
        {
            "token": "expired-token",
            "recipient_username": "bob",
            "used": False,
            "expires_at": now - timedelta(seconds=1),
            "downloaded_at": None,
        }
    ]
    tokens_collection = FakeTokensCollection(documents)

    assert claim_token_for_recipient(tokens_collection, "expired-token", "bob", now) is None
