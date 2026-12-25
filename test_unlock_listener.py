import hashlib
import hmac
import json
import unittest

from unlock_listener import verify_message


class VerifyMessageTests(unittest.TestCase):
    secret = b"a sufficiently long test secret value"
    event = "unlock"
    now = 1_800_000_000

    def make_message(self, *, event=None, timestamp=None, nonce="ab" * 32):
        event = self.event if event is None else event
        timestamp = self.now if timestamp is None else timestamp
        signed_content = f"{event}|{timestamp}|{nonce}".encode("utf-8")
        signature = hmac.new(self.secret, signed_content, hashlib.sha256).hexdigest()
        return json.dumps(
            {
                "event": event,
                "timestamp": timestamp,
                "nonce": nonce,
                "signature": signature,
            }
        )

    def test_accepts_valid_message_once(self):
        message = self.make_message()
        seen_nonces = {}

        self.assertTrue(verify_message(message, self.secret, self.event, seen_nonces, self.now))
        self.assertFalse(verify_message(message, self.secret, self.event, seen_nonces, self.now))

    def test_rejects_stale_message(self):
        message = self.make_message(timestamp=self.now - 31)

        self.assertFalse(verify_message(message, self.secret, self.event, {}, self.now))

    def test_rejects_invalid_signature(self):
        payload = json.loads(self.make_message())
        payload["signature"] = "0" * 64

        self.assertFalse(
            verify_message(json.dumps(payload), self.secret, self.event, {}, self.now)
        )

    def test_rejects_wrong_event(self):
        message = self.make_message(event="lock")

        self.assertFalse(verify_message(message, self.secret, self.event, {}, self.now))

    def test_rejects_unexpected_fields(self):
        payload = json.loads(self.make_message())
        payload["user"] = "another-user"

        self.assertFalse(
            verify_message(json.dumps(payload), self.secret, self.event, {}, self.now)
        )


if __name__ == "__main__":
    unittest.main()