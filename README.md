# Authenticated Linux session unlock listener

This process connects to a WebSocket endpoint over TLS and unlocks the active graphical session for one local user only after receiving a signed event. It requires Linux `systemd-logind` and an X11 or Wayland session.

## Security requirements

The HMAC secret grants the ability to unlock this user's computer. Keep it private, use a separate secret for each listener, and configure the WebSocket endpoint to authenticate and authorize its clients. Do not expose an unsigned or plaintext WebSocket endpoint to an untrusted network. The client requires `wss://` and verifies the server certificate using the system trust store.

The process must run as the configured non-root user. It will not switch users, accept a user name from a message, or execute commands supplied over the socket. `loginctl unlock-session` support varies by desktop environment; test with the target desktop before relying on it.

## Setup

Install dependencies in a virtual environment:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

Set these environment variables for the user whose session should unlock:

```sh
export UNLOCK_WEBSOCKET_URL='wss://controller.example.net/events'
export UNLOCK_TARGET_USER="$USER"
export UNLOCK_EVENT='unlock'
export UNLOCK_HMAC_SECRET='put-the-same-random-secret-on-the-sender-and-listener'
```

Use at least 32 random bytes for `UNLOCK_HMAC_SECRET`; for example, generate a value with `openssl rand -hex 32` and store it in a user-owned environment file with restrictive permissions. Do not commit the secret to this repository. Start the listener with `python unlock_listener.py` while logged in as `UNLOCK_TARGET_USER`.

## Message format

The sender sends a JSON text frame with exactly these four fields:

```json
{
  "event": "unlock",
  "timestamp": 1800000000,
  "nonce": "a unique random value at least 32 characters long",
  "signature": "lowercase hexadecimal HMAC-SHA256"
}
```

The signature is HMAC-SHA256 using the shared secret over the UTF-8 bytes of `event|timestamp|nonce`. The timestamp is Unix time in seconds and must be within 30 seconds of the listener's clock. Each nonce may be used only once while the listener is running. The event must exactly match `UNLOCK_EVENT` (default: `unlock`). Synchronize the sender and receiver clocks.

For example, a sender can construct a message like this in Python:

```python
import hashlib
import hmac
import json
import secrets
import time

event = "unlock"
timestamp = int(time.time())
nonce = secrets.token_hex(32)
content = f"{event}|{timestamp}|{nonce}".encode("utf-8")
signature = hmac.new(shared_secret.encode("utf-8"), content, hashlib.sha256).hexdigest()
message = json.dumps(
    {"event": event, "timestamp": timestamp, "nonce": nonce, "signature": signature}
)
```

Send `message` as a text frame over the authenticated `wss://` connection. The listener reconnects with exponential backoff after connection failures.

## Tests

```sh
python -m unittest
```