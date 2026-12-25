import asyncio
import hashlib
import hmac
import json
import logging
import os
import pwd
import subprocess
import time
from collections.abc import Mapping
from urllib.parse import urlsplit

from websockets.asyncio.client import connect


MAX_CLOCK_SKEW_SECONDS = 30
MAX_MESSAGE_BYTES = 4096
MAX_TRACKED_NONCES = 2048
RECONNECT_MAX_SECONDS = 30
LOG = logging.getLogger("unlock_listener")


def load_configuration() -> tuple[str, str, str, bytes]:
    websocket_url = os.environ["UNLOCK_WEBSOCKET_URL"]
    target_user = os.environ["UNLOCK_TARGET_USER"]
    expected_event = os.environ.get("UNLOCK_EVENT", "unlock")
    secret = os.environ["UNLOCK_HMAC_SECRET"].encode("utf-8")

    parsed_url = urlsplit(websocket_url)
    if parsed_url.scheme != "wss" or not parsed_url.hostname:
        raise ValueError("UNLOCK_WEBSOCKET_URL must be a wss:// URL")
    if len(secret) < 32:
        raise ValueError("UNLOCK_HMAC_SECRET must be at least 32 bytes")
    if not expected_event:
        raise ValueError("UNLOCK_EVENT cannot be empty")

    target = pwd.getpwnam(target_user)
    if target.pw_uid == 0 or os.geteuid() != target.pw_uid:
        raise PermissionError(
            f"Run this program as non-root user {target_user!r} to unlock that user's session"
        )

    return websocket_url, target_user, expected_event, secret


def verify_message(
    raw_message: str,
    secret: bytes,
    expected_event: str,
    seen_nonces: dict[str, int],
    now: int | None = None,
) -> bool:
    if not isinstance(raw_message, str) or len(raw_message.encode("utf-8")) > MAX_MESSAGE_BYTES:
        return False

    try:
        message = json.loads(raw_message)
    except (json.JSONDecodeError, UnicodeEncodeError):
        return False
    if not isinstance(message, Mapping) or set(message) != {"event", "timestamp", "nonce", "signature"}:
        return False

    event = message["event"]
    timestamp = message["timestamp"]
    nonce = message["nonce"]
    signature = message["signature"]
    if (
        event != expected_event
        or type(timestamp) is not int
        or not isinstance(nonce, str)
        or not isinstance(signature, str)
        or len(nonce) < 32
        or len(nonce) > 128
        or len(signature) != 64
    ):
        return False

    current_time = int(time.time()) if now is None else now
    if abs(current_time - timestamp) > MAX_CLOCK_SKEW_SECONDS:
        return False

    for previous_nonce, expires_at in list(seen_nonces.items()):
        if expires_at < current_time:
            del seen_nonces[previous_nonce]
    if nonce in seen_nonces or len(seen_nonces) >= MAX_TRACKED_NONCES:
        return False

    signed_content = f"{event}|{timestamp}|{nonce}".encode("utf-8")
    expected_signature = hmac.new(secret, signed_content, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected_signature):
        return False

    seen_nonces[nonce] = timestamp + MAX_CLOCK_SKEW_SECONDS
    return True


def unlock_active_session(target_user: str) -> None:
    account = pwd.getpwnam(target_user)
    if os.geteuid() != account.pw_uid:
        raise PermissionError("The listener must run as the target user")

    session_result = subprocess.run(
        ["loginctl", "show-user", target_user, "--property=Display", "--value"],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    session_id = session_result.stdout.strip()
    if not session_id:
        raise RuntimeError(f"No active graphical session found for {target_user}")

    session_properties = subprocess.run(
        ["loginctl", "show-session", session_id, "--property=Active", "--property=Type"],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    ).stdout.splitlines()
    properties = dict(line.split("=", 1) for line in session_properties if "=" in line)
    if properties.get("Active") != "yes" or properties.get("Type") not in {"x11", "wayland"}:
        raise RuntimeError("The target user's active session is not a graphical session")

    subprocess.run(
        ["loginctl", "unlock-session", session_id],
        check=True,
        timeout=10,
    )
    LOG.info("Unlocked session %s for user %s", session_id, target_user)


async def listen(
    websocket_url: str,
    target_user: str,
    expected_event: str,
    secret: bytes,
) -> None:
    seen_nonces: dict[str, int] = {}
    reconnect_delay = 1

    while True:
        try:
            async with connect(
                websocket_url,
                ping_interval=20,
                ping_timeout=20,
                max_size=MAX_MESSAGE_BYTES,
            ) as websocket:
                LOG.info("Connected to WebSocket endpoint")
                reconnect_delay = 1
                async for raw_message in websocket:
                    if not verify_message(raw_message, secret, expected_event, seen_nonces):
                        LOG.warning("Ignored invalid, stale, or replayed WebSocket message")
                        continue
                    try:
                        await asyncio.to_thread(unlock_active_session, target_user)
                    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                        LOG.error("Could not unlock target session: %s", error)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            LOG.warning("WebSocket disconnected: %s", error)

        LOG.info("Reconnecting in %s seconds", reconnect_delay)
        await asyncio.sleep(reconnect_delay)
        reconnect_delay = min(reconnect_delay * 2, RECONNECT_MAX_SECONDS)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        configuration = load_configuration()
        asyncio.run(listen(*configuration))
    except KeyError as error:
        raise SystemExit(f"Missing required environment variable: {error.args[0]}") from error
    except (ValueError, PermissionError, KeyError) as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()