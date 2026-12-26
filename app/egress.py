"""Application boundary to the operator's independently verified Linux policy."""

import asyncio
import os
import re
import secrets
import socket
import stat
import struct
import sys
from pathlib import Path

SOCKET_PATH = Path("/run/linkguard-egress/policy.sock")
PROTOCOL = b"LINKGUARD-EGRESS/1"
PROOF_TIMEOUT = 0.25


async def host_egress_available() -> bool:
    expected = os.environ.get("LINKGUARD_EGRESS_POLICY_SHA256", "")
    if sys.platform != "linux" or not re.fullmatch(r"[0-9a-f]{64}", expected):
        return False

    writer = None
    try:
        directory = SOCKET_PATH.parent.lstat()
        endpoint = SOCKET_PATH.lstat()
        if (
            not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or directory.st_mode & 0o022
            or not stat.S_ISSOCK(endpoint.st_mode) or endpoint.st_uid != 0 or endpoint.st_mode & 0o002
        ):
            return False
        async with asyncio.timeout(PROOF_TIMEOUT):
            reader, writer = await asyncio.open_unix_connection(str(SOCKET_PATH), limit=128)
            peer = writer.get_extra_info("socket")
            if peer is None:
                return False
            _, peer_uid, _ = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if peer_uid != 0:
                return False
            challenge = PROTOCOL + b" " + secrets.token_hex(16).encode("ascii")
            writer.write(challenge + b"\n")
            await writer.drain()
            return await reader.readline() == challenge + b" " + expected.encode("ascii") + b"\n"
    except (OSError, ValueError, TimeoutError, struct.error):
        return False
    finally:
        if writer is not None:
            writer.close()
