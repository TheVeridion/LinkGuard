"""Probe the actual ingress and TLS. Probe Unix directly only for the backend."""

import http.client
import json
import os
import socket
import ssl
import sys
from urllib.parse import urlsplit

import httpx

from .security import Settings
from .serve import BACKEND_SOCKET


def edge_health() -> int:
    mode = os.environ.get("LINKGUARD_EDGE_TRANSPORT", "local")
    origin = os.environ.get("LINKGUARD_SHARED_ORIGIN")
    if mode == "local":
        port = int(os.environ.get("LINKGUARD_PORT", "18787"))
        host = "127.0.0.1" if port == 80 else f"127.0.0.1:{port}"
        connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=2)
    elif mode in {"native-tls", "trusted-terminator"} and origin:
        external = urlsplit(origin)
        host = external.netloc
        if mode == "native-tls":
            context = ssl.create_default_context()
            context.load_verify_locations("/run/linkguard-tls/cert.pem")
            context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN

            class LoopbackTLS(http.client.HTTPSConnection):
                def connect(self):
                    peer = socket.create_connection(("127.0.0.1", self.port), self.timeout)
                    try:
                        self.sock = self._context.wrap_socket(peer, server_hostname=self.host)
                    except BaseException:
                        peer.close()
                        raise

            connection = LoopbackTLS(external.hostname, 8080, timeout=2, context=context)
        else:
            connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=2)
    else:
        return 1
    headers = {"Host": host}
    if mode == "trusted-terminator":
        headers["X-Forwarded-Proto"] = "https"
    try:
        connection.request("GET", "/health", headers=headers)
        response = connection.getresponse()
        return 0 if response.status == 200 and json.loads(response.read(4096)) == {"status": "ok"} else 1
    finally:
        connection.close()


def main():
    try:
        if sys.argv[1:] == ["--edge"]:
            return edge_health()
        if sys.argv[1:]:
            return 2
        settings = Settings.from_env()
        if settings.origin:
            headers = {"Host": urlsplit(settings.origin).netloc, "X-Forwarded-Proto": "https"}
        else:
            headers = {"Host": "127.0.0.1" if settings.port == 80 else f"127.0.0.1:{settings.port}"}
        with httpx.Client(transport=httpx.HTTPTransport(uds=BACKEND_SOCKET, trust_env=False), trust_env=False, timeout=2) as client:
            response = client.get("http://linkguard.internal/health", headers=headers)
            return 0 if response.status_code == 200 and response.json() == {"status": "ok"} else 1
    except (OSError, ValueError, http.client.HTTPException, httpx.HTTPError):
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
