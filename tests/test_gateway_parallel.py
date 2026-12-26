"""Exercise one backend and both workers without sockets or provider credentials."""

import asyncio
import os
import secrets
import socket
import time
from collections import OrderedDict

import httpx

from app import gateway, gateway_authority, gateway_web, main, network, providers
from app.security import Settings
from gateway_fixtures import FINAL, INITIAL, install_fixtures


class Pipe:
    def __init__(self, reader):
        self.reader = reader

    def write(self, data):
        self.reader.feed_data(data)

    async def drain(self):
        await asyncio.sleep(0)

    def close(self):
        self.reader.feed_eof()


def test_four_full_analyses_share_bounded_history_capacity(tmp_path, monkeypatch):
    async def ready():
        return True

    async def trial():
        uid = os.getuid()
        receipt = secrets.token_bytes(32)
        workers = {role: gateway.Worker(role, secrets.token_bytes(32), receipt, uid, ready)
                   for role in ("navigation", "history")}
        keys = {name: {"key": w.key.hex(), "generation": w.generation} for name, w in workers.items()}
        calls, jobs, lookups = [], [], []
        install_fixtures(monkeypatch.setattr, calls)

        def resolve(host, port, *_args):
            lookups.append(host)
            time.sleep(0.05)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        async def connect(path):
            reader, reply = asyncio.StreamReader(), asyncio.StreamReader()
            jobs.append(asyncio.create_task(workers[path.name].handle(reader, Pipe(reply))))
            return reply, Pipe(reader)

        monkeypatch.setattr(network, "DNS_CACHE", OrderedDict())
        monkeypatch.setattr(network, "DNS_INFLIGHT", {})
        monkeypatch.setattr(network, "DNS_SLOTS", asyncio.Semaphore(4))
        monkeypatch.setattr(socket, "getaddrinfo", resolve)
        monkeypatch.setattr(providers, "resolve_public", network.resolve_public)
        monkeypatch.setattr(providers, "provider_key", lambda name: "fixture-vt" if name == "virustotal" else "fixture-us")
        monkeypatch.setattr(gateway, "peer_uid", lambda writer: uid)
        monkeypatch.setattr(asyncio, "open_unix_connection", connect)
        client = gateway.Client(tmp_path / "navigation", tmp_path / "history", uid, uid)
        app = main.create_app(Settings.from_env({"LINKGUARD_OFFLINE": "false"}),
                              egress_check=ready, laboratory_gateway=client)
        payload = main.AnalyzeRequest(url=INITIAL, inspect_active=True, lookup_virustotal=True, lookup_urlscan=True,
                                      lookup_rdap=True, reputation_target="final", rdap_target="final")

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8787") as http:
            async def analyze():
                ops = gateway_web.operations_for(payload, secrets.token_hex(16))
                consent = gateway_authority.authorize(ops, keys, lambda _: True, observed_terminal=True)
                body = payload.model_dump(mode="json")
                body["gateway_consent"] = consent.model_dump(mode="json")
                response = await http.post("/api/analyze", json=body)
                assert response.status_code == 200
                return response.json()

            results = await asyncio.gather(*(analyze() for _ in range(4)))
        await asyncio.gather(*jobs)
        assert len(calls) == 12, len(calls)
        assert lookups == ["terminal.example.net."]
        for result in results:
            assert result["final_url"] == FINAL
            assert [hop["status_code"] for hop in result["redirects"]] == [302, 200]
            assert result["coverage"]["rdap"]["domain"] == "example.net"
            for name in ("virustotal", "urlscan"):
                assert result["coverage"][name]["lookup"]["consulted_origin"] == FINAL
            assert result["verdict"]["level"] == "ALTO RISCO"
        assert not any(w.connections for w in workers.values())

    asyncio.run(asyncio.wait_for(trial(), 5))


def test_slow_gateway_history_preserves_other_history_with_http_200(monkeypatch):
    async def ready():
        return True

    async def trial():
        cancelled = asyncio.Event()

        class Delayed:
            async def call(self, op, mandate, **_kwargs):
                if op.operation == "vt_history":
                    try:
                        await asyncio.sleep(5)
                    finally:
                        cancelled.set()
                assert op.operation == "urlscan_history"
                return providers.state("indicators", level="high", consulted_origin=op.subject, result_obtained=True)

        monkeypatch.setattr(main, "ANALYSIS_TIMEOUT", 0.75)
        app = main.create_app(Settings.from_env({"LINKGUARD_OFFLINE": "false"}),
                              egress_check=ready, laboratory_gateway=Delayed())
        payload = main.AnalyzeRequest(url=INITIAL, lookup_virustotal=True, lookup_urlscan=True)
        ops = gateway_web.operations_for(payload, secrets.token_hex(16))
        keys = {"history": {"key": secrets.token_hex(32), "generation": secrets.token_hex(16)}}
        consent = gateway_authority.authorize(ops, keys, lambda _: True)
        body = payload.model_dump(mode="json")
        body["gateway_consent"] = consent.model_dump(mode="json")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8787") as http:
            response = await http.post("/api/analyze", json=body)
        assert response.status_code == 200, response.status_code
        assert cancelled.is_set()
        result = response.json()
        assert result["verdict"]["level"] == "ALTO RISCO"
        assert result["coverage"]["virustotal"]["lookup"]["reason"] == "deadline"
        assert result["coverage"]["urlscan"]["lookup"]["status"] == "indicators"

    asyncio.run(trial())


def test_waiting_history_cancels_before_ipc_and_returns_capacity(tmp_path, monkeypatch):
    async def trial():
        opened = []

        async def unexpected(path):
            opened.append(path)
            raise OSError("No IPC in this test")

        monkeypatch.setattr(asyncio, "open_unix_connection", unexpected)
        client = gateway.Client(tmp_path / "navigation", tmp_path / "history", os.getuid(), os.getuid())
        op = gateway.Operation(operation="vt_history", session=secrets.token_hex(16), subject=FINAL)
        token = gateway.issue(secrets.token_bytes(32), secrets.token_hex(16), op)
        for _ in range(gateway.WORKER_CAPACITY):
            await client.history_slots.acquire()
        job = asyncio.create_task(client.call(op, token))
        await asyncio.sleep(0)
        assert not job.done()
        assert not client.navigation_slots.locked()
        job.cancel()
        await asyncio.gather(job, return_exceptions=True)
        assert job.cancelled()
        for _ in range(gateway.WORKER_CAPACITY):
            client.history_slots.release()
        assert not opened
        assert not client.history_slots.locked()
        assert (await client.call(op, ""))["reason"] == "consent"
        assert not opened

    asyncio.run(trial())
