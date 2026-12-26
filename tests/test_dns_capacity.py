"""Deterministic check of resolver capacity after four simultaneous cancellations."""

import asyncio
from collections import OrderedDict
from unittest.mock import patch

from app import network


def test_resolver_releases_four_cancelled_waiters_only_when_lookups_finish():
    async def trial():
        loop = asyncio.get_running_loop()
        pending = []

        def resolve(_pool, func, *_args):
            assert func is network.socket.getaddrinfo
            pending.append(loop.create_future())
            return pending[-1]

        with (patch.object(network, "DNS_INFLIGHT", {}),
              patch.object(network, "DNS_CACHE", OrderedDict()),
              patch.object(network, "DNS_SLOTS", asyncio.Semaphore(4)),
              patch.object(loop, "run_in_executor", resolve)):
            jobs = [asyncio.create_task(network.resolve_addresses(f"site{i}.example.org", 443)) for i in range(4)]
            await asyncio.sleep(0)
            assert len(pending) == 4
            for job in jobs:
                job.cancel()
            await asyncio.gather(*jobs, return_exceptions=True)
            assert all(job.cancelled() for job in jobs)
            assert all(not task.cancelled() for task in pending)
            assert network.DNS_SLOTS.locked()
            for task in pending:
                task.set_result([])
            await asyncio.sleep(0)
            assert not network.DNS_INFLIGHT
            again = [asyncio.create_task(network.resolve_addresses(f"new{i}.example.org", 443)) for i in range(4)]
            await asyncio.sleep(0)
            assert len(pending) == 8
            for task in pending[4:]:
                task.set_result([(None, None, None, None, ("192.0.2.1", 443))])
            assert await asyncio.gather(*again) == [["192.0.2.1"]] * 4

    asyncio.run(trial())
