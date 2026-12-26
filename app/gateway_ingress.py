"""Pass HTTPS through to the authority without sharing its private key."""

import asyncio
import signal


async def serve():
    slots = asyncio.Semaphore(16)
    stop = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)

    async def relay(source, target):
        while data := await source.read(16384):
            target.write(data)
            await target.drain()

    async def handle(reader, writer):
        upstream = None
        tasks = ()
        try:
            if slots.locked():
                return
            async with slots, asyncio.timeout(20):
                peer, upstream = await asyncio.open_unix_connection("/run/linkguard-consent/web.sock")
                tasks = (asyncio.create_task(relay(reader, upstream)), asyncio.create_task(relay(peer, writer)))
                await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        except (OSError, TimeoutError):
            pass
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            writer.close()
            if upstream is not None:
                upstream.close()

    async with await asyncio.start_server(handle, "0.0.0.0", 8443, backlog=24):
        await stop.wait()


if __name__ == "__main__":
    asyncio.run(serve())
