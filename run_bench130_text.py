# MIT License © 2025 Motohiro Suzuki
import asyncio
import time
from api.qsp_client_async import QSPClientAsync

async def main(rounds: int = 100) -> None:
    client = QSPClientAsync(host="127.0.0.1", port=9030)
    await client.connect()

    start = time.perf_counter()
    for i in range(rounds):
        await client.send_text(f"[Stage130 TEXT Benchmark] round={i}", stream_id=1)
    end = time.perf_counter()

    await client.close()

    total = end - start
    print(f"[ST130][BENCH] rounds={rounds} total_sec={total:.4f} avg_ms={(total/rounds)*1000:.3f}")

if __name__ == "__main__":
    asyncio.run(main())
