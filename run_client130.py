# MIT License © 2025 Motohiro Suzuki
import asyncio
from api.qsp_client_async import QSPClientAsync

async def main() -> None:
    client = QSPClientAsync(host="127.0.0.1", port=9030)
    await client.connect()

    # Send several messages; re-key will trigger automatically every 5 sends.
    for i in range(12):
        await client.send_text(f"Hello Stage130 message #{i}", stream_id=1)

    await client.close()

if __name__ == "__main__":
    asyncio.run(main())
