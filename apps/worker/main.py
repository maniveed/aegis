"""Phase 00 worker stub entrypoint sharing configuration and graceful shutdown."""

import asyncio
import contextlib
import logging
import signal
import sys

from aegis.core.config import get_settings
from aegis.core.logging import configure_logging

logger = logging.getLogger("aegis.worker")


async def run_worker() -> None:
    """Run the Phase 00 worker idle loop until termination signal."""
    settings = get_settings()
    configure_logging(level=settings.log_level, service_name="aegis-worker")
    stop_event = asyncio.Event()

    if sys.platform != "win32":
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop_event.set)
    else:
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda _signum, _frame: stop_event.set())

    logger.info("worker_startup_complete")
    try:
        await stop_event.wait()
    finally:
        logger.info("worker_shutdown_complete")


def main() -> None:
    """CLI entrypoint for the AEGIS background worker process."""
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(run_worker())


if __name__ == "__main__":
    main()
