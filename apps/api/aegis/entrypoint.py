"""Production ASGI entrypoint configured from centralized Settings without shell wrappers."""

import uvicorn

from aegis.core.config import get_settings


def main() -> None:
    """Start the AEGIS FastAPI ASGI server using uvloop/httptools when available."""
    settings = get_settings()
    uvicorn.run(
        "aegis.main:create_app",
        factory=True,
        host=settings.api_host,
        port=settings.api_port,
        workers=settings.web_concurrency,
        loop="auto",
        http="auto",
        backlog=2048,
    )


if __name__ == "__main__":
    main()
