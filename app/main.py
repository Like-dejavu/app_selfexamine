"""ASGI 入口：`uvicorn app.main:app --host 127.0.0.1 --port 8000`。"""

from __future__ import annotations

from .api import create_app

app = create_app()


def main() -> None:  # pragma: no cover - 手工启动入口
    import uvicorn

    from .config import Settings

    s = Settings.from_env()
    uvicorn.run("app.main:app", host=s.host, port=s.port, reload=False)


if __name__ == "__main__":  # pragma: no cover
    main()
