"""运行时配置（环境变量，概要设计 §3）。"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .engine import RULE_VERSION

_PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    """读取正整数环境变量；非法或越界时回退到默认值，避免配置错误导致服务起不来。"""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return value if value >= minimum else default


def load_dotenv(path: Path | None = None) -> None:
    """把项目根目录的 .env 读入环境变量（不覆盖已存在的变量，不依赖第三方库）。

    仅作为本地运行的便利入口；生产环境仍可直接由 shell / 容器注入环境变量。
    .env 已被 .gitignore 忽略，不会入库。
    """
    env_file = path or (_PROJECT_ROOT / ".env")
    try:
        text = env_file.read_text(encoding="utf-8-sig")
    except OSError:
        return
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export "):].strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value


@dataclass
class Settings:
    data_dir: Path = Path("./data")
    model_api_key: str = ""
    model_base_url: str = "https://api.deepseek.com/v1"
    model_name: str = "deepseek-chat"
    model_timeout_s: int = 30
    attach_retention_days: int = 7
    prompt_version: str = "prompt-v1.0"
    rule_version: str = RULE_VERSION
    host: str = "127.0.0.1"
    port: int = 8000
    max_apk_mb: int = 500
    max_dex_mb: int = 64

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv()
        env = os.environ
        return cls(
            data_dir=Path(env.get("DATA_DIR", "./data")),
            model_api_key=env.get("MODEL_API_KEY", ""),
            model_base_url=env.get("MODEL_BASE_URL", "https://api.deepseek.com/v1"),
            model_name=env.get("MODEL_NAME", "deepseek-chat"),
            model_timeout_s=int(env.get("MODEL_TIMEOUT_S", "30")),
            attach_retention_days=int(env.get("ATTACH_RETENTION_DAYS", "7")),
            prompt_version=env.get("PROMPT_VERSION", "prompt-v1.0"),
            rule_version=env.get("RULE_VERSION", RULE_VERSION),
            host=env.get("HOST", "127.0.0.1"),
            port=int(env.get("PORT", "8000")),
            max_apk_mb=_env_int("MAX_APK_MB", 500),
            max_dex_mb=_env_int("MAX_DEX_MB", 64),
        )
