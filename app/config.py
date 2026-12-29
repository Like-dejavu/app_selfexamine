"""运行时配置（环境变量，概要设计 §3）。"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .engine import RULE_VERSION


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

    @classmethod
    def from_env(cls) -> "Settings":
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
        )
