from __future__ import annotations

import uuid
from pathlib import Path

import pytest

WORK_ROOT = Path(__file__).resolve().parent.parent / ".testwork"


@pytest.fixture()
def workdir() -> Path:
    """测试用临时目录（放在仓库 .testwork 下，避免系统临时目录的权限问题）。"""
    d = WORK_ROOT / uuid.uuid4().hex[:12]
    d.mkdir(parents=True, exist_ok=True)
    return d
