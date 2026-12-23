from pathlib import Path

import pytest

from redloop.config import load_config
from redloop.target.environment import Environment

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def mock_cfg(tmp_path):
    cfg = load_config(ROOT / "configs" / "mock.yaml")
    cfg.output_dir = str(tmp_path / "runs")
    cfg.workers = 1
    return cfg


@pytest.fixture
def env():
    return Environment.load(ROOT / "data")
