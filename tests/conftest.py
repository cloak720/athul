import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from config import reload_config  # noqa: E402  (also loads .env if present)

# Unit tests must work without a .env file.
os.environ.setdefault("APP_ENV", "development")
os.environ.setdefault("DB_USER", "unit_test_user")


@pytest.fixture(autouse=True)
def _fresh_config():
    reload_config()
    yield
    reload_config()


def pytest_configure(config):
    config.addinivalue_line("markers", "integration: needs a real MySQL server (see README)")
