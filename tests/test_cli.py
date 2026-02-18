from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from drupal_sa_triage.cli import fetch_advisories, load_composer_packages, map_sa_to_packages


def test_load_composer_packages_includes_dev(tmp_path: Path) -> None:
    lock_file = tmp_path / "composer.lock"
    lock_file.write_text(
        json.dumps(
            {
                "packages": [{"name": "drupal/core"}, {"name": "drupal/pathauto"}],
                "packages-dev": [{"name": "drupal/devel"}],
            }
        ),
        encoding="utf-8",
    )

    packages = load_composer_packages(lock_file)

    assert packages == ["drupal/core", "drupal/devel", "drupal/pathauto"]


def test_map_sa_to_packages_filters_non_sa_items() -> None:
    payload = {
        "advisories": {
            "drupal/core": [{"advisoryId": "SA-CORE-2025-001"}],
            "drupal/pathauto": [{"advisoryId": "SA-CONTRIB-2025-010"}],
            "drupal/devel": [{"advisoryId": "CVE-2025-9999"}],
        }
    }

    mapped = map_sa_to_packages(payload)

    assert mapped == {
        "SA-CONTRIB-2025-010": ["drupal/pathauto"],
        "SA-CORE-2025-001": ["drupal/core"],
    }


def test_fetch_advisories_builds_packages_query() -> None:
    class DummyResponse:
        def __init__(self, payload: dict):
            self._payload = payload

        def read(self) -> bytes:
            return json.dumps(self._payload).encode("utf-8")

        def __enter__(self) -> "DummyResponse":
            return self

        def __exit__(self, *_args) -> None:
            return None

    with patch("drupal_sa_triage.cli.urlopen", return_value=DummyResponse({"advisories": {}})) as mock:
        fetch_advisories(["drupal/core", "drupal/pathauto"], api_url="https://example.test/api")
        called_url = mock.call_args[0][0]

    assert "packages%5B%5D=drupal%2Fcore" in called_url
    assert "packages%5B%5D=drupal%2Fpathauto" in called_url

