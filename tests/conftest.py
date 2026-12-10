"""Shared pytest configuration.

Tests are marked by the directory they live in, so a test can never land in
``tests/security/`` without carrying the ``security`` marker (and therefore never
silently drop out of ``make test-security``).
"""

from pathlib import Path

import pytest

_TESTS_ROOT = Path(__file__).parent

_DIRECTORY_MARKERS: dict[str, pytest.MarkDecorator] = {
    "unit": pytest.mark.unit,
    "integration": pytest.mark.integration,
    "security": pytest.mark.security,
    "fault_injection": pytest.mark.fault_injection,
}


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Attach the suite marker matching each test's top-level directory.

    Runs before pytest's own ``-m`` deselection so the markers are visible to it.
    """
    for item in items:
        top_level = item.path.relative_to(_TESTS_ROOT).parts[0]
        marker = _DIRECTORY_MARKERS.get(top_level)
        if marker is not None:
            item.add_marker(marker)
