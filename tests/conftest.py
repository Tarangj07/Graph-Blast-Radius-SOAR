"""Shared test configuration and fixtures."""

def pytest_addoption(parser):
    parser.addoption(
        "--live",
        action="store_true",
        default=False,
        help="Run integration tests against a live Neo4j instance",
    )


def pytest_configure(config):
    config.addinivalue_line("markers", "live: mark test as requiring live Neo4j")
    config.addinivalue_line("markers", "perf: mark test as performance benchmark")
