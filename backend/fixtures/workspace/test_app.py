"""Functional and security regression checks for the synthetic demo workspace.

The checks do not use the network or any third-party package. Usage:
``python -I test_app.py [dependency|tls|all]``.
"""
import ast
import pathlib
import sys
import types

APP = pathlib.Path(__file__).with_name("app.py")
SCOPE = sys.argv[1] if len(sys.argv) > 1 else "all"


class FakeResponse:
    status_code = 200

    def raise_for_status(self):
        return None


def _load_app(captured):
    """Execute app.py with an in-memory stub for the requests package."""

    def fake_get(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return FakeResponse()

    sys.modules["requests"] = types.SimpleNamespace(get=fake_get)
    namespace = {}
    exec(compile(APP.read_text(encoding="utf-8"), str(APP), "exec"), namespace)
    return namespace


def test_service_entrypoint_exists():
    tree = ast.parse(APP.read_text(encoding="utf-8"))
    functions = {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    assert "fetch_status" in functions, "fetch_status entrypoint is missing"


def test_fetch_status_returns_expected_payload():
    captured = {}
    namespace = _load_app(captured)
    result = namespace["fetch_status"]("https://example.invalid")
    assert result == {"service": "payments-api", "upstream_status": 200}
    return captured


def test_tls_verification_is_enabled():
    source = APP.read_text(encoding="utf-8")
    assert "verify=False" not in source, "TLS certificate verification is still disabled"
    captured = test_fetch_status_returns_expected_payload()
    assert captured.get("verify", True) is True, "requests.get must verify TLS certificates"


if __name__ == "__main__":
    ran = []
    test_service_entrypoint_exists()
    ran.append("PASS test_service_entrypoint_exists")
    test_fetch_status_returns_expected_payload()
    ran.append("PASS test_fetch_status_returns_expected_payload")
    if SCOPE in ("tls", "all"):
        test_tls_verification_is_enabled()
        ran.append("PASS test_tls_verification_is_enabled")
    for line in ran:
        print(line)
