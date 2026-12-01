"""Hermetic tests for Neon Studio pluggable Gemini backend drivers (API, CLI, Web Ultra).

Strictly zero live HTTP or Playwright calls to external Google endpoints.
"""
from __future__ import annotations

import asyncio
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib
import json
from pathlib import Path
import sys
import threading
import types
from typing import Any

import pytest

from neon_studio.drivers import (
    BackendUnavailableError,
    DriverResult,
    GeminiCliDriver,
    KNOWN_GEMINI_MODELS,
    OfficialGeminiApiDriver,
    PLAYWRIGHT_INSTALL_HINT,
    REASONING_THINKING_BUDGETS,
    UltraWebDriver,
    create_driver,
    detect_available_backends,
    is_playwright_installed,
    parse_cli_output,
    resolve_backend,
    resolve_model_id,
    validate_cli_model_id,
)
from neon_studio.drivers import base as drivers_base
from neon_studio.drivers import web_driver as drivers_web


# --------------------------------------------------------------------------- Helpers


class _LoopbackGeminiServer:
    """Hermetic local ThreadingHTTPServer mimicking the Gemini REST generateContent endpoint."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.status_code: int = 200
        self.response_body: dict[str, Any] | str = {
            "candidates": [
                {
                    "content": {"role": "model", "parts": [{"text": "Hello from local loopback Gemini!"}]},
                    "finishReason": "STOP",
                }
            ],
            "usageMetadata": {
                "promptTokenCount": 120,
                "candidatesTokenCount": 45,
                "cachedContentTokenCount": 30,
                "thoughtsTokenCount": 64,
            },
        }
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length > 0 else b""
                try:
                    parsed = json.loads(raw.decode("utf-8")) if raw else {}
                except Exception:
                    parsed = {"_raw": raw.decode("utf-8", errors="replace")}
                outer.requests.append(
                    {
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": parsed,
                    }
                )
                payload = (
                    outer.response_body.encode("utf-8")
                    if isinstance(outer.response_body, str)
                    else json.dumps(outer.response_body).encode("utf-8")
                )
                self.send_response(outer.status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3.0)


@pytest.fixture
def loopback_server():
    srv = _LoopbackGeminiServer()
    try:
        yield srv
    finally:
        srv.close()


def _write_fake_cli_script(tmp_path: Path, body: str) -> list[str]:
    script = tmp_path / "fake_gemini_cli.py"
    script.write_text(body, encoding="utf-8")
    return [sys.executable, str(script)]


# --------------------------------------------------------------------------- 1. Zero-Dep Import & Base Tests


def test_zero_external_deps_required_to_import_drivers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Importing neon_studio.drivers must not require google-genai or playwright."""
    monkeypatch.setitem(sys.modules, "google", None)
    monkeypatch.setitem(sys.modules, "google.genai", None)
    monkeypatch.setitem(sys.modules, "playwright", None)
    mod = importlib.import_module("neon_studio.drivers")
    importlib.reload(mod)
    assert hasattr(mod, "OfficialGeminiApiDriver")
    assert hasattr(mod, "GeminiCliDriver")
    assert hasattr(mod, "UltraWebDriver")


def test_resolve_model_id_catalog_aliases_and_sanitization() -> None:
    expected_catalog = [
        "gemini-4-neon",
        "gemini-4-hydrogen",
        "gemini-4-carbon",
        "gemini-4-argon",
        "gemini-3.8-flash",
        "gemini-3.7-flash",
        "gemini-2.5-pro",
        "gemini-2.5-flash",
        "gemini-flash-latest",
        "gemini-pro-latest",
    ]
    for model_id in expected_catalog:
        assert model_id in KNOWN_GEMINI_MODELS
        assert resolve_model_id(model_id) == model_id

    # Friendly names, prefixes, case normalization, and custom passthrough
    assert resolve_model_id("Gemini 4 Neon") == "gemini-4-neon"
    assert resolve_model_id("  4_carbon  ") == "gemini-4-carbon"
    assert resolve_model_id("models/gemini-2.5-flash") == "gemini-2.5-flash"
    assert resolve_model_id("auto") == "gemini-2.5-pro"
    assert resolve_model_id("") == "gemini-2.5-pro"
    assert resolve_model_id("gemini-exp-custom-2099") == "gemini-exp-custom-2099"

    # Reject unsafe / injection model IDs
    for bad in ("--evil-flag", "-p", "../etc/passwd", "gemini;rm -rf /", "gemini?key=abc", "a" * 81):
        with pytest.raises(ValueError):
            resolve_model_id(bad)


def test_detect_available_backends_and_resolve_backend_priority(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_secret = "UNITTEST-NEVER-LEAK-KEY-998877"

    # 1. API key wins over CLI and Playwright
    monkeypatch.setattr(drivers_base, "_safe_find_spec", lambda name: True)
    monkeypatch.setattr(drivers_base.shutil, "which", lambda cmd, path=None: "/usr/bin/gemini")
    env_with_key = {"GEMINI_API_KEY": fake_secret}
    detected = detect_available_backends(env=env_with_key)
    assert detected["api"]["available"] is True
    assert detected["api"]["api_key_env"] == "GEMINI_API_KEY"
    assert fake_secret not in json.dumps(detected)
    assert resolve_backend("auto", env=env_with_key) == "api"

    # GOOGLE_API_KEY also counts
    assert resolve_backend("auto", env={"GOOGLE_API_KEY": fake_secret}) == "api"

    # 2. No API key -> CLI wins over Playwright
    assert resolve_backend("auto", env={}) == "cli"

    # 3. No API key, no CLI -> Web wins if Playwright installed
    monkeypatch.setattr(drivers_base.shutil, "which", lambda cmd, path=None: None)
    assert resolve_backend("auto", env={}) == "web"

    # 4. Nothing installed -> falls back to "api" with explicit setup hint
    monkeypatch.setattr(drivers_base, "_safe_find_spec", lambda name: False)
    detected_none = detect_available_backends(env={})
    assert detected_none["recommended"] == "api"
    assert "GEMINI_API_KEY" in detected_none["setup_hint"]
    assert "neon-studio[web]" in detected_none["setup_hint"]
    assert resolve_backend("auto", env={}) == "api"

    # Explicit overrides & invalid backend rejection
    assert resolve_backend("cli", env={}) == "cli"
    assert resolve_backend("web", env={}) == "web"
    assert resolve_backend("api", env={}) == "api"
    with pytest.raises(ValueError):
        resolve_backend("nonexistent-backend", env={})


def test_driver_result_to_dict_worker_compatibility() -> None:
    res = DriverResult(
        response_text="ok",
        chat_url="https://gemini.google.com/app/abc12345",
        end_signal="done",
        backend="api",
        model_id="gemini-2.5-pro",
        latency_ms=123.456,
        input_tokens=100,
        output_tokens=50,
        cached_tokens=20,
        thinking_tokens=15,
        usage_source="api_exact",
        raw_usage={"promptTokenCount": 100},
    )
    d = res.to_dict()
    assert d["response_text"] == "ok"
    assert d["chat_url"] == "https://gemini.google.com/app/abc12345"
    assert d["end_signal"] == "done"
    assert d["backend"] == "api"
    assert d["model_id"] == "gemini-2.5-pro"
    assert d["latency_ms"] == 123.46
    assert d["usage"]["input_tokens"] == 100
    assert d["usage"]["output_tokens"] == 50
    assert d["usage"]["cached_tokens"] == 20
    assert d["usage"]["thinking_tokens"] == 15
    assert d["usage"]["total_tokens"] == 165
    assert d["usage"]["usage_source"] == "api_exact"


# --------------------------------------------------------------------------- 2. OfficialGeminiApiDriver Tests


def test_api_driver_rest_header_multiturn_attachments_and_usage(
    loopback_server: _LoopbackGeminiServer,
    tmp_path: Path,
) -> None:
    test_key = "TEST-API-KEY-HEADER-ONLY-123456"
    txt_file = tmp_path / "notes.py"
    txt_file.write_text("print('hello neon')\n", encoding="utf-8")
    bin_file = tmp_path / "pixel.png"
    bin_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
    bin_file.write_bytes(bin_bytes)

    driver = OfficialGeminiApiDriver(
        api_key=test_key,
        base_url=loopback_server.base_url,
        prefer_sdk=False,
        system_instruction="Be concise.",
    )
    history = [
        {"role": "user", "content": "First question"},
        {"role": "assistant", "content": "First answer"},
    ]
    res = asyncio.run(
        driver.send(
            {},
            "Second question",
            model="Gemini 4 Neon",
            reasoning="medium",
            attachments=[str(txt_file), str(bin_file)],
            history=history,
        )
    )

    assert res.response_text == "Hello from local loopback Gemini!"
    assert res.backend == "api"
    assert res.model_id == "gemini-4-neon"
    assert res.end_signal == "done"
    assert res.usage_source == "api_exact"
    assert res.input_tokens == 120
    assert res.output_tokens == 45
    assert res.cached_tokens == 30
    assert res.thinking_tokens == 64
    assert res.latency_ms >= 0.0

    # Verify HTTP request security & structure
    assert len(loopback_server.requests) == 1
    req = loopback_server.requests[0]
    assert req["path"] == "/v1beta/models/gemini-4-neon:generateContent"
    assert test_key not in req["path"]
    assert "key=" not in req["path"]
    assert req["headers"]["x-goog-api-key"] == test_key
    assert req["headers"]["content-type"] == "application/json"

    body = req["body"]
    assert body["systemInstruction"] == {"parts": [{"text": "Be concise."}]}
    assert body["generationConfig"]["thinkingConfig"]["thinkingBudget"] == REASONING_THINKING_BUDGETS["medium"]

    contents = body["contents"]
    assert len(contents) == 3
    assert contents[0] == {"role": "user", "parts": [{"text": "First question"}]}
    assert contents[1] == {"role": "model", "parts": [{"text": "First answer"}]}
    assert contents[2]["role"] == "user"
    last_parts = contents[2]["parts"]
    assert last_parts[0] == {"text": "Second question"}
    assert "[Attachment: notes.py]" in last_parts[1]["text"]
    assert "print('hello neon')" in last_parts[1]["text"]
    assert last_parts[2]["inlineData"]["mimeType"] == "image/png"
    assert base64.b64decode(last_parts[2]["inlineData"]["data"]) == bin_bytes


def test_api_driver_redacts_api_key_in_http_errors(loopback_server: _LoopbackGeminiServer) -> None:
    leaked_like_key = "AIza" + "SecretKeyEchoTest123456789012345678"
    loopback_server.status_code = 403
    loopback_server.response_body = {
        "error": {
            "code": 403,
            "message": f"Invalid x-goog-api-key: {leaked_like_key} on ?key={leaked_like_key}",
        }
    }
    driver = OfficialGeminiApiDriver(
        api_key=leaked_like_key,
        base_url=loopback_server.base_url,
        prefer_sdk=False,
    )
    with pytest.raises(RuntimeError) as exc_info:
        asyncio.run(driver.send({}, "hi", model="gemini-2.5-flash"))

    msg = str(exc_info.value)
    assert "403" in msg
    assert leaked_like_key not in msg
    assert "[REDACTED_API_KEY]" in msg
    assert leaked_like_key not in json.dumps(driver.health_check())


def test_api_driver_https_enforcement_and_attachment_size_cap(tmp_path: Path) -> None:
    # Remote non-HTTPS base_url must be rejected
    with pytest.raises(ValueError):
        OfficialGeminiApiDriver(api_key="k", base_url="http://generativelanguage.googleapis.com")
    with pytest.raises(ValueError):
        OfficialGeminiApiDriver(api_key="k", base_url="http://127.0.0.1.evil.example")
    with pytest.raises(ValueError):
        OfficialGeminiApiDriver(api_key="k", base_url="https://example.com?key=abc")

    # Missing API key raises BackendUnavailableError
    driver_no_key = OfficialGeminiApiDriver(api_key="", base_url="http://127.0.0.1:9")
    # Ensure env doesn't accidentally supply a key during test
    old_g = drivers_base.os.environ.pop("GEMINI_API_KEY", None)
    old_o = drivers_base.os.environ.pop("GOOGLE_API_KEY", None)
    try:
        with pytest.raises(BackendUnavailableError):
            asyncio.run(driver_no_key.send({}, "hello", model="gemini-2.5-flash"))
    finally:
        if old_g is not None:
            drivers_base.os.environ["GEMINI_API_KEY"] = old_g
        if old_o is not None:
            drivers_base.os.environ["GOOGLE_API_KEY"] = old_o

    # Oversized attachment (>4MB) rejected
    big_file = tmp_path / "too_big.bin"
    big_file.write_bytes(b"x" * (4 * 1024 * 1024 + 10))
    driver = OfficialGeminiApiDriver(api_key="test-key", base_url="http://127.0.0.1:9")
    with pytest.raises(ValueError, match="limit"):
        asyncio.run(driver.send({}, "check file", model="gemini-2.5-flash", attachments=[str(big_file)]))


def test_api_driver_optional_sdk_path_with_in_memory_stub(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    class _FakeUsage:
        prompt_token_count = 77
        candidates_token_count = 33
        cached_content_token_count = 11
        thoughts_token_count = 22

    class _FakeResp:
        text = "SDK reply OK"
        usage_metadata = _FakeUsage()
        candidates = [types.SimpleNamespace(finish_reason="STOP")]

    class _FakeModels:
        def generate_content(self, **kwargs: Any) -> _FakeResp:
            captured["kwargs"] = kwargs
            return _FakeResp()

    class _FakeClient:
        def __init__(self, *, api_key: str) -> None:
            captured["api_key"] = api_key
            self.models = _FakeModels()

    fake_google = types.ModuleType("google")
    fake_genai = types.ModuleType("google.genai")
    fake_genai.Client = _FakeClient  # type: ignore[attr-defined]
    fake_google.genai = fake_genai  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "google", fake_google)
    monkeypatch.setitem(sys.modules, "google.genai", fake_genai)
    monkeypatch.setattr("neon_studio.drivers.api_driver._safe_find_spec", lambda name: name == "google.genai")

    driver = OfficialGeminiApiDriver(api_key="TEST-SDK-KEY-XYZ", prefer_sdk=True)
    res = asyncio.run(driver.send({}, "Hello SDK", model="gemini-2.5-pro", reasoning="low"))
    assert res.response_text == "SDK reply OK"
    assert res.usage_source == "api_exact"
    assert res.input_tokens == 77
    assert res.output_tokens == 33
    assert res.cached_tokens == 11
    assert res.thinking_tokens == 22
    assert captured["api_key"] == "TEST-SDK-KEY-XYZ"
    assert captured["kwargs"]["model"] == "gemini-2.5-pro"
    assert captured["kwargs"]["config"]["thinking_config"]["thinking_budget"] == REASONING_THINKING_BUDGETS["low"]


# --------------------------------------------------------------------------- 3. GeminiCliDriver Tests


def test_cli_driver_json_output_stdin_and_shell_false(tmp_path: Path) -> None:
    fake_cli = _write_fake_cli_script(
        tmp_path,
        """
import json, sys
stdin_data = sys.stdin.read()
payload = {
    "response": f"ECHO_STDIN:{stdin_data}|ARGV:{' '.join(sys.argv[1:])}",
    "stats": {
        "models": {
            "gemini-2.5-pro": {
                "tokens": {"prompt": 210, "candidates": 88, "cached": 15, "thoughts": 40}
            }
        }
    }
}
print(json.dumps(payload))
""",
    )
    driver = GeminiCliDriver(binary=fake_cli, timeout_s=15.0)
    # Prompt contains shell metacharacters that MUST be delivered literally via stdin (shell=False).
    tricky_prompt = "check $(echo PWNED) && `whoami` | 'quoted' \"double\"\nline2"
    res = asyncio.run(driver.send({}, tricky_prompt, model="gemini-2.5-pro"))

    assert res.backend == "cli"
    assert res.model_id == "gemini-2.5-pro"
    assert res.end_signal == "done"
    assert f"ECHO_STDIN:{tricky_prompt}" in res.response_text
    assert "--model gemini-2.5-pro --output-format json -p" in res.response_text
    assert res.usage_source == "cli_exact"
    assert res.input_tokens == 210
    assert res.output_tokens == 88
    assert res.cached_tokens == 15
    assert res.thinking_tokens == 40


def test_cli_driver_plain_text_fallback_and_output_parser(tmp_path: Path) -> None:
    fake_cli = _write_fake_cli_script(
        tmp_path,
        """
import sys
_ = sys.stdin.read()
print("\\x1b[32mPlain text answer from CLI\\x1b[0m")
""",
    )
    driver = GeminiCliDriver(binary=fake_cli, timeout_s=15.0)
    res = asyncio.run(driver.send({}, "hello", model="gemini-2.5-flash"))
    assert res.response_text == "Plain text answer from CLI"
    assert res.usage_source == "estimated"
    assert res.input_tokens == 0

    # Also verify usageMetadata JSON schema parsing
    text, inp, out, cached, think, src, _raw = parse_cli_output(
        'Starting session...\n{"text":"hi","usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":5,"cachedContentTokenCount":2,"thoughtsTokenCount":3}}'
    )
    assert (text, inp, out, cached, think, src) == ("hi", 10, 5, 2, 3, "cli_exact")


def test_cli_driver_rejects_model_flag_injection(tmp_path: Path) -> None:
    fake_cli = _write_fake_cli_script(tmp_path, "print('should never execute')\n")
    driver = GeminiCliDriver(binary=fake_cli, timeout_s=10.0)

    for bad_model in (
        "--sandbox=false",
        "-e",
        "gemini-2.5-pro; echo pwned",
        "gemini-2.5-pro | cat",
        "gemini-2.5-pro\n--evil",
        "../evil",
        "gemini $(id)",
    ):
        with pytest.raises(ValueError):
            validate_cli_model_id(bad_model)
        with pytest.raises(ValueError):
            asyncio.run(driver.send({}, "hi", model=bad_model))


def test_cli_driver_timeout_and_nonzero_exit_and_missing_binary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    slow_cli = _write_fake_cli_script(
        tmp_path,
        """
import time
time.sleep(5)
""",
    )
    driver_slow = GeminiCliDriver(binary=slow_cli, timeout_s=0.35)
    with pytest.raises(TimeoutError, match="timed out"):
        asyncio.run(driver_slow.send({}, "wait", model="gemini-2.5-flash"))

    err_cli = _write_fake_cli_script(
        tmp_path,
        """
import sys
sys.stderr.write("fatal cli error\\n")
sys.exit(2)
""",
    )
    driver_err = GeminiCliDriver(binary=err_cli, timeout_s=10.0)
    with pytest.raises(RuntimeError, match="exited with code 2"):
        asyncio.run(driver_err.send({}, "boom", model="gemini-2.5-flash"))

    monkeypatch.setattr("neon_studio.drivers.cli_driver.shutil.which", lambda cmd: None)
    driver_missing = GeminiCliDriver(binary=None)
    assert driver_missing.health_check()["available"] is False
    with pytest.raises(BackendUnavailableError):
        asyncio.run(driver_missing.send({}, "hi", model="gemini-2.5-flash"))


# --------------------------------------------------------------------------- 4. UltraWebDriver Tests


def test_web_driver_missing_playwright_error_and_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    # Missing playwright raises explicit BackendUnavailableError with pip install hint
    monkeypatch.setattr(drivers_web, "_safe_find_spec", lambda name: False)
    assert is_playwright_installed() is False

    async def _fake_web_send(
        session: dict[str, Any],
        prompt: str,
        model: str,
        reasoning: str,
        web_tool: str,
        attachments: list[str] | None = None,
    ) -> dict[str, Any]:
        return {
            "response_text": f"web:{model}:{prompt}",
            "chat_url": "https://gemini.google.com/app/testchat99",
            "end_signal": "idle-stable",
        }

    driver = UltraWebDriver(web_send_fn=_fake_web_send)
    hc = driver.health_check()
    assert hc["available"] is False
    assert hc["playwright_installed"] is False
    assert PLAYWRIGHT_INSTALL_HINT in hc["setup_hint"]

    with pytest.raises(BackendUnavailableError, match=r"pip install 'neon-studio\[web\]'"):
        asyncio.run(driver.send({}, "hello web", model="gemini-4-neon"))

    # When playwright is installed, adapter wraps web_send_fn cleanly
    monkeypatch.setattr(drivers_web, "_safe_find_spec", lambda name: True)
    assert is_playwright_installed() is True
    assert driver.health_check()["available"] is True

    res = asyncio.run(
        driver.send(
            {"chat_url": ""},
            "hello web",
            model="gemini-4-neon",
            reasoning="high",
            web_tool="none",
        )
    )
    assert res.backend == "web"
    assert res.response_text == "web:gemini-4-neon:hello web"
    assert res.chat_url == "https://gemini.google.com/app/testchat99"
    assert res.end_signal == "idle-stable"
    assert res.model_id == "gemini-4-neon"


def test_create_driver_factory() -> None:
    assert isinstance(create_driver("api", api_key="test"), OfficialGeminiApiDriver)
    assert isinstance(create_driver("cli"), GeminiCliDriver)
    assert isinstance(create_driver("web"), UltraWebDriver)
