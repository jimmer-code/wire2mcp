from __future__ import annotations

import importlib.util
import stat
from pathlib import Path
from types import ModuleType

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "wire2mcp_captcha_bridge.py"


def _load_bridge() -> ModuleType:
    spec = importlib.util.spec_from_file_location("wire2mcp_captcha_bridge", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_bridge_env_file_update_preserves_unrelated_and_quotes_values(tmp_path: Path) -> None:
    bridge = _load_bridge()
    env_file = tmp_path / ".env.local"
    env_file.write_text(
        "# comment\n"
        "WIRE2MCP_HQEW_UEN=old-cookie\n"
        "OTHER_VAR=keep-me\n"
        "WIRE2MCP_RANDOM_STR=old-random\n",
        encoding="utf-8",
    )

    bridge.write_env_file(
        env_file,
        {
            "WIRE2MCP_HQEW_UEN": "abc=@16",
            "WIRE2MCP_RANDOM_STR": "value with space",
            "WIRE2MCP_NEW": "simple-value",
        },
    )

    content = env_file.read_text(encoding="utf-8")
    assert "# comment" in content
    assert "OTHER_VAR=keep-me" in content
    assert "WIRE2MCP_HQEW_UEN=abc=@16" in content
    assert "WIRE2MCP_RANDOM_STR='value with space'" in content
    assert "WIRE2MCP_NEW=simple-value" in content
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600


def test_bridge_env_value_quoting_is_injection_safe() -> None:
    bridge = _load_bridge()
    assert bridge._format_env_value("abc@16") == "abc@16"
    assert bridge._format_env_value("a b") == "'a b'"
    assert bridge._format_env_value("a'b") == "'a'\"'\"'b'"
