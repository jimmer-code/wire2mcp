"""Build the same scanned file set for Studio previews and ZIP downloads."""

from __future__ import annotations

import io
import json
import re
import tempfile
from dataclasses import replace
from pathlib import Path
from typing import Any
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from wire2mcp.export import (
    SecretLeakError,
    assert_no_leaks,
    build_mcp_bundle,
    export_bundle,
    export_spec_bundle,
    extract_secret_bindings,
)
from wire2mcp.ir import EndpointSpec, ExportConfig
from wire2mcp.license import FREE_BUNDLE_MAX_ENDPOINTS, FREE_SPEC_PREVIEW_ENDPOINTS, current_license
from wire2mcp.studio.analysis import has_embedded_secret


def _selection(specs: tuple[EndpointSpec, ...], options: dict[str, Any]) -> list[EndpointSpec]:
    by_id = {spec.endpoint_id: spec for spec in specs}
    ids = options.get("ids")
    if (
        not isinstance(ids, list)
        or not ids
        or any(not isinstance(key, str) or key not in by_id for key in ids)
        or len(set(ids)) != len(ids)
    ):
        raise ValueError("Choose distinct endpoints from the current capture.")

    names = options.get("names", {})
    prefix = options.get("prefix", "")
    if not isinstance(names, dict) or not isinstance(prefix, str):
        raise ValueError("Invalid tool names or prefix.")
    selected = []
    used = set()
    for key in ids:
        spec = by_id[key]
        if has_embedded_secret(spec.path_template):
            raise SecretLeakError("Credential in a literal path segment.")
        name = names.get(key, spec.tool_name)
        if (
            not isinstance(name, str)
            or not name
            or not re.fullmatch(r"[\w.-]{1,128}", prefix + name, re.ASCII)
        ):
            raise ValueError(
                "Use 1–128 letters, digits, underscores, dots or hyphens including the prefix."
            )
        if name in used:
            raise ValueError("Each tool needs a unique name.")
        used.add(name)
        selected.append(replace(spec, tool_name=name))
    return selected


def build_files(
    specs: tuple[EndpointSpec, ...], options: dict[str, Any]
) -> tuple[dict[str, str], bool]:
    selected = _selection(specs, options)
    lang = options.get("lang", "python")
    full_spec = options.get("full_spec", False)
    if lang not in ("python", "ts") or not isinstance(full_spec, bool):
        raise ValueError("Invalid export options.")
    pro = current_license() is not None
    if not pro and (len(selected) > FREE_BUNDLE_MAX_ENDPOINTS or full_spec):
        raise PermissionError(
            "Activate Pro offline with wire2mcp auth activate to export this selection."
        )

    config = ExportConfig(tool_prefix=options.get("prefix", ""), runtime="both")
    with tempfile.TemporaryDirectory(prefix="wire2mcp-export-") as folder:
        root = Path(folder)
        export_bundle(selected, root, config)
        export_spec_bundle(
            selected if full_spec else selected[:FREE_SPEC_PREVIEW_ENDPOINTS],
            root / "spec",
            config,
            spec_format="both",
            preview_note=None if full_spec else "Single-endpoint preview",
        )
        build_mcp_bundle(selected, root / "bundle", lang=lang, config=config, is_pro=pro)
        files = {
            path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
            for path in sorted(root.rglob("*"))
            if path.is_file()
        }

    if pro:
        # The CLI writes absolute paths. An archive must run from its extracted bundle directory.
        config_path = "bundle/mcp-config.json"
        manifest = json.loads(files[config_path])
        for server in manifest["mcpServers"].values():
            server["args"][-1] = Path(server["args"][-1]).name
        files[config_path] = json.dumps(manifest, indent=2) + "\n"
    assert_no_leaks(files, extract_secret_bindings(selected))
    return files, pro


def zip_bytes(files: dict[str, str]) -> bytes:
    output = io.BytesIO()
    with ZipFile(output, "w") as archive:
        for name, content in files.items():
            entry = ZipInfo(name)
            executable = name.endswith(("commands.sh", "mcp_server.py", "mcp_server.ts"))
            entry.external_attr = (0o100755 if executable else 0o100644) << 16
            archive.writestr(entry, content, compress_type=ZIP_DEFLATED)
    return output.getvalue()
