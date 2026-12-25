from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from rich.console import Group
from rich.markup import escape
from rich.table import Table
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import DataTable, Select, Static, TabbedContent, TabPane

from wire2mcp.export import (
    export_bundle,
    extract_secret_bindings,
    generate_curl_command,
    generate_mcp_python,
    generate_mcp_ts,
    generate_python_client,
    generate_ts_client,
)
from wire2mcp.ir import EndpointSpec, ExportConfig, SchemaNode


def _endpoint_flags(spec: EndpointSpec) -> str:
    flags: list[str] = []
    if spec.ablation.signature.is_dynamic_signature or any(
        param.kind == "dynamic_signature" for param in spec.params
    ):
        flags.append("[SIG]")
    if spec.ablation.tls.requires_browser_tls:
        flags.append("[TLS]")
    if spec.annotations.read_only_hint:
        flags.append("[RO]")
    return " ".join(flags) or "-"


def _collect_ambiguity(
    schema: SchemaNode | None, prefix: str = "", out: list[str] | None = None
) -> list[str]:
    if out is None:
        out = []
    if schema is None:
        return out
    label = prefix or "root"
    if schema.ambiguity_notes:
        wire = ""
        if schema.wire_field_number is not None:
            wire = f" (field {schema.wire_field_number}, wire_type {schema.wire_type})"
        out.append(f"{label}{wire}: {', '.join(schema.ambiguity_notes)}")
    for name, child in sorted(schema.properties.items()):
        _collect_ambiguity(child, f"{prefix}.{name}" if prefix else name, out)
    if schema.items is not None:
        _collect_ambiguity(schema.items, f"{prefix}[]" if prefix else "[]", out)
    for index, sub in enumerate(schema.union_types):
        _collect_ambiguity(sub, f"{label}|{index}", out)
    return out


def _schema_json(schema: SchemaNode | None) -> str:
    if schema is None:
        return "(none)"
    return json.dumps(schema.to_json_schema(), ensure_ascii=False, indent=2)


def _overview_markup(spec: EndpointSpec) -> str:
    ablation = spec.ablation
    diag = ablation.signature
    tls = ablation.tls
    lines = [
        f"[bold]{escape(spec.tool_name)}[/bold]",
        f"{spec.method} {escape(spec.path_template)} · protocol={spec.protocol} · base={escape(spec.base_url)}",
        escape(spec.description),
        "",
        "[bold]Ablation[/bold]",
        f"ran_live={ablation.ran_live} · probes={ablation.probe_count}/{ablation.total_candidates} · replay_verified={ablation.replay_verified}",
        f"kept ({len(ablation.kept_atoms)}): {escape(', '.join(ablation.kept_atoms) or '-')}",
        f"dropped ({len(ablation.dropped_atoms)}): {escape(', '.join(ablation.dropped_atoms) or '-')}",
        f"volatile: {escape(', '.join(ablation.volatile_response_paths) or '-')}",
        "",
        "[bold]Signature diagnosis[/bold]",
        f"dynamic={diag.is_dynamic_signature} · reason={escape(str(diag.reason or '-'))} · baseline={diag.baseline_status} · replay={diag.replay_status}",
    ]
    if diag.error_snippet:
        lines.append(f"error: {escape(diag.error_snippet)}")
    if diag.candidate_headers:
        lines.append(f"candidate headers: {escape(', '.join(diag.candidate_headers))}")
    if diag.candidate_query_params:
        lines.append(
            f"candidate query: {escape(', '.join(diag.candidate_query_params))}"
        )
    if diag.candidate_body_fields:
        lines.append(
            f"candidate body: {escape(', '.join(diag.candidate_body_fields))}"
        )
    lines.extend(
        [
            "",
            "[bold]TLS diagnosis[/bold]",
            f"requires_browser_tls={tls.requires_browser_tls} · recommended_engine={tls.recommended_engine} · reason={escape(tls.reason)}",
            f"httpx_status={tls.httpx_status} · httpx_error={escape(str(tls.httpx_error or '-'))} · curl_cffi_status={tls.curl_cffi_status}",
        ]
    )
    if ablation.notes:
        lines.append("")
        lines.append("[bold]Notes[/bold]")
        lines.extend(f"· {escape(note)}" for note in ablation.notes)
    return "\n".join(lines)


def _params_table(spec: EndpointSpec) -> Table:
    table = Table(title="Classified parameters", show_lines=False, expand=True)
    table.add_column("Name")
    table.add_column("Location")
    table.add_column("Kind")
    table.add_column("Required")
    table.add_column("Type")
    table.add_column("Examples")
    table.add_column("Note")
    for param in spec.params:
        table.add_row(
            param.name,
            param.location,
            param.kind,
            "yes" if param.required else "no",
            param.schema.kind,
            ", ".join(str(value) for value in param.example_values[:3]) or "-",
            param.note or "",
        )
    return table


class Wire2McpApp(App[None]):
    """Textual terminal instrument for inspecting and exporting discovered endpoints."""

    TITLE = "wire2mcp"
    SUB_TITLE = "traffic → clean code & MCP server"

    CSS = """
    Screen {
        layout: vertical;
    }
    #main {
        height: 1fr;
    }
    #left-pane {
        width: 45%;
        border: solid $primary;
    }
    #right-pane {
        width: 55%;
        border: solid $secondary;
    }
    #endpoint-table {
        height: 1fr;
    }
    .detail-body {
        padding: 1;
    }
    #preview-kind {
        margin: 1;
    }
    #code-body {
        padding: 1;
    }
    """

    BINDINGS = [
        Binding("q", "quit_app", "Quit"),
        Binding("e", "export", "Export"),
        Binding("1", "tab_overview", "Overview"),
        Binding("2", "tab_params", "Params"),
        Binding("3", "tab_code", "Code"),
    ]

    def __init__(
        self,
        specs: Sequence[EndpointSpec],
        source_path: Path | str,
        base_url: str | None = None,
        insecure: bool = False,
    ) -> None:
        super().__init__()
        if base_url:
            override = base_url.rstrip("/")
            self.specs: list[EndpointSpec] = [
                replace(spec, base_url=override) for spec in specs
            ]
        else:
            self.specs = list(specs)
        self.source_path = Path(source_path)
        self.base_url = base_url
        self.insecure = insecure
        self.selected_index = 0
        self.preview_kind = "python"
        self.last_export_dir: Path | None = None
        self._preview_cache: dict[tuple[int, str], str] = {}

    def compose(self) -> ComposeResult:
        with Horizontal(id="main"):
            with VerticalScroll(id="left-pane"):
                yield DataTable(id="endpoint-table", cursor_type="row", zebra_stripes=True)
            with TabbedContent(id="detail-tabs"):
                with TabPane("Overview & Ablation", id="overview"):
                    yield VerticalScroll(
                        Static("", id="overview-body", classes="detail-body")
                    )
                with TabPane("Params & Schema", id="params"):
                    yield VerticalScroll(
                        Static("", id="params-body", classes="detail-body")
                    )
                with TabPane("Code & MCP Preview", id="code"):
                    yield Select(
                        [
                            ("Python", "python"),
                            ("TypeScript", "ts"),
                            ("curl", "curl"),
                            ("MCP Python", "mcp_python"),
                            ("MCP TypeScript", "mcp_ts"),
                        ],
                        value="python",
                        allow_blank=False,
                        id="preview-kind",
                    )
                    yield VerticalScroll(
                        Static("", id="code-body", markup=False)
                    )

    def on_mount(self) -> None:
        table = self.query_one("#endpoint-table", DataTable)
        table.add_columns("Tool", "Method", "Path", "Proto", "Flags")
        for index, spec in enumerate(self.specs):
            table.add_row(
                spec.tool_name,
                spec.method,
                spec.path_template,
                spec.protocol,
                _endpoint_flags(spec),
                key=str(index),
            )
        if self.specs:
            table.move_cursor(row=0)
        self._refresh_details()

    def _current_spec(self) -> EndpointSpec | None:
        if not self.specs:
            return None
        if self.selected_index < 0 or self.selected_index >= len(self.specs):
            return None
        return self.specs[self.selected_index]

    def _preview_config(self) -> ExportConfig:
        return ExportConfig(runtime="both", http_engine="auto", verify_ssl=not self.insecure)

    def _code_preview(self, index: int, spec: EndpointSpec) -> str:
        key = (index, self.preview_kind)
        cached = self._preview_cache.get(key)
        if cached is not None:
            return cached
        config = self._preview_config()
        if self.preview_kind == "python":
            content = generate_python_client([spec], config)
        elif self.preview_kind == "ts":
            content = generate_ts_client([spec], config)
        elif self.preview_kind == "curl":
            bindings = extract_secret_bindings(self.specs)
            content = (
                generate_curl_command(spec, bindings, insecure=self.insecure) + "\n"
            )
        elif self.preview_kind == "mcp_python":
            content = generate_mcp_python([spec], config)
        else:
            content = generate_mcp_ts([spec], config)
        self._preview_cache[key] = content
        return content

    def _refresh_details(self) -> None:
        spec = self._current_spec()
        overview = self.query_one("#overview-body", Static)
        params_body = self.query_one("#params-body", Static)
        code_body = self.query_one("#code-body", Static)
        if spec is None:
            overview.update("No endpoints discovered.")
            params_body.update("")
            code_body.update("")
            return
        overview.update(_overview_markup(spec))
        project: list[Any] = [_params_table(spec)]
        ambiguity = _collect_ambiguity(spec.request_schema) + _collect_ambiguity(
            spec.response_schema
        )
        schema_text = Text()
        schema_text.append("Request schema\n", style="bold")
        schema_text.append(_schema_json(spec.request_schema) + "\n\n")
        schema_text.append("Response schema\n", style="bold")
        schema_text.append(_schema_json(spec.response_schema) + "\n\n")
        schema_text.append("Response projection: ", style="bold")
        schema_text.append(
            ", ".join(spec.response_projection) if spec.response_projection else "(none)"
        )
        schema_text.append("\n\nAmbiguity annotations\n", style="bold")
        if ambiguity:
            for item in ambiguity:
                schema_text.append(f"· {item}\n")
        else:
            schema_text.append("(none)\n")
        project.append(schema_text)
        params_body.update(Group(*project))
        code_body.update(self._code_preview(self.selected_index, spec))

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        index = event.cursor_row
        if 0 <= index < len(self.specs):
            self.selected_index = index
            self._refresh_details()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "preview-kind":
            value = event.value
            if isinstance(value, str) and value:
                self.preview_kind = value
                self._refresh_details()

    def action_quit_app(self) -> None:
        self.exit()

    def action_export(self) -> None:
        out_dir = Path("./wire2mcp-out")
        try:
            written = export_bundle(self.specs, out_dir, self._preview_config())
        except Exception as exc:
            self.notify(f"Export failed: {exc}", title="wire2mcp", severity="error")
            return
        self.last_export_dir = out_dir
        self.notify(
            f"Exported {len(written)} artifacts to {out_dir}", title="wire2mcp"
        )

    def _set_tab(self, tab_id: str) -> None:
        tabs = self.query_one("#detail-tabs", TabbedContent)
        tabs.active = tab_id

    def action_tab_overview(self) -> None:
        self._set_tab("overview")

    def action_tab_params(self) -> None:
        self._set_tab("params")

    def action_tab_code(self) -> None:
        self._set_tab("code")


__all__ = ["Wire2McpApp"]
