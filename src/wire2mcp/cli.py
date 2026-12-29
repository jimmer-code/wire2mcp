from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from wire2mcp.analysis import analyze_flows
from wire2mcp.doctor import doctor
from wire2mcp.export import (
    build_mcp_bundle,
    export_bundle,
    export_spec_bundle,
    load_endpoints_from_input,
)
from wire2mcp.ingest import (
    CaptureConfig,
    get_ca_cert_info,
    load_flows,
    start_capture_subprocess,
)
from wire2mcp.ir import EndpointSpec, ExportConfig
from wire2mcp.license import (
    FREE_BUNDLE_MAX_ENDPOINTS,
    FREE_SPEC_PREVIEW_ENDPOINTS,
    PRO_FEATURES,
    STORE_URL,
    TOKEN_PREFIX,
    LicenseError,
    current_license,
    exchange_license_code,
    license_file_path,
    remove_license_file,
    resolve_license,
    save_license_token,
    upgrade_message,
)
from wire2mcp.verify import VerifyReport, report_to_dict, verify_exported_bundle


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wire2mcp",
        description="Local traffic capture to clean code and secure MCP server instrument.",
        epilog="For Copy as cURL, use a .curl capture file or - to read stdin.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect_parser = subparsers.add_parser(
        "inspect", help="Inspect captured traffic and list discovered endpoints"
    )
    inspect_parser.add_argument("capture_file", type=Path)
    inspect_parser.add_argument("--json", action="store_true", dest="json_output")

    ablate_parser = subparsers.add_parser(
        "ablate", help="Run empirical header/cookie/query ablation per endpoint"
    )
    ablate_parser.add_argument("capture_file", type=Path)
    ablate_parser.add_argument("--base-url", default=None)
    ablate_parser.add_argument("--insecure", action="store_true")
    ablate_parser.add_argument("--no-live", action="store_true")
    ablate_parser.add_argument("--allow-mutations", action="store_true")
    ablate_parser.add_argument("--json", action="store_true", dest="json_output")

    export_parser = subparsers.add_parser(
        "export", help="Analyze a capture and export Python/TypeScript/curl/MCP artifacts"
    )
    export_parser.add_argument("capture_file", type=Path)
    export_parser.add_argument("-o", "--out", type=Path, required=True)
    export_parser.add_argument(
        "--runtime", choices=("python", "ts", "both"), default="both"
    )
    export_parser.add_argument(
        "--engine", choices=("auto", "httpx", "curl_cffi"), default="auto"
    )
    export_parser.add_argument("--base-url", default=None)
    export_parser.add_argument("--insecure", action="store_true")
    export_parser.add_argument("--no-live", action="store_true")
    export_parser.add_argument("--allow-mutations", action="store_true")
    export_parser.add_argument("--fields", action="append", default=[])
    export_parser.add_argument("--prefix", default="")
    export_parser.add_argument("--verify", action="store_true")

    doctor_parser = subparsers.add_parser(
        "doctor", help="Check a trusted export offline, starting its MCP servers over stdio"
    )
    doctor_parser.add_argument("exported_dir", type=Path)
    doctor_parser.add_argument("--json", action="store_true", dest="json_output")

    verify_parser = subparsers.add_parser(
        "verify", help="Verify an exported bundle against a live target"
    )
    verify_parser.add_argument("capture_file", type=Path)
    verify_parser.add_argument("out_dir", type=Path)
    verify_parser.add_argument("--base-url", default=None)
    verify_parser.add_argument("--insecure", action="store_true")
    verify_parser.add_argument("--no-live", action="store_true")
    verify_parser.add_argument("--allow-mutations", action="store_true")
    verify_parser.add_argument("--json", action="store_true", dest="json_output")

    capture_parser = subparsers.add_parser(
        "capture", help="Start a local mitmproxy capture session or print CA info"
    )
    capture_parser.add_argument("--host", default="127.0.0.1")
    capture_parser.add_argument("--port", type=int, default=8080)
    capture_parser.add_argument("--out", type=Path, default=Path("capture.jsonl"))
    capture_parser.add_argument("--mitm", type=Path, default=None)
    capture_parser.add_argument("--insecure", action="store_true")
    capture_parser.add_argument("--cert-info", action="store_true")
    capture_parser.add_argument("--json", action="store_true", dest="json_output")

    tui_parser = subparsers.add_parser("tui", help="Open the Textual terminal instrument")
    tui_parser.add_argument("capture_file", type=Path)
    tui_parser.add_argument("--base-url", default=None)
    tui_parser.add_argument("--insecure", action="store_true")
    tui_parser.add_argument("--no-live", action="store_true")
    tui_parser.add_argument("--allow-mutations", action="store_true")

    studio_parser = subparsers.add_parser("studio", help="Open the local browser workbench")
    studio_parser.add_argument("capture_file", type=Path, nargs="?")
    studio_parser.add_argument("--host", default="127.0.0.1", help="Loopback address")
    studio_parser.add_argument("--port", type=int, default=0, help="Listen port (0 picks a free port)")
    studio_parser.add_argument("--no-open", action="store_true", help="Print the URL without opening a browser")
    studio_parser.add_argument("--no-live", action="store_true", help="Disable live replay")
    studio_parser.add_argument("--base-url", help="HTTP(S) origin for user-initiated live replay")
    studio_parser.add_argument("--allow-mutations", action="store_true", help="Allow live replay of writes")

    export_spec_parser = subparsers.add_parser(
        "export-spec",
        help="Generate OpenAPI 3.1, Postman v2.1, and pytest contract tests (Pro)",
    )
    export_spec_parser.add_argument("capture_file", type=Path)
    export_spec_parser.add_argument("-o", "--out", type=Path, required=True)
    export_spec_parser.add_argument(
        "--format", choices=("json", "yaml", "both"), default="json", dest="spec_format"
    )
    export_spec_parser.add_argument("--title", default=None)
    export_spec_parser.add_argument("--base-url", default=None)
    export_spec_parser.add_argument("--insecure", action="store_true")
    export_spec_parser.add_argument("--no-live", action="store_true")
    export_spec_parser.add_argument("--allow-mutations", action="store_true")
    export_spec_parser.add_argument("--prefix", default="")
    export_spec_parser.add_argument(
        "--preview",
        action="store_true",
        help="Export a 1-endpoint Community preview without a Pro license",
    )

    bundle_parser = subparsers.add_parser(
        "bundle",
        help="Build a turnkey multi-endpoint MCP server project directory (Pro for 3+ endpoints)",
    )
    bundle_parser.add_argument("capture_file", type=Path)
    bundle_parser.add_argument("-o", "--out", type=Path, required=True)
    bundle_parser.add_argument("--lang", choices=("python", "ts"), default="python")
    bundle_parser.add_argument("--name", default=None)
    bundle_parser.add_argument(
        "--engine", choices=("auto", "httpx", "curl_cffi"), default="auto"
    )
    bundle_parser.add_argument("--base-url", default=None)
    bundle_parser.add_argument("--insecure", action="store_true")
    bundle_parser.add_argument("--no-live", action="store_true")
    bundle_parser.add_argument("--allow-mutations", action="store_true")
    bundle_parser.add_argument("--fields", action="append", default=[])
    bundle_parser.add_argument("--prefix", default="")

    auth_parser = subparsers.add_parser(
        "auth", help="Manage offline Ed25519 wire2mcp Pro license keys"
    )
    auth_sub = auth_parser.add_subparsers(dest="auth_command", required=True)
    auth_status = auth_sub.add_parser("status", help="Show license edition and Pro features")
    auth_status.add_argument("--json", action="store_true", dest="json_output")

    auth_activate = auth_sub.add_parser(
        "activate", help="Verify an offline w2m_pro_ token or exchange a W2M- code"
    )
    auth_activate.add_argument("token_or_key")
    auth_activate.add_argument("--api-url", default=None)

    auth_sub.add_parser("deactivate", help="Remove the locally stored license file")

    return parser


def _analyze(capture_file: Path, args: argparse.Namespace) -> tuple[list[Any], list[EndpointSpec]]:
    flows = load_flows(capture_file)
    force_offline = getattr(args, "command", "") == "inspect"
    specs = analyze_flows(
        flows,
        live_ablate=False if force_offline else not bool(getattr(args, "no_live", False)),
        allow_mutations=False
        if force_offline
        else bool(getattr(args, "allow_mutations", False)),
        base_url_override=getattr(args, "base_url", None),
        verify_ssl=not bool(getattr(args, "insecure", False)),
    )
    return flows, specs


def _flags_for_spec(spec: EndpointSpec) -> list[str]:
    flags: list[str] = []
    if spec.ablation.signature.is_dynamic_signature or any(
        param.kind == "dynamic_signature" for param in spec.params
    ):
        flags.append("[SIG]")
    if spec.ablation.tls.requires_browser_tls:
        flags.append("[TLS]")
    if spec.annotations.read_only_hint:
        flags.append("[RO]")
    return flags


def _endpoint_summary(spec: EndpointSpec) -> dict[str, Any]:
    return {
        "tool_name": spec.tool_name,
        "method": spec.method,
        "path": spec.path_template,
        "protocol": spec.protocol,
        "base_url": spec.base_url,
        "flags": _flags_for_spec(spec),
        "params": [
            {
                "name": param.name,
                "location": param.location,
                "kind": param.kind,
                "required": param.required,
            }
            for param in spec.params
        ],
    }


def _ablation_summary(spec: EndpointSpec) -> dict[str, Any]:
    ablation = spec.ablation
    return {
        "tool_name": spec.tool_name,
        "method": spec.method,
        "path": spec.path_template,
        "protocol": spec.protocol,
        "ran_live": ablation.ran_live,
        "total_candidates": ablation.total_candidates,
        "kept_atoms": list(ablation.kept_atoms),
        "dropped_atoms": list(ablation.dropped_atoms),
        "probe_count": ablation.probe_count,
        "volatile_response_paths": list(ablation.volatile_response_paths),
        "replay_verified": ablation.replay_verified,
        "signature": {
            "is_dynamic_signature": ablation.signature.is_dynamic_signature,
            "reason": ablation.signature.reason,
            "baseline_status": ablation.signature.baseline_status,
            "replay_status": ablation.signature.replay_status,
            "error_snippet": ablation.signature.error_snippet,
            "candidate_headers": list(ablation.signature.candidate_headers),
            "candidate_query_params": list(ablation.signature.candidate_query_params),
            "candidate_body_fields": list(ablation.signature.candidate_body_fields),
        },
        "tls": {
            "requires_browser_tls": ablation.tls.requires_browser_tls,
            "recommended_engine": ablation.tls.recommended_engine,
            "reason": ablation.tls.reason,
            "httpx_status": ablation.tls.httpx_status,
            "httpx_error": ablation.tls.httpx_error,
            "curl_cffi_status": ablation.tls.curl_cffi_status,
        },
        "notes": list(ablation.notes),
    }


def _print_json(payload: Any) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def _cmd_inspect(args: argparse.Namespace, console: Console) -> int:
    flows, specs = _analyze(args.capture_file, args)
    if args.json_output:
        _print_json(
            {
                "capture": str(args.capture_file),
                "flow_count": len(flows),
                "endpoint_count": len(specs),
                "endpoints": [_endpoint_summary(spec) for spec in specs],
            }
        )
        return 0
    table = Table(title=f"wire2mcp inspect · {args.capture_file}", show_lines=False)
    table.add_column("Tool")
    table.add_column("Method")
    table.add_column("Path")
    table.add_column("Protocol")
    table.add_column("Flags")
    for spec in specs:
        table.add_row(
            spec.tool_name,
            spec.method,
            spec.path_template,
            spec.protocol,
            " ".join(_flags_for_spec(spec)) or "-",
        )
    console.print(table)
    console.print(
        Panel(
            f"Flows: {len(flows)} · Endpoints: {len(specs)}",
            title="Summary",
        )
    )
    return 0


def _cmd_ablate(args: argparse.Namespace, console: Console) -> int:
    _flows, specs = _analyze(args.capture_file, args)
    if args.json_output:
        _print_json(
            {
                "capture": str(args.capture_file),
                "ran_live": not args.no_live,
                "endpoint_count": len(specs),
                "endpoints": [_ablation_summary(spec) for spec in specs],
            }
        )
        return 0
    for spec in specs:
        ablation = spec.ablation
        lines = [
            f"probes: {ablation.probe_count} / {ablation.total_candidates} candidates",
            f"kept ({len(ablation.kept_atoms)}): {', '.join(ablation.kept_atoms) or '-'}",
            f"dropped ({len(ablation.dropped_atoms)}): {', '.join(ablation.dropped_atoms) or '-'}",
            f"volatile: {', '.join(ablation.volatile_response_paths) or '-'}",
            f"replay_verified: {ablation.replay_verified}",
            f"signature: dynamic={ablation.signature.is_dynamic_signature} "
            f"reason={ablation.signature.reason or '-'}",
            f"tls: requires_browser_tls={ablation.tls.requires_browser_tls} "
            f"engine={ablation.tls.recommended_engine} reason={ablation.tls.reason}",
        ]
        if ablation.notes:
            lines.append("notes: " + " | ".join(ablation.notes))
        console.print(
            Panel(
                "\n".join(lines),
                title=f"{spec.tool_name} · {spec.method} {spec.path_template}",
            )
        )
    return 0


def _parse_fields(raw_values: Sequence[str]) -> tuple[str, ...]:
    fields: list[str] = []
    for value in raw_values:
        for part in value.split(","):
            stripped = part.strip()
            if stripped and stripped not in fields:
                fields.append(stripped)
    return tuple(fields)


def _print_verify_report(report: VerifyReport, console: Console) -> None:
    table = Table(title="Verification gates")
    table.add_column("Target")
    table.add_column("Tool")
    table.add_column("Result")
    table.add_column("Detail")
    for check in report.checks:
        status = "[green]PASS[/green]" if check.passed else "[red]FAIL[/red]"
        table.add_row(check.target, check.tool_name, status, check.detail)
    console.print(table)
    if report.passed:
        console.print("[green]Verification PASSED[/green]")
    else:
        console.print("[red]Verification FAILED[/red]")


def _cmd_export(args: argparse.Namespace, console: Console) -> int:
    _flows, specs = _analyze(args.capture_file, args)
    config = ExportConfig(
        tool_prefix=args.prefix,
        runtime=args.runtime,
        http_engine=args.engine,
        response_fields=_parse_fields(args.fields),
        verify_ssl=not args.insecure,
    )
    written = export_bundle(specs, args.out, config)
    if not args.verify:
        table = Table(title=f"wire2mcp export · {args.out}")
        table.add_column("Artifact")
        table.add_column("Path")
        for name, path in written.items():
            table.add_row(name, str(path))
        console.print(table)
        return 0
    report = verify_exported_bundle(
        specs,
        args.out,
        insecure=args.insecure,
        allow_mutations=args.allow_mutations,
        live=not args.no_live,
    )
    _print_verify_report(report, console)
    return 0 if report.passed else 1


def _cmd_doctor(args: argparse.Namespace, console: Console) -> int:
    report = doctor(args.exported_dir)
    if args.json_output:
        _print_json(report)
    else:
        grade = "PASS" if report["passed"] else "FAIL"
        if report["passed"] and any(c["status"] == "skip" for c in report["checks"]):
            grade = "PARTIAL"
        table = Table(title=f"Export Doctor · {grade}")
        table.add_column("Check")
        table.add_column("Status")
        table.add_column("Detail")
        colors = {"pass": "green", "fail": "red", "skip": "yellow"}
        for check in report["checks"]:
            status = check["status"]
            table.add_row(check["target"], f"[{colors[status]}]{status.upper()}[/]", check["detail"])
        console.print(table)
    return 0 if report["passed"] else 1


def _cmd_verify(args: argparse.Namespace, console: Console) -> int:
    _flows, specs = _analyze(args.capture_file, args)
    report = verify_exported_bundle(
        specs,
        args.out_dir,
        insecure=args.insecure,
        allow_mutations=args.allow_mutations,
        live=not args.no_live,
    )
    if args.json_output:
        _print_json(report_to_dict(report))
    else:
        _print_verify_report(report, console)
    return 0 if report.passed else 1


def _cmd_capture(args: argparse.Namespace, console: Console) -> int:
    if args.cert_info:
        info = get_ca_cert_info()
        if args.json_output:
            _print_json(info)
        else:
            console.print(
                Panel(
                    f"CA certificate: {info['path']}\nExists: {info['exists']}\n"
                    f"{info['trust_instructions']}",
                    title="mitmproxy CA certificate",
                )
            )
        return 0
    config = CaptureConfig(
        host=args.host,
        port=args.port,
        output_jsonl=args.out,
        mitm_file=args.mitm,
        ssl_insecure=bool(args.insecure),
    )
    proc = start_capture_subprocess(config)
    console.print(
        Panel(
            f"Proxy listening on {args.host}:{args.port}\n"
            f"JSONL output: {args.out}\n"
            + (f"MITM file: {args.mitm}\n" if args.mitm else "")
            + "Press Ctrl+C to stop capture.",
            title="wire2mcp capture",
        )
    )
    try:
        while proc.poll() is None:
            time.sleep(0.2)
    except KeyboardInterrupt:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
    return int(proc.returncode or 0)


def _cmd_tui(args: argparse.Namespace, _console: Console) -> int:
    _flows, specs = _analyze(args.capture_file, args)
    from wire2mcp.tui import Wire2McpApp

    app = Wire2McpApp(
        specs,
        args.capture_file,
        base_url=args.base_url,
        insecure=args.insecure,
    )
    app.run()
    return 0


def _cmd_studio(args: argparse.Namespace, _console: Console) -> int:
    from wire2mcp.studio import serve

    serve(
        args.capture_file,
        host=args.host,
        port=args.port,
        open_browser=not args.no_open,
        base_url=args.base_url,
        no_live=args.no_live,
        allow_mutations=args.allow_mutations,
    )
    return 0


def _cmd_export_spec(args: argparse.Namespace, console: Console) -> int:
    lic = current_license()
    if lic is None and not args.preview:
        console.print(
            Panel(
                upgrade_message(
                    "export-spec",
                    "Run with --preview for a 1-endpoint Community sample (OpenAPI 3.1 + Postman v2.1 + pytest contract test).",
                ),
                title="wire2mcp Pro",
                border_style="yellow",
            )
        )
        return 2

    specs = load_endpoints_from_input(
        args.capture_file,
        live_ablate=not bool(args.no_live),
        allow_mutations=bool(args.allow_mutations),
        base_url_override=args.base_url,
        verify_ssl=not bool(args.insecure),
    )
    preview_note: str | None = None
    if lic is None:
        total = len(specs)
        specs = specs[:FREE_SPEC_PREVIEW_ENDPOINTS]
        preview_note = (
            f"Community preview: exported {len(specs)} of {total} endpoint(s). "
            f"Upgrade to wire2mcp Pro at {STORE_URL} for full multi-endpoint specs."
        )

    config = ExportConfig(
        tool_prefix=args.prefix,
        verify_ssl=not bool(args.insecure),
    )
    title = args.title or args.capture_file.stem or "Captured API"
    written = export_spec_bundle(
        specs,
        args.out,
        config,
        title=title,
        spec_format=args.spec_format,
        preview_note=preview_note,
    )
    table = Table(title=f"wire2mcp export-spec · {args.out}")
    table.add_column("Artifact")
    table.add_column("Path")
    for name, path in written.items():
        table.add_row(name, str(path))
    console.print(table)
    if preview_note:
        console.print(f"[yellow]{preview_note}[/yellow]")
    return 0


def _cmd_bundle(args: argparse.Namespace, console: Console) -> int:
    lic = current_license()
    specs = load_endpoints_from_input(
        args.capture_file,
        live_ablate=not bool(args.no_live),
        allow_mutations=bool(args.allow_mutations),
        base_url_override=args.base_url,
        verify_ssl=not bool(args.insecure),
    )
    config = ExportConfig(
        tool_prefix=args.prefix,
        runtime="python" if args.lang == "python" else "ts",
        http_engine=args.engine,
        response_fields=_parse_fields(args.fields),
        verify_ssl=not bool(args.insecure),
    )
    written, skipped = build_mcp_bundle(
        specs,
        args.out,
        lang=args.lang,
        package_name=args.name,
        config=config,
        is_pro=lic is not None,
    )
    table = Table(title=f"wire2mcp bundle ({args.lang}) · {args.out}")
    table.add_column("Artifact")
    table.add_column("Path")
    for name, path in written.items():
        table.add_row(name, str(path))
    console.print(table)
    if lic is None:
        detail = (
            f"Community edition bundled {len(specs) - skipped} of {len(specs)} endpoint(s) "
            f"(limit {FREE_BUNDLE_MAX_ENDPOINTS}). "
            "Pro unlocks unlimited endpoints, Dockerfile, Claude/Cursor mcp-config.json, and openapi.json."
        )
        console.print(Panel(upgrade_message("full bundle", detail), title="Community preview", border_style="yellow"))
    return 0


def _cmd_auth(args: argparse.Namespace, console: Console) -> int:
    sub = args.auth_command
    if sub == "status":
        lic, error = resolve_license()
        if args.json_output:
            payload: dict[str, Any] = {
                "edition": lic.edition_label if lic else "Community (MIT)",
                "pro": lic is not None,
                "license_id": lic.license_id if lic else None,
                "tier": lic.tier if lic else None,
                "seats": lic.seats if lic else None,
                "source": lic.source if lic else None,
                "expires_at": lic.expires_at if lic else None,
                "license_file": str(license_file_path()),
                "unlocked_features": [name for name, _ in PRO_FEATURES] if lic else [],
                "store_url": STORE_URL,
                "error": error,
            }
            _print_json(payload)
            return 0
        if lic is not None:
            feature_lines = "\n".join(f"  + {name}: {desc}" for name, desc in PRO_FEATURES)
            console.print(
                Panel(
                    f"Edition: {lic.edition_label}\n"
                    f"License ID: {lic.license_id}\n"
                    f"Seats: {lic.seats}\n"
                    f"Source: {lic.source} ({license_file_path()})\n"
                    f"Unlocked Pro features:\n{feature_lines}",
                    title="wire2mcp auth status",
                    border_style="green",
                )
            )
            return 0
        lines = [
            "Edition: Community (MIT)",
            f"License file: {license_file_path()}",
        ]
        if error:
            lines.append(f"Warning: {error}")
        lines.append("Locked Pro features:")
        for name, desc in PRO_FEATURES:
            lines.append(f"  - {name}: {desc}")
        lines.append(f"Upgrade: {STORE_URL}")
        console.print(Panel("\n".join(lines), title="wire2mcp auth status"))
        return 0

    if sub == "activate":
        raw = str(args.token_or_key).strip()
        if not raw:
            raise LicenseError("Provide a w2m_pro_... offline token or W2M-... order code")
        if raw.startswith(TOKEN_PREFIX):
            path = save_license_token(raw)
            lic = current_license()
            if lic is None:
                # Re-verify directly in case WIRE2MCP_LICENSE env var shadows the saved file.
                from wire2mcp.license import verify_license_token

                lic = verify_license_token(raw, source="file")
            console.print(
                f"[green]Activated {lic.edition_label}[/green] "
                f"(id={lic.license_id}, seats={lic.seats}) -> {path}"
            )
            return 0
        token = exchange_license_code(raw, api_url=args.api_url)
        path = save_license_token(token, code=raw)
        from wire2mcp.license import verify_license_token

        lic = verify_license_token(token, source="file")
        console.print(
            f"[green]Exchanged and activated {lic.edition_label}[/green] "
            f"(id={lic.license_id}, seats={lic.seats}) -> {path}"
        )
        return 0

    if sub == "deactivate":
        removed = remove_license_file()
        path = license_file_path()
        if removed:
            console.print(f"Removed license file: {path}")
        else:
            console.print(f"No license file found at: {path}")
        import os

        if os.environ.get("WIRE2MCP_LICENSE", "").strip():
            console.print(
                "[yellow]Note:[/yellow] WIRE2MCP_LICENSE environment variable is still set."
            )
        return 0

    raise ValueError(f"Unknown auth subcommand: {sub}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    capture = getattr(args, "capture_file", None)
    if (
        capture is not None
        and (capture.suffix.lower() == ".curl" or capture == Path("-"))
        and not getattr(args, "base_url", None)
    ):
        args.no_live = True
    console = Console(width=None if sys.stdout.isatty() else 140)
    commands = {
        "inspect": _cmd_inspect,
        "ablate": _cmd_ablate,
        "export": _cmd_export,
        "export-spec": _cmd_export_spec,
        "bundle": _cmd_bundle,
        "verify": _cmd_verify,
        "doctor": _cmd_doctor,
        "capture": _cmd_capture,
        "tui": _cmd_tui,
        "studio": _cmd_studio,
        "auth": _cmd_auth,
    }
    handler = commands[args.command]
    try:
        return handler(args, console)
    except KeyboardInterrupt:
        return 130
    except (FileNotFoundError, ValueError, OSError, RuntimeError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
