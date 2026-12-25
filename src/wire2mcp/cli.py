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
from wire2mcp.export import export_bundle
from wire2mcp.ingest import (
    CaptureConfig,
    get_ca_cert_info,
    load_flows,
    start_capture_subprocess,
)
from wire2mcp.ir import EndpointSpec, ExportConfig
from wire2mcp.verify import VerifyReport, report_to_dict, verify_exported_bundle


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wire2mcp",
        description="Local traffic capture to clean code and secure MCP server instrument.",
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


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    console = Console(width=None if sys.stdout.isatty() else 140)
    commands = {
        "inspect": _cmd_inspect,
        "ablate": _cmd_ablate,
        "export": _cmd_export,
        "verify": _cmd_verify,
        "capture": _cmd_capture,
        "tui": _cmd_tui,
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
