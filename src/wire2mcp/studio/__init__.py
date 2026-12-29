"""Loopback-only Studio HTTP service."""

from __future__ import annotations

import contextlib
import ipaddress
import json
import socket
import tempfile
import threading
import webbrowser
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, cast
from urllib.parse import parse_qs

from wire2mcp.analysis import is_noise_flow
from wire2mcp.doctor import doctor
from wire2mcp.export import SecretLeakError
from wire2mcp.ingest import parse_curl
from wire2mcp.license import current_license
from wire2mcp.studio.analysis import Capture, replay_origin
from wire2mcp.studio.artifacts import build_files, zip_bytes

_ROOT = Path(__file__).parent
_DEMO = _ROOT / "dirty_session.mitm"
if not _DEMO.exists():  # Editable checkout. Hatch includes the fixture in installed wheels.
    _DEMO = _ROOT.parents[2] / "tests" / "fixtures" / _DEMO.name
_STATIC = {
    "/": ("index.html", "text/html"),
    "/studio.css": ("studio.css", "text/css"),
    "/studio.js": ("studio.js", "text/javascript"),
}
_MAX_UPLOAD = 32 * 1024 * 1024


def _load(path: Path, base_url: str | None) -> Capture:
    if path != Path("-") and path.suffix.lower() not in (".har", ".mitm", ".curl"):
        raise ValueError("Choose a .har, .mitm or .curl capture.")
    try:
        return Capture.load(path, base_url)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        IndexError,
        OverflowError,
        RecursionError,
    ) as exc:
        raise ValueError(
            "Cannot read this capture. Check the format and available endpoints."
        ) from exc


class StudioServer(ThreadingHTTPServer):
    def __init__(
        self,
        capture_file: Path | None = None,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        base_url: str | None = None,
        no_live: bool = False,
        allow_mutations: bool = False,
    ) -> None:
        address = ipaddress.ip_address("127.0.0.1" if host == "localhost" else host)
        if not address.is_loopback or not 0 <= port <= 65535:
            raise ValueError("Studio requires a loopback address and a port between 0 and 65535.")
        if address.version == 6:
            self.address_family = socket.AF_INET6

        self.base_url = replay_origin(base_url) if base_url is not None else None
        self.live = bool(self.base_url) and not no_live
        self.allow_mutations = allow_mutations
        self.lock = threading.Lock()
        self.revision = 0
        self.name = capture_file.name if capture_file else ""
        self.capture = _load(capture_file, self.base_url) if capture_file else None
        super().__init__((str(address), port), _Handler)
        hostname = f"[{address}]" if address.version == 6 else str(address)
        self.authority = f"{hostname}:{self.server_port}"
        self.origin = f"http://{self.authority}"

    def state(self, endpoints: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        if endpoints is None:
            endpoints = self.capture.endpoints() if self.capture else []
        return {
            "name": self.name,
            "revision": self.revision,
            "pro": current_license() is not None,
            "live": self.live,
            "base_url": self.base_url,
            "allow_mutations": self.allow_mutations,
            "endpoints": endpoints,
        }

    def upload(self, name: str, data: bytes) -> None:
        suffix = Path(name).suffix.lower()
        if suffix not in (".har", ".mitm", ".curl"):
            raise ValueError("Choose a .har, .mitm or .curl capture.")
        with tempfile.TemporaryDirectory(prefix="wire2mcp-capture-") as folder:
            path = Path(folder) / ("upload" + suffix)
            path.write_bytes(data)
            self.capture = _load(path, self.base_url)
        self.name = Path(name).name
        self.revision += 1

    def paste(self, text: Any) -> dict[str, Any]:
        if not isinstance(text, str):
            raise ValueError("Paste a cURL command.")
        incoming = [flow for flow in parse_curl(text) if not is_noise_flow(flow)]
        if not incoming:
            raise ValueError("No API endpoints found in the pasted commands.")
        previous = self.capture.clusters if self.capture else ()
        flows = [flow for cluster in previous for flow in cluster.flows]
        added = [replace(flow, flow_id=f"curl-{i}") for i, flow in enumerate(incoming, len(flows))]
        capture = Capture.from_flows(flows + added, self.base_url)
        # Reclustering can change path templates and IDs. Keep settings for matching samples.
        owner = {id(flow): c.cluster_id for c in capture.clusters for flow in c.flows}
        remap = {c.cluster_id: owner[id(c.flows[0])] for c in previous}
        added_ids = list(dict.fromkeys(owner[id(flow)] for flow in added))
        if self.capture:
            prior = {spec.endpoint_id: spec for spec in self.capture.specs}
            specs = tuple(
                spec if spec.endpoint_id in added_ids else prior.get(spec.endpoint_id, spec)
                for spec in capture.specs
            )
            capture = replace(capture, specs=specs)
        endpoints = capture.endpoints()
        self.capture = capture
        self.name = self.name or "Pasted cURL"
        self.revision += 1
        return self.state(endpoints) | {"added": added_ids, "remap": remap}

    def analyze(self, capture: Capture, options: dict[str, Any]) -> None:
        live = options.get("live")
        key = options.get("id")
        if not isinstance(live, bool) or not isinstance(key, str):
            raise ValueError("Choose an endpoint and analysis mode.")
        if not any(spec.endpoint_id == key for spec in capture.specs):
            raise ValueError("Unknown endpoint.")
        if live and not self.live:
            raise PermissionError("Live replay requires --base-url and live mode.")
        self.capture = capture.analyze(
            key, live=live, base_url=self.base_url, allow_mutations=self.allow_mutations
        )
        self.revision += 1


class _Handler(BaseHTTPRequestHandler):
    timeout = 30

    @property
    def studio(self) -> StudioServer:
        return cast(StudioServer, self.server)

    def log_message(self, format: str, *args: Any) -> None:
        # Filenames and other user input may appear in the request line.
        pass

    def _send(self, status: int, mime: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; object-src 'none'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        if mime == "application/zip":
            self.send_header("Content-Disposition", 'attachment; filename="wire2mcp.zip"')
        self.end_headers()
        self.wfile.write(body)

    def _json(self, data: dict[str, Any], status: int = 200) -> None:
        self._send(status, "application/json", json.dumps(data, allow_nan=False).encode())

    def _check_origin(self, *, api: bool) -> bool:
        if (
            self.headers.get_all("Host") != [self.studio.authority]
            or self.headers.get("Origin", self.studio.origin) != self.studio.origin
            or (api and self.headers.get("X-Wire2MCP") != "studio")
        ):
            self._json({"error": "Use the local Studio window."}, 403)
            return False
        return True

    def do_GET(self) -> None:
        if not self._check_origin(api=self.path == "/api/state"):
            return
        if self.path == "/api/state":
            with self.studio.lock:
                state = self.studio.state()
            self._json(state)
        elif self.path in _STATIC:
            name, mime = _STATIC[self.path]
            self._send(200, f"{mime}; charset=utf-8", (_ROOT / "static" / name).read_bytes())
        elif self.path == "/favicon.ico":
            self._send(204, "image/x-icon", b"")
        else:
            self._json({"error": "Unknown resource."}, 404)

    def do_POST(self) -> None:
        if not self._check_origin(api=True):
            return
        try:
            result = self._post()
            if isinstance(result, bytes):
                self._send(200, "application/zip", result)
            elif result is not None:
                self._json(result)
        except PermissionError:
            self._json(
                {
                    "error": "Action locked. Check replay flags or run wire2mcp auth activate for Pro."
                },
                403,
            )
        except SecretLeakError:
            self._json({"error": "Secret Leak Gate blocked this export. Review the capture."}, 422)
        except (json.JSONDecodeError, UnicodeError, RecursionError):
            self._json({"error": "Invalid request data."}, 400)
        except ValueError as exc:
            self._json({"error": str(exc)}, 400)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            return
        except Exception:
            self._json({"error": "Cannot process this capture."}, 500)

    def _post(self) -> bytes | dict[str, Any] | None:
        path, _, query = self.path.partition("?")
        if path not in (
            "/api/demo",
            "/api/curl",
            "/api/doctor",
            "/api/upload",
            "/api/analyze",
            "/api/preview",
            "/api/download",
        ):
            self._json({"error": "Unknown action."}, 404)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isdigit() or "Transfer-Encoding" in self.headers:
            raise ValueError("Expected a single Content-Length.")
        limit = _MAX_UPLOAD if path == "/api/upload" else 256 * 1024
        if len(lengths[0]) > 10 or int(lengths[0]) > limit:
            message = "Upload limit is 32 MiB." if path == "/api/upload" else "Request limit is 256 KiB."
            self._json({"error": message}, 413)
            return
        length = int(lengths[0])
        body = self.rfile.read(length)
        if len(body) != length:
            raise ValueError("Incomplete request.")
        options = {} if path == "/api/upload" else json.loads(body or b"{}")
        if not isinstance(options, dict):
            raise ValueError("Expected a JSON object.")

        server = self.studio
        with server.lock:
            if path == "/api/upload":
                name = parse_qs(query).get("name", [""])[0]
                server.upload(name, body)
                return server.state()
            if path == "/api/demo":
                server.capture = _load(_DEMO, server.base_url)
                server.name = _DEMO.name
                server.revision += 1
                return server.state()

            if type(options.get("revision")) is not int or options["revision"] != server.revision:
                self._json({"error": "Capture changed. Reload Studio and try again."}, 409)
                return None
            if path == "/api/curl":
                return server.paste(options.get("text"))
            capture = server.capture
            if capture is None:
                raise ValueError("Load a capture first.")
            if path == "/api/analyze":
                server.analyze(capture, options)
                return server.state()

        with tempfile.TemporaryDirectory(prefix="wire2mcp-export-") as folder:
            root = Path(folder)
            files, pro = build_files(capture.specs, options, root)
            if path == "/api/doctor":
                return doctor(root)
        if path == "/api/download":
            return zip_bytes(files)
        return {"files": files, "leaks": 0, "pro": pro}


def serve(capture_file: Path | None, *, open_browser: bool = True, **options: Any) -> None:
    with StudioServer(capture_file, **options) as server:
        print(server.origin, flush=True)
        if open_browser:
            webbrowser.open(server.origin)
        with contextlib.suppress(KeyboardInterrupt):
            server.serve_forever()
