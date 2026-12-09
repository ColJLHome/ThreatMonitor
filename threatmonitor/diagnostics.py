"""Information for the Diagnostics page: what is running, how it connects, and why requests fail."""
from __future__ import annotations

import base64
import hashlib
import importlib.metadata
import importlib.util
import os
import platform
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

import requests

from . import ORIGINAL_SSLCONTEXT, SYSTEM_CERTS, SYSTEM_CERTS_REASON
from .scrapers import _hide_credentials, configure_network, session

PROJECT_DIR = Path(__file__).resolve().parent.parent
STARTED_AT = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
PACKAGES = ["requests", "urllib3", "certifi", "truststore", "feedparser", "fastapi", "uvicorn"]
PROXY_ENV = ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY"]
CERT_ENV = ["REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "CURL_CA_BUNDLE", "THREATMONITOR_SYSTEM_CERTS"]


def _git(*args: str) -> str | None:
    try:
        out = subprocess.run(["git", *args], cwd=PROJECT_DIR, capture_output=True, text=True, timeout=5,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return (out.stdout.strip() or None) if out.returncode == 0 else None
    except Exception:  # noqa: BLE001
        return None


STARTUP_COMMIT = _git("rev-parse", "--short", "HEAD")


def _version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def environment() -> dict:
    commit = _git("rev-parse", "--short", "HEAD")
    in_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix)
    packages = {name: _version(name) for name in PACKAGES}
    warnings = []
    if STARTUP_COMMIT and commit and commit != STARTUP_COMMIT:
        warnings.append(f"The code was updated to {commit} after ThreatMonitor started on {STARTUP_COMMIT}. "
                        "Restart ThreatMonitor to use the new code.")
    if not SYSTEM_CERTS and packages["truststore"] and "not installed" in SYSTEM_CERTS_REASON:
        warnings.append("truststore has been installed since ThreatMonitor started. Restart ThreatMonitor to use "
                        "the Windows certificate store.")
    elif not SYSTEM_CERTS and not packages["truststore"]:
        warnings.append("truststore is not installed, so certificates are checked against Python's built-in list "
                        "and proxies that inspect HTTPS will fail. Run "
                        f'"{sys.executable}" -m pip install -r requirements.txt, then restart ThreatMonitor.')
    if not in_venv:
        warnings.append("ThreatMonitor is not running from a virtual environment. Packages installed into .venv "
                        "are not used by this Python.")
    return {
        "commit": commit, "commit_date": _git("log", "-1", "--format=%cs"), "branch": _git("rev-parse", "--abbrev-ref", "HEAD"),
        "startup_commit": STARTUP_COMMIT, "started_at": STARTED_AT,
        "python": sys.version.split()[0], "executable": sys.executable, "in_venv": in_venv,
        "platform": platform.platform(), "openssl": ssl.OPENSSL_VERSION, "packages": packages,
        "system_certs": SYSTEM_CERTS, "system_certs_reason": SYSTEM_CERTS_REASON,
        "certifi_path": _certifi_path(), "warnings": warnings,
    }


def _certifi_path() -> str | None:
    try:
        import certifi

        return certifi.where()
    except Exception:  # noqa: BLE001
        return None


def _windows_proxy() -> dict | None:
    if sys.platform != "win32":
        return None
    try:
        import winreg

        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
    except OSError:
        return None
    values = {}
    for name in ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL"):
        try:
            values[name] = winreg.QueryValueEx(key, name)[0]
        except OSError:
            values[name] = None
    return {"enabled": bool(values["ProxyEnable"]), "server": values["ProxyServer"],
            "bypass": values["ProxyOverride"], "pac": values["AutoConfigURL"]}


def network(settings: dict, sources: list) -> dict:
    configure_network(settings)
    ca = (settings.get("proxy_ca_bundle") or "").strip()
    win = _windows_proxy()
    warnings = []
    mode = settings.get("proxy_mode") or "system"
    if mode == "system" and win and win["pac"]:
        warnings.append(f"Windows is set to use an automatic configuration script ({win['pac']}), which ThreatMonitor "
                        "can't read. Open that address in a browser to find the proxy it names, then enter it under "
                        'Settings > Network proxy with "Through the proxy below".')
    if mode == "manual" and not settings.get("proxy_url"):
        warnings.append("Proxy mode is manual but no proxy address is set, so requests go direct.")
    if ca and not os.path.isfile(ca):
        warnings.append(f"The CA certificate file {ca} does not exist.")
    return {
        "mode": mode, "proxy_url": _hide_credentials(session.proxy_url or "") or None,
        "username": settings.get("proxy_username") or None, "password_set": bool(settings.get("proxy_password")),
        "no_proxy": settings.get("proxy_no_proxy") or None,
        "ca_bundle": ca or None, "ca_bundle_exists": bool(ca) and os.path.isfile(ca),
        "env": {k: _hide_credentials(os.environ.get(k) or os.environ.get(k.lower()) or "") or None
                for k in PROXY_ENV + CERT_ENV},
        "windows": win,
        "routes": [{"name": s["name"], "url": s["url"], "route": session.route(s["url"]), "enabled": s["enabled"]}
                   for s in sources],
        "warnings": warnings,
    }


# --------------------------------------------------------------------------- certificate probe


def _decode(der: bytes) -> dict:
    """Subject, issuer and validity of a DER certificate, using only the standard library."""
    fingerprint = hashlib.sha256(der).hexdigest().upper()
    info = {"sha256": ":".join(fingerprint[i:i + 2] for i in range(0, 64, 2))}
    path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
            path = f.name
        raw = ssl._ssl._test_decode_cert(path)  # noqa: SLF001 - no public decoder in the stdlib
        info["subject"] = _name(raw.get("subject"))
        info["issuer"] = _name(raw.get("issuer"))
        info["not_before"], info["not_after"] = raw.get("notBefore"), raw.get("notAfter")
        info["self_signed"] = raw.get("subject") == raw.get("issuer")
    except Exception:  # noqa: BLE001
        info.setdefault("subject", "(could not decode)")
        info.setdefault("issuer", "")
    finally:
        if path:
            os.unlink(path)
    return info


def _name(rdns) -> str:
    parts = dict(item for rdn in (rdns or ()) for item in rdn)
    cn, org = parts.get("commonName"), parts.get("organizationName")
    return ", ".join(p for p in (cn, org if org != cn else None) if p) or "(no name)"


def _windows_store_names() -> set[str] | None:
    if sys.platform != "win32":
        return None
    names = set()
    for store in ("ROOT", "CA"):
        try:
            for der, encoding, _trust in ssl.enum_certificates(store):
                if encoding == "x509_asn":
                    names.add(_decode(der)["subject"])
        except Exception:  # noqa: BLE001
            pass
    return names


def _certifi_names() -> set[str]:
    path = _certifi_path()
    if not path:
        return set()
    try:
        ctx = ORIGINAL_SSLCONTEXT(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(path)
        return {_name(c.get("subject")) for c in ctx.get_ca_certs()}
    except Exception:  # noqa: BLE001
        return set()


def _open_tunnel(host: str, port: int, timeout: float) -> tuple[socket.socket, str]:
    """A TCP connection to host:port, through the proxy the session would use for it."""
    url = f"https://{host}:{port}/"
    proxy = None
    if session.proxy_mode == "manual" and session.proxy_url and not session.route(url).startswith("direct"):
        proxy = session.proxy_url
    elif session.proxy_mode == "system":
        proxies = requests.utils.get_environ_proxies(url)
        proxy = proxies.get("https") or proxies.get("all")
    if not proxy:
        return socket.create_connection((host, port), timeout), "direct"
    p = urlsplit(proxy if "://" in proxy else "http://" + proxy)
    if p.scheme not in ("http", ""):
        raise RuntimeError(f"The certificate check only supports http:// proxies, not {p.scheme}://")
    sock = socket.create_connection((p.hostname, p.port or 8080), timeout)
    lines = [f"CONNECT {host}:{port} HTTP/1.1", f"Host: {host}:{port}"]
    if p.username:
        creds = f"{unquote(p.username)}:{unquote(p.password or '')}".encode()
        lines.append("Proxy-Authorization: Basic " + base64.b64encode(creds).decode())
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    reply = b""
    while b"\r\n\r\n" not in reply and len(reply) < 65536:
        chunk = sock.recv(4096)
        if not chunk:
            break
        reply += chunk
    status = reply.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    if " 200" not in status:
        sock.close()
        raise RuntimeError(f"The proxy refused the connection: {status or 'no reply'}")
    return sock, f"proxy {p.hostname}:{p.port or 8080}"


def certificate_probe(settings: dict, url: str) -> dict:
    """Fetch the certificate chain a server (or an inspecting proxy) presents, without trusting it."""
    configure_network(settings)
    parts = urlsplit(url)
    host, port = parts.hostname, parts.port or 443
    if parts.scheme != "https" or not host:
        raise ValueError("Enter an https:// address to check its certificate.")
    started = time.monotonic()
    sock, route = _open_tunnel(host, port, 20)
    ctx = ORIGINAL_SSLCONTEXT(ssl.PROTOCOL_TLS_CLIENT)
    # Set these on the C base class: once truststore has replaced ssl.SSLContext, the Python-level
    # setters look up the replacement and recurse forever.
    base = ssl._ssl._SSLContext  # noqa: SLF001
    base.check_hostname.__set__(ctx, False)
    base.verify_mode.__set__(ctx, ssl.CERT_NONE)
    with ctx.wrap_socket(sock, server_hostname=host) as tls:
        get_chain = getattr(tls, "get_unverified_chain", None)
        chain = list(get_chain() or []) if get_chain else []
        if not chain:
            chain = [tls.getpeercert(binary_form=True)]
        chain = [c if isinstance(c, bytes) else c.public_bytes(ssl._ssl.ENCODING_DER) for c in chain]  # noqa: SLF001
        tls_version = tls.version()
    certs = [_decode(der) for der in chain]
    top = certs[-1]
    root_name = top["subject"] if top.get("self_signed") else top["issuer"]
    windows = _windows_store_names()
    certifi_names = _certifi_names()
    in_windows = None if windows is None else root_name in windows
    in_certifi = root_name in certifi_names
    verdict = []
    if not in_certifi:
        verdict.append(f'The chain ends at "{root_name}", which is not in Python\'s built-in certificate list. '
                       "That usually means a proxy or security product is inspecting HTTPS and re-signing traffic.")
        if in_windows:
            verdict.append("That root certificate is in the Windows certificate store, so ThreatMonitor will trust it "
                           + ("now." if SYSTEM_CERTS else "once truststore is installed and ThreatMonitor is restarted."))
        elif in_windows is False:
            verdict.append("It is not in the Windows certificate store either. Ask IT for the root certificate and "
                           "either install it in Windows or set its file under Settings > CA certificate file.")
    else:
        verdict.append(f'The chain ends at "{root_name}", a public certificate authority, so traffic to this site is '
                       "not being re-signed by a proxy.")
    return {"url": url, "host": host, "route": route, "tls_version": tls_version, "certs": certs,
            "root_name": root_name, "in_windows": in_windows, "in_certifi": in_certifi, "verdict": verdict,
            "took": time.monotonic() - started}


# --------------------------------------------------------------------------- copyable report


def report(env: dict, net: dict, failing: list, requests_log: list) -> str:
    lines = ["ThreatMonitor diagnostics", f"Generated: {datetime.now(timezone.utc).replace(microsecond=0).isoformat()}", ""]
    lines += [f"Code: {env['commit'] or 'unknown'} ({env['branch'] or '?'}, {env['commit_date'] or '?'}); "
              f"running since {env['started_at']} on {env['startup_commit'] or 'unknown'}",
              f"Python {env['python']} at {env['executable']} (virtual env: {'yes' if env['in_venv'] else 'no'})",
              f"OS: {env['platform']}; {env['openssl']}",
              "Packages: " + ", ".join(f"{k} {v or 'MISSING'}" for k, v in env["packages"].items()),
              "Windows certificate store: " + ("in use" if env["system_certs"] else f"NOT in use ({env['system_certs_reason']})"),
              ""]
    lines += [f"Proxy mode: {net['mode']}", f"Proxy address: {net['proxy_url'] or '-'}",
              f"Proxy login: {net['username'] or '-'} (password {'set' if net['password_set'] else 'not set'})",
              f"Bypass list: {net['no_proxy'] or '-'}",
              f"CA certificate file: {net['ca_bundle'] or '-'}" + ("" if not net["ca_bundle"] or net["ca_bundle_exists"] else " (MISSING)")]
    lines += [f"Env {k}: {v}" for k, v in net["env"].items() if v]
    if net["windows"]:
        w = net["windows"]
        lines.append(f"Windows proxy: {'on' if w['enabled'] else 'off'}, server {w['server'] or '-'}, "
                     f"bypass {w['bypass'] or '-'}, PAC script {w['pac'] or '-'}")
    lines.append("")
    for warning in env["warnings"] + net["warnings"]:
        lines.append(f"WARNING: {warning}")
    lines.append("")
    lines.append("Routes:")
    lines += [f"  {r['name']}: {r['route']}" for r in net["routes"] if r["enabled"]]
    if failing:
        lines.append("")
        lines.append("Failing sources:")
        lines += [f"  {s['name']} ({s['last_run_at']}): {s['last_message']}" for s in failing]
    if requests_log:
        lines.append("")
        lines.append("Recent requests:")
        for r in requests_log[:25]:
            outcome = f"HTTP {r['status']}" if r["status"] is not None else (r["error"] or "failed")
            lines.append(f"  {r['at']} {r['method']} {r['url'][:120]} via {r['route']} -> {outcome[:300]} ({r['duration_ms']} ms)")
    return "\n".join(lines)
