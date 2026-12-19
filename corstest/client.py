"""Send the CORS probes. One request per probe, with a small delay between them."""

from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from . import __version__
from .probes import Finding, Probe, build_probes, classify, origin_url

USER_AGENT = f"corstest/{__version__} (+https://github.com/DaLvEn-Al-Qahtani/corstest)"


@dataclass
class ProbeResult:
    probe: Probe
    status: int | None
    acao: str
    acac: str
    error: str = ""


def _ssl_context(insecure: bool) -> ssl.SSLContext:
    try:
        import truststore  # type: ignore
        ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except ImportError:
        ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def normalize_url(target: str) -> str:
    return target if "://" in target else "https://" + target


def _request(url: str, origin: str | None, ctx, timeout: float, method: str) -> dict:
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if origin is not None:
        headers["Origin"] = origin
    if method == "OPTIONS":
        headers["Access-Control-Request-Method"] = "GET"
    req = urllib.request.Request(url, method=method, headers=headers)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    try:
        resp = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as err:
        resp = err
    with resp:
        return {"status": getattr(resp, "status", None), "headers": dict(resp.headers.items())}


@dataclass
class Report:
    url: str
    origin: str
    results: list[ProbeResult]
    findings: list[Finding]


def run(target: str, timeout: float = 15.0, insecure: bool = False, delay: float = 0.3,
        method: str = "GET") -> Report:
    url = normalize_url(target)
    ctx = _ssl_context(insecure)
    target_origin = origin_url(url)
    results: list[ProbeResult] = []
    findings: list[Finding] = []

    for i, probe in enumerate(build_probes(url)):
        if i:
            time.sleep(delay)
        try:
            resp = _request(url, probe.origin, ctx, timeout, method)
        except Exception as exc:  # noqa: BLE001
            results.append(ProbeResult(probe, None, "", "", str(exc)))
            continue
        headers = resp["headers"]
        acao = headers.get("Access-Control-Allow-Origin", headers.get(
            "access-control-allow-origin", ""))
        acac = headers.get("Access-Control-Allow-Credentials", headers.get(
            "access-control-allow-credentials", ""))
        results.append(ProbeResult(probe, resp["status"], acao, acac))
        finding = classify(probe, probe.origin, headers, target_origin)
        if finding:
            findings.append(finding)
    return Report(url, target_origin, results, findings)
