"""Build the set of Origin values to try and classify the server's response.

No network I/O here, so the logic is unit-testable: given a target origin, it
produces candidate Origins; given a (sent-origin, response-headers) pair, it
decides whether the server's CORS policy is unsafe.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

SEVERITY_ORDER = ["high", "medium", "low", "info"]


@dataclass
class Probe:
    name: str
    origin: str | None       # the Origin header to send (None = send no Origin)
    note: str


@dataclass
class Finding:
    probe: str
    severity: str
    title: str
    detail: str
    recommendation: str = ""


def _origin_of(url: str) -> tuple[str, str, str]:
    parts = urlsplit(url if "://" in url else "https://" + url)
    scheme = parts.scheme or "https"
    host = parts.hostname or ""
    port = f":{parts.port}" if parts.port else ""
    return scheme, host, port


def origin_url(url: str) -> str:
    scheme, host, port = _origin_of(url)
    return urlunsplit((scheme, host + port, "", "", ""))


def build_probes(target: str) -> list[Probe]:
    """Candidate Origins that reveal common CORS misconfigurations."""
    scheme, host, port = _origin_of(target)
    base = f"{scheme}://{host}{port}"
    reg_domain = ".".join(host.split(".")[-2:]) if host.count(".") >= 1 else host

    evil = "https://evil.example.com"
    return [
        Probe("reflection", evil,
              "does the server reflect an arbitrary Origin back?"),
        Probe("null-origin", "null",
              "does the server allow the special 'null' origin?"),
        Probe("subdomain-evil", f"{scheme}://evil.{host}",
              "does it trust any subdomain, including an attacker-controlled one?"),
        Probe("prefix-match", f"{scheme}://{host}.evil.example.com",
              "is the allow-check a weak prefix match ('<host>' is a prefix of '<host>.evil')?"),
        Probe("suffix-match", f"{scheme}://evil{reg_domain}",
              "is the allow-check a weak suffix match ('evil<domain>' ends with '<domain>')?"),
        Probe("not-secure", f"http://{host}{port}",
              "does an HTTPS site trust its plaintext HTTP origin?"),
        Probe("trusted-self", base,
              "baseline: the site's own origin (expected to be allowed)."),
    ]


def _h(headers: dict, name: str) -> str:
    return (headers.get(name) or headers.get(name.lower()) or "").strip()


def classify(probe: Probe, sent_origin: str | None, headers: dict, target_origin: str) -> Finding | None:
    """Judge one response. ``headers`` is a case-insensitive-ish dict."""
    acao = _h(headers, "Access-Control-Allow-Origin")
    acac = _h(headers, "Access-Control-Allow-Credentials").lower() == "true"
    if not acao:
        return None  # no CORS headers: nothing exposed for this probe

    reflects = sent_origin is not None and acao == sent_origin
    wildcard = acao == "*"
    creds = " with credentials (Allow-Credentials: true)" if acac else ""

    # The dangerous case: attacker origin is allowed AND credentials are shared.
    if probe.name == "trusted-self":
        return Finding(probe.name, "info", "Own origin is allowed (expected)",
                       f"Access-Control-Allow-Origin: {acao}{creds}")

    if wildcard and probe.name == "reflection":
        sev = "medium" if not acac else "high"
        return Finding(probe.name, sev, "Wildcard CORS (Access-Control-Allow-Origin: *)",
                       f"Any site can read responses{creds}.",
                       "Return a specific allowed origin from an allowlist; never pair * with credentials.")

    if reflects:
        sev = "high" if acac else "medium"
        titles = {
            "reflection": "Arbitrary Origin reflected",
            "null-origin": "'null' Origin allowed",
            "subdomain-evil": "Untrusted subdomain Origin allowed",
            "prefix-match": "Weak prefix match in Origin validation",
            "suffix-match": "Weak suffix match in Origin validation",
            "not-secure": "Plaintext HTTP Origin trusted by HTTPS site",
        }
        details = {
            "reflection": f"Sent Origin {sent_origin} was echoed back{creds}. "
                          "An attacker page can read authenticated responses.",
            "null-origin": f"'null' is reflected{creds}; sandboxed iframes and some "
                           "redirects send Origin: null.",
            "subdomain-evil": f"{sent_origin} was allowed{creds}; an XSS or takeover on any "
                              "subdomain becomes a CORS bypass.",
            "prefix-match": f"{sent_origin} was allowed{creds}; the check likely uses "
                            "startswith/prefix logic.",
            "suffix-match": f"{sent_origin} was allowed{creds}; the check likely uses "
                            "endswith/suffix logic.",
            "not-secure": f"{sent_origin} was allowed{creds}; downgrades to HTTP become readable.",
        }
        rec = ("Validate Origin against an exact allowlist of full origins (scheme+host+port). "
               "Only send Allow-Credentials: true for vetted origins.")
        if acac and probe.name in ("reflection", "null-origin", "subdomain-evil"):
            sev = "high"
        return Finding(probe.name, sev, titles.get(probe.name, "Unsafe Origin allowed"),
                       details.get(probe.name, f"{sent_origin} allowed{creds}"), rec)

    # Allowed some origin, but not the one we sent and not wildcard: looks ok.
    return None


def worst_severity(findings: list[Finding]) -> str:
    ranks = [SEVERITY_ORDER.index(f.severity) for f in findings] or [len(SEVERITY_ORDER)]
    idx = min(ranks)
    return SEVERITY_ORDER[idx] if idx < len(SEVERITY_ORDER) else "none"
