"""Android Intent Chain & Deep-Link Collision Auditor.

Static, offline analysis only. Parses decoded AndroidManifest.xml files
(e.g. apktool output) plus optional Java/Kotlin/smali source text, then
builds an attack graph:

    external entry (exported component / BROWSABLE deep link)
        -> dangerous sink in that component's code
        -> private (non-exported) components reachable through it

Unlike plain exported-component listers, findings are *chains* with a
score, and when several manifests are supplied the tool also reports
cross-app deep-link collisions (two packages claiming the same
scheme/host -- the precondition for link hijacking).

Author: Priyanshu Kumar Thakur
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path

ANDROID = "{http://schemas.android.com/apk/res/android}"
COMPONENT_TAGS = {"activity", "activity-alias", "service", "receiver", "provider"}
SENSITIVE_PATH = ("reset", "password", "token", "payment", "pay", "auth",
                  "login", "verify", "otp", "checkout", "admin", "account",
                  "transfer", "wallet", "session", "oauth", "callback")
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _a(elem, name, default=None):
    return elem.get(ANDROID + name, elem.get("android:" + name, default))


def _bool(v):
    if v is None:
        return None
    return str(v).lower() == "true"


@dataclass
class DeepLink:
    scheme: str = ""
    host: str = ""
    port: str = ""
    path: str = ""
    mime: str = ""
    auto_verify: bool = False
    browsable: bool = False

    @property
    def uri(self):
        base = f"{self.scheme}://{self.host}" if self.host else f"{self.scheme}://"
        return base + (f":{self.port}" if self.port else "") + self.path


@dataclass
class Component:
    kind: str
    name: str
    exported: bool
    exported_explicit: bool
    permission: str = ""
    actions: list = field(default_factory=list)
    categories: list = field(default_factory=list)
    links: list = field(default_factory=list)
    authorities: str = ""
    grant_uri: bool = False
    read_permission: str = ""
    write_permission: str = ""
    target_activity: str = ""

    @property
    def short(self):
        return self.name.rsplit(".", 1)[-1]

    @property
    def browsable(self):
        return any(l.browsable for l in self.links)


@dataclass
class App:
    package: str
    target_sdk: int | None
    components: list
    permissions_defined: dict  # name -> protectionLevel
    source: str = ""

    @property
    def exported(self):
        return [c for c in self.components if c.exported]

    @property
    def private(self):
        return [c for c in self.components if not c.exported]


@dataclass
class Finding:
    rule: str
    severity: str
    score: int
    package: str
    component: str
    title: str
    chain: list
    evidence: str
    fix: str

    def to_dict(self):
        return asdict(self)


# ---------------------------------------------------------------- manifest
def parse_manifest(text: str, source: str = "") -> App:
    root = ET.fromstring(text)
    package = root.get("package", "")
    target_sdk = None
    sdk = root.find("uses-sdk")
    if sdk is not None and _a(sdk, "targetSdkVersion"):
        try:
            target_sdk = int(_a(sdk, "targetSdkVersion"))
        except ValueError:
            pass
    perms = {}
    for p in root.findall("permission"):
        perms[_a(p, "name", "")] = _a(p, "protectionLevel", "normal") or "normal"
    app_el = root.find("application")
    components = []
    if app_el is not None:
        for el in app_el:
            tag = el.tag.rsplit("}", 1)[-1]
            if tag not in COMPONENT_TAGS:
                continue
            name = _a(el, "name", "") or ""
            if name.startswith("."):
                name = package + name
            elif "." not in name and name:
                name = package + "." + name
            filters = el.findall("intent-filter")
            actions, categories, links = [], [], []
            for f in filters:
                auto = _bool(_a(f, "autoVerify")) or False
                f_actions = [_a(x, "name", "") for x in f.findall("action")]
                f_cats = [_a(x, "name", "") for x in f.findall("category")]
                actions += f_actions
                categories += f_cats
                browsable = "android.intent.category.BROWSABLE" in f_cats
                for d in f.findall("data"):
                    links.append(DeepLink(
                        scheme=(_a(d, "scheme", "") or "").lower(),
                        host=(_a(d, "host", "") or "").lower(),
                        port=_a(d, "port", "") or "",
                        path=_a(d, "path") or _a(d, "pathPrefix")
                        or _a(d, "pathPattern") or "",
                        mime=_a(d, "mimeType", "") or "",
                        auto_verify=auto, browsable=browsable))
            explicit = _a(el, "exported")
            if explicit is not None:
                exported = _bool(explicit)
            elif tag == "provider":
                # Providers default-exported only on very old targetSdk.
                exported = bool(target_sdk is not None and target_sdk < 17)
            else:
                # Pre-Android-12: an intent-filter implies exported.
                exported = bool(filters) and (target_sdk is None or target_sdk < 31)
            components.append(Component(
                kind=tag, name=name, exported=exported,
                exported_explicit=explicit is not None,
                permission=_a(el, "permission", "") or "",
                actions=sorted(set(actions)), categories=sorted(set(categories)),
                links=links,
                authorities=_a(el, "authorities", "") or "",
                grant_uri=_bool(_a(el, "grantUriPermissions")) or False,
                read_permission=_a(el, "readPermission", "") or "",
                write_permission=_a(el, "writePermission", "") or "",
                target_activity=_a(el, "targetActivity", "") or ""))
    return App(package, target_sdk, components, perms, source)


def load_manifest(path) -> App:
    p = Path(path)
    return parse_manifest(p.read_text(encoding="utf-8", errors="replace"), str(p))


# ------------------------------------------------------------------- sinks
# (rule, severity, score, regex, title, fix)
SINK_RULES = [
    ("intent-forwarding", "critical", 40,
     r"getParcelableExtra\s*\([^)]*\)\s*(?:as\s+Intent|;|\))|getParcelableExtra<Intent>|Intent\s+\w+\s*=\s*\(Intent\)",
     "Nested Intent taken from extras",
     "Validate the nested intent with an allowlist (IntentSanitizer) before launching it."),
    ("intent-parse-uri", "high", 30, r"Intent\.parseUri\s*\(",
     "Intent built from attacker-controlled URI string (Intent.parseUri)",
     "Parse and allowlist scheme/component before use; never launch a parsed intent directly."),
    ("webview-load-intent-data", "high", 30,
     r"loadUrl\s*\([^;]{0,120}?(getData|getStringExtra|getIntent|intent\.data)",
     "Intent-supplied URL loaded into WebView",
     "Allowlist hosts/schemes before loadUrl; reject file/content/javascript schemes."),
    ("js-bridge", "high", 25, r"addJavascriptInterface\s*\(",
     "JavaScript bridge exposed to WebView content",
     "Only expose bridges to first-party trusted origins; annotate @JavascriptInterface narrowly."),
    ("webview-file-access", "medium", 15,
     r"setAllowUniversalAccessFromFileURLs\s*\(\s*true|setAllowFileAccessFromFileURLs\s*\(\s*true",
     "WebView universal/file URL access enabled",
     "Disable file-URL access unless strictly required."),
    ("pendingintent-mutable", "medium", 15,
     r"PendingIntent\.(getActivity|getBroadcast|getService)\s*\([^;]{0,200}?FLAG_MUTABLE",
     "Mutable PendingIntent (fill-in hijack risk)",
     "Use FLAG_IMMUTABLE unless mutability is required; pin an explicit component."),
    ("grant-uri", "medium", 15,
     r"grantUriPermission\s*\(|FLAG_GRANT_(READ|WRITE)_URI_PERMISSION",
     "URI permission grant issued from component code",
     "Grant narrowly, revoke after use, and never grant for attacker-chosen URIs."),
    ("component-from-extra", "high", 30,
     r"setClassName\s*\([^;]{0,120}?(getStringExtra|extra)|ComponentName\s*\([^;]{0,120}?(getStringExtra|extra)",
     "Target component name taken from intent extras",
     "Hard-code target components; never build ComponentName from untrusted extras."),
    ("ssl-proceed", "high", 25, r"onReceivedSslError[\s\S]{0,300}?\.proceed\s*\(",
     "WebView SSL errors ignored (handler.proceed)",
     "Cancel on SSL errors; never proceed past certificate failures."),
]
LAUNCH_RE = re.compile(
    r"\b(startActivity|startActivityForResult|startService|startForegroundService|sendBroadcast|setResult)\s*\(")
JS_ENABLED_RE = re.compile(r"setJavaScriptEnabled\s*\(\s*true")


@dataclass
class Sink:
    rule: str
    severity: str
    score: int
    title: str
    fix: str
    file: str
    line: int
    snippet: str


def scan_source_text(text: str, filename: str = "") -> list:
    sinks = []
    lines = text.splitlines()
    for rule, sev, score, pattern, title, fix in SINK_RULES:
        for m in re.finditer(pattern, text):
            line_no = text[:m.start()].count("\n") + 1
            snippet = lines[line_no - 1].strip()[:160] if line_no <= len(lines) else ""
            if not any(s.rule == rule and s.line == line_no for s in sinks):
                sinks.append(Sink(rule, sev, score, title, fix, filename, line_no, snippet))
    return sinks


def scan_source_dir(path) -> dict:
    """Return {class-short-name: [Sink]} for .java/.kt/.smali files."""
    out = {}
    root = Path(path)
    if not root.exists():
        return out
    files = [root] if root.is_file() else sorted(
        p for p in root.rglob("*") if p.suffix in (".java", ".kt", ".smali"))
    for p in files:
        text = p.read_text(encoding="utf-8", errors="replace")
        sinks = scan_source_text(text, str(p))
        if sinks:
            out.setdefault(p.stem, []).extend(sinks)
    return out


# ---------------------------------------------------------------- analysis
def _severity_for(score):
    if score >= 80:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 35:
        return "medium"
    if score >= 15:
        return "low"
    return "info"


def _weak_permission(app, comp):
    """Return protection level if the guarding permission is weak, else None."""
    if not comp.permission:
        return None
    level = app.permissions_defined.get(comp.permission)
    if level is None:
        return None  # platform/other-app permission: cannot judge locally
    return level if level in ("normal", "dangerous") else None


def analyse_app(app: App, sinks_by_class: dict | None = None) -> list:
    sinks_by_class = sinks_by_class or {}
    findings = []
    private_names = [c.name for c in app.private]

    for comp in app.components:
        sinks = sinks_by_class.get(comp.short, [])
        launch = any(s.rule in ("intent-forwarding", "intent-parse-uri",
                                "component-from-extra") for s in sinks)
        entry = "exported" if comp.exported else "private"

        # 1. Chain: exported entry + forwarding sink -> private components.
        if comp.exported and launch:
            score = 45 + sum(s.score for s in sinks if s.rule in
                             ("intent-forwarding", "intent-parse-uri",
                              "component-from-extra"))
            if private_names:
                score += 15
            if not comp.permission:
                score += 10
            chain = [f"any app / adb -> {comp.name} ({comp.kind}, exported)"]
            chain += [f"sink: {s.title} ({s.file}:{s.line})" for s in sinks
                      if s.rule in ("intent-forwarding", "intent-parse-uri",
                                    "component-from-extra")]
            chain.append("reaches private: " + (", ".join(private_names[:6])
                                                or "any component in other apps"))
            findings.append(Finding(
                "intent-redirection-chain", _severity_for(score), min(score, 100),
                app.package, comp.name,
                "Intent redirection chain into private components",
                chain, "; ".join(s.snippet for s in sinks[:2]),
                "Allowlist nested-intent targets (IntentSanitizer); set exported=false if unneeded."))

        # 2. Exported entry reaching WebView sinks (deep-link -> bridge).
        web_sinks = [s for s in sinks if s.rule in
                     ("webview-load-intent-data", "js-bridge",
                      "webview-file-access", "ssl-proceed")]
        if comp.exported and web_sinks:
            has_bridge = any(s.rule == "js-bridge" for s in web_sinks)
            loads_url = any(s.rule == "webview-load-intent-data" for s in web_sinks)
            score = 25 + sum(s.score for s in web_sinks)
            if has_bridge and loads_url:
                score += 20  # attacker page + native bridge = the bad combo
            if comp.browsable:
                score += 10
            chain = [f"external link/intent -> {comp.name}"]
            chain += [f"sink: {s.title} ({s.file}:{s.line})" for s in web_sinks]
            if has_bridge and loads_url:
                chain.append("attacker-controlled page can call the native JS bridge")
            findings.append(Finding(
                "deeplink-webview-bridge-chain", _severity_for(score), min(score, 100),
                app.package, comp.name,
                "Exported entry reaches WebView" + (" JS bridge" if has_bridge else ""),
                chain, "; ".join(s.snippet for s in web_sinks[:2]),
                "Allowlist URL hosts, drop the JS bridge for untrusted origins, disable file access."))

        # 3. Remaining standalone sinks in exported components.
        covered = {"intent-forwarding", "intent-parse-uri", "component-from-extra",
                   "webview-load-intent-data", "js-bridge", "webview-file-access",
                   "ssl-proceed"}
        for s in sinks:
            if s.rule in covered and comp.exported:
                continue
            score = s.score + (10 if comp.exported else 0)
            findings.append(Finding(
                s.rule, _severity_for(score), score, app.package, comp.name,
                s.title + f" ({entry} component)",
                [f"{comp.name} ({entry})", f"sink: {s.title} ({s.file}:{s.line})"],
                s.snippet, s.fix))

        # 4. Deep-link hijack surface.
        for link in comp.links:
            if not link.scheme:
                continue
            score, reasons = 0, []
            if link.scheme not in ("http", "https"):
                score += 30
                reasons.append(f"custom scheme '{link.scheme}' can be claimed by any installed app")
            elif not link.auto_verify:
                score += 20
                reasons.append("http(s) link without android:autoVerify (unverified App Link)")
            if link.host.startswith("*."):
                score += 15
                reasons.append(f"wildcard host {link.host}")
            if not link.host and link.scheme not in ("http", "https"):
                score += 10
                reasons.append("no host constraint")
            sensitive = [w for w in SENSITIVE_PATH if w in link.path.lower()]
            if sensitive:
                score += 20
                reasons.append(f"sensitive path keyword(s): {', '.join(sensitive)}")
            if link.browsable:
                score += 10
                reasons.append("BROWSABLE: reachable from a web page tap")
            if comp.permission:
                score -= 15
                reasons.append(f"guarded by permission {comp.permission}")
            if score >= 30:
                findings.append(Finding(
                    "deeplink-hijack-surface", _severity_for(score), score,
                    app.package, comp.name,
                    f"Hijackable deep link {link.uri}",
                    [f"link {link.uri} -> {comp.name}"] + reasons,
                    "; ".join(reasons),
                    "Use verified https App Links (autoVerify + assetlinks.json); "
                    "never put tokens/actions in custom-scheme links."))

        # 5. Exported component hygiene.
        launcher_only = comp.actions == ["android.intent.action.MAIN"]
        verified_link_only = bool(comp.links) and all(
            l.auto_verify and l.scheme == "https" for l in comp.links)
        if (comp.exported and not comp.permission and comp.kind != "provider"
                and not launcher_only and not verified_link_only):
            weak = None
            score = 20 + (10 if not comp.exported_explicit else 0)
            findings.append(Finding(
                "exported-unprotected", _severity_for(score), score,
                app.package, comp.name,
                f"Exported {comp.kind} with no permission"
                + ("" if comp.exported_explicit else " (implicitly exported via intent-filter)"),
                [f"any app -> {comp.name}"],
                f"actions={comp.actions or '-'}",
                "Set android:exported=false or guard with a signature-level permission."))
        weak = _weak_permission(app, comp)
        if comp.exported and weak:
            findings.append(Finding(
                "exported-weak-permission", "medium", 40, app.package, comp.name,
                f"Exported {comp.kind} guarded only by {weak}-level permission {comp.permission}",
                [f"any app (self-granting {weak} permission) -> {comp.name}"],
                f"protectionLevel={weak}",
                "Use signature protectionLevel for IPC guards."))

        # 6. Content provider exposure.
        if comp.kind == "provider" and comp.exported:
            score = 35
            if not comp.read_permission and not comp.write_permission and not comp.permission:
                score += 25
            if comp.grant_uri:
                score += 15
            findings.append(Finding(
                "provider-exposure", _severity_for(score), min(score, 100),
                app.package, comp.name,
                f"Exported content provider {comp.authorities}",
                [f"any app -> content://{comp.authorities}"],
                f"read={comp.read_permission or '-'} write={comp.write_permission or '-'} "
                f"grantUriPermissions={comp.grant_uri}",
                "Set exported=false, or require signature read/write permissions; "
                "scope grantUriPermissions with path-permission entries."))
    return findings


def find_collisions(apps: list) -> list:
    """Cross-app deep-link collisions: same scheme+host claimed by 2+ packages."""
    claims = {}
    for app in apps:
        for comp in app.components:
            for link in comp.links:
                if not link.scheme:
                    continue
                key = (link.scheme, link.host)
                claims.setdefault(key, []).append((app.package, comp, link))
    findings = []
    for (scheme, host), entries in sorted(claims.items()):
        packages = sorted({p for p, _, _ in entries})
        if len(packages) < 2:
            continue
        verified = [p for p, _, l in entries if l.auto_verify]
        score = 45 if scheme not in ("http", "https") else 35
        if any(any(w in l.path.lower() for w in SENSITIVE_PATH) for _, _, l in entries):
            score += 20
        if verified and len(verified) < len(entries):
            score += 10  # unverified claimant can still intercept on some flows
        findings.append(Finding(
            "deeplink-collision", _severity_for(score), min(score, 100),
            ", ".join(packages), entries[0][1].name,
            f"Deep-link collision on {scheme}://{host or '*'} across {len(packages)} apps",
            [f"{p} claims {scheme}://{host}{l.path} via {c.name}"
             for p, c, l in entries]
            + ["user chooser / silent interception can route the link to the wrong app"],
            f"scheme={scheme} host={host or '-'} packages={packages}",
            "Move sensitive flows to verified https App Links; treat custom-scheme "
            "input as fully attacker-controlled."))
    return findings


def analyse(apps: list, sinks_by_class: dict | None = None) -> list:
    findings = []
    for app in apps:
        findings += analyse_app(app, sinks_by_class)
    findings += find_collisions(apps)
    findings.sort(key=lambda f: (-f.score, f.rule, f.component))
    return findings


def summary(apps, findings):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] += 1
    return {
        "packages": [a.package for a in apps],
        "components": sum(len(a.components) for a in apps),
        "exported": sum(len(a.exported) for a in apps),
        "private": sum(len(a.private) for a in apps),
        "deep_links": sum(len(c.links) for a in apps for c in a.components),
        "findings": len(findings),
        "by_severity": counts,
        "max_score": max((f.score for f in findings), default=0),
    }
