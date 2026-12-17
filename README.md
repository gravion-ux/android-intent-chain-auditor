# android-intent-chain-auditor

**Android intent-redirection and deep-link hijacking audit — trace exported components to private-component sinks and find cross-app deep-link collisions.**

**Android intent-redirection chain & deep-link collision auditor** — offline,
pure-Python (stdlib only), no device, no Java, no network.

By **Priyanshu Kumar Thakur** ([gravion-ux](https://github.com/gravion-ux)).

## Why this exists (attack background)

Most manifest tools stop at *"these components are exported"* and print an
`adb` command. That misses the actual bug class:

1. **Intent redirection (CWE-926).** An exported activity that takes a nested
   `Intent` from its extras (`getParcelableExtra`, `Intent.parseUri`, or a
   component name from a string extra) and launches it lets *any* app drive
   the victim app's identity into its **private, non-exported** components —
   admin screens, transfer flows, internal services. The exported component
   alone looks harmless; the *chain* is the vulnerability.
2. **Deep-link → WebView bridge.** A BROWSABLE deep link that feeds its URL
   into `WebView.loadUrl()` in a WebView that also exposes
   `addJavascriptInterface` hands an attacker-controlled page a native bridge.
   Each half is a medium finding; together they are critical.
3. **Deep-link hijacking / collision.** A custom scheme (`vaultpay://…`) can
   be claimed by any installed app. If two packages claim the same
   scheme+host, links can be intercepted or routed to the wrong app —
   dangerous when the path carries `reset`, `pay`, `token`, `auth`, …
   Unverified `http(s)` links (no `android:autoVerify`) and wildcard hosts
   have the same problem in weaker form.

## What's unique here

- **Chain findings, not lists.** Findings are scored attack paths:
  `external entry -> sink in that component's code -> private components reached`,
  with file:line evidence and a concrete fix per chain.
- **Cross-app collision analysis.** Pass two or more manifests and the tool
  reports scheme+host claims shared by multiple packages — the precondition
  for link hijacking — which single-APK scanners cannot see.
- **Combo scoring.** URL-into-WebView *plus* JS bridge *plus* BROWSABLE entry
  scores higher than the sum of its parts, because that is how it is exploited.
- **Permission-aware.** Exported components guarded only by `normal` /
  `dangerous` protection-level permissions are flagged (any app can hold
  those); signature guards, verified App Links and launcher-only activities
  stay quiet, so a hardened app reports **zero findings** (see `samples/safe-app`).
- **CI-ready.** Text / JSON / Markdown / **SARIF** output and
  `--fail-on <severity>` exit codes for pipelines and code scanning.

It complements (does not replace) decompilers and dynamic tools: feed it the
decoded `AndroidManifest.xml` (e.g. from apktool) and, optionally, the
decompiled Java/Kotlin/smali tree for sink detection.

## Usage

```bash
# Single app, manifest only
python3 -m intentchain path/to/AndroidManifest.xml

# With source sinks (chains get evidence + private-component reachability)
python3 -m intentchain samples/vuln-app/AndroidManifest.xml --src samples/vuln-app/src

# Cross-app deep-link collision analysis
python3 -m intentchain samples/vuln-app/AndroidManifest.xml \
                       samples/rival-app/AndroidManifest.xml \
                       --src samples/vuln-app/src

# Machine-readable / CI gate
python3 -m intentchain AndroidManifest.xml --src src --format sarif -o report.sarif
python3 -m intentchain AndroidManifest.xml --fail-on high   # exit 1 if high+
```

No installation or dependencies: Python 3.10+ standard library only.
`pip install .` also works and provides the `intentchain` command.

## Example output (bundled synthetic samples)

```text
Android Intent Chain & Deep-Link Collision Auditor
packages=['com.example.vaultpay', 'com.example.rivalpay'] components=9 exported=6 private=3 deep_links=3
findings=11 by_severity={'info': 0, 'low': 3, 'medium': 2, 'high': 4, 'critical': 2} max_score=100

[CRITICAL 100] deeplink-webview-bridge-chain: Exported entry reaches WebView JS bridge
  component: com.example.vaultpay.WebActivity  package: com.example.vaultpay
  -> external link/intent -> com.example.vaultpay.WebActivity
  -> sink: Intent-supplied URL loaded into WebView (samples/vuln-app/src/WebActivity.java:15)
  -> sink: JavaScript bridge exposed to WebView content (samples/vuln-app/src/WebActivity.java:14)
  -> attacker-controlled page can call the native JS bridge

[CRITICAL 100] intent-redirection-chain: Intent redirection chain into private components
  component: com.example.vaultpay.RouterActivity  package: com.example.vaultpay
  -> any app / adb -> com.example.vaultpay.RouterActivity (activity, exported)
  -> sink: Nested Intent taken from extras (samples/vuln-app/src/RouterActivity.java:11)
  -> reaches private: com.example.vaultpay.AdminActivity, com.example.vaultpay.TransferActivity, ...

[HIGH 65] deeplink-collision: Deep-link collision on vaultpay://open across 2 apps
  -> com.example.vaultpay claims vaultpay://open/reset via ...RouterActivity
  -> com.example.rivalpay claims vaultpay://open/reset via ...CatchActivity
```

The hardened sample (`samples/safe-app`, verified App Link + private
internals) reports `findings=0`.

## What it checks

| Rule | Meaning |
|---|---|
| `intent-redirection-chain` | Exported entry forwards a nested/parsed/component-from-extra intent; lists private components it can reach |
| `deeplink-webview-bridge-chain` | Exported/BROWSABLE entry reaches `loadUrl(intent data)`, JS bridge, file-access or SSL-proceed sinks |
| `deeplink-hijack-surface` | Custom scheme, unverified App Link, wildcard host, sensitive path, BROWSABLE reach |
| `deeplink-collision` | Same scheme+host claimed by 2+ packages |
| `provider-exposure` | Exported content provider, missing read/write permissions, `grantUriPermissions` |
| `exported-weak-permission` | Exported component guarded by normal/dangerous-level permission |
| `exported-unprotected` | Exported component with no permission (incl. pre-Android-12 implicit export) |
| `pendingintent-mutable`, `grant-uri`, `ssl-proceed`, … | Standalone code sinks with exported/private context |

Manifest handling covers explicit vs implicit `exported` (targetSdk < 31
intent-filter rule, old provider default), `activity-alias`, permission
protection levels, `autoVerify`, and scheme/host/port/path/mime data filters.

## Samples & tests

`samples/` contains three synthetic apps (vulnerable, scheme-rival, hardened)
— no real targets. Run the suite:

```bash
python3 -m unittest discover -s tests -v   # 28 tests
```

## Scope & ethics

Static analysis of files you already hold, for authorized security research,
app hardening and bug-bounty work within program scope. It never touches a
device or a live target.

## Who is this for

Mobile pentesters and Android appsec engineers who need scored, evidence-backed intent attack chains instead of a flat exported-components list.

**Keywords:** Android intent redirection, deep-link hijacking, exported components, Android app security, mobile pentesting, OWASP MASVS, intent injection, app link verification.

Built by Priyanshu Kumar Thakur — https://gravion-ux.github.io/portfolio/

## License

MIT — Priyanshu Kumar Thakur
