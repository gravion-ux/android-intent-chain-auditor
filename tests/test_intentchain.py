import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from intentchain import (analyse, find_collisions, load_manifest,  # noqa: E402
                         parse_manifest, scan_source_dir, scan_source_text, summary)
from intentchain.report import render_json, render_markdown, render_sarif, render_text  # noqa: E402

VULN = ROOT / "samples/vuln-app/AndroidManifest.xml"
RIVAL = ROOT / "samples/rival-app/AndroidManifest.xml"
SAFE = ROOT / "samples/safe-app/AndroidManifest.xml"
SRC = ROOT / "samples/vuln-app/src"

HDR = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
       'package="com.t.app"><uses-sdk android:targetSdkVersion="{sdk}"/>'
       '<application>{body}</application></manifest>')


def manifest(body, sdk=34):
    return parse_manifest(HDR.format(sdk=sdk, body=body))


class ManifestTests(unittest.TestCase):
    def test_package_and_components(self):
        app = load_manifest(VULN)
        self.assertEqual(app.package, "com.example.vaultpay")
        self.assertEqual(len(app.components), 8)
        self.assertEqual(len(app.private), 3)

    def test_relative_name_expanded(self):
        app = load_manifest(VULN)
        self.assertIn("com.example.vaultpay.RouterActivity",
                      [c.name for c in app.components])

    def test_implicit_exported_pre31(self):
        app = manifest('<activity android:name=".A"><intent-filter>'
                       '<action android:name="android.intent.action.VIEW"/>'
                       '</intent-filter></activity>', sdk=30)
        self.assertTrue(app.components[0].exported)
        self.assertFalse(app.components[0].exported_explicit)

    def test_no_implicit_exported_31plus(self):
        app = manifest('<activity android:name=".A"><intent-filter>'
                       '<action android:name="android.intent.action.VIEW"/>'
                       '</intent-filter></activity>', sdk=31)
        self.assertFalse(app.components[0].exported)

    def test_provider_old_sdk_default(self):
        app = manifest('<provider android:name=".P" android:authorities="com.t.p"/>', sdk=16)
        self.assertTrue(app.components[0].exported)

    def test_deep_link_parsed(self):
        app = load_manifest(VULN)
        router = [c for c in app.components if c.short == "RouterActivity"][0]
        self.assertEqual(router.links[0].uri, "vaultpay://open/reset")
        self.assertTrue(router.browsable)

    def test_permission_levels(self):
        app = load_manifest(VULN)
        self.assertEqual(app.permissions_defined["com.example.vaultpay.OPEN"], "normal")


class SinkTests(unittest.TestCase):
    def test_nested_intent_sink_deduped(self):
        sinks = scan_source_text(
            'Intent n = (Intent) getIntent().getParcelableExtra("next");', "A.java")
        self.assertEqual([s.rule for s in sinks], ["intent-forwarding"])

    def test_parse_uri_and_component_extra(self):
        rules = {s.rule for s in scan_source_text(
            'Intent i = Intent.parseUri(s, 0);\n'
            'i.setClassName(pkg, getIntent().getStringExtra("cls"));')}
        self.assertEqual(rules, {"intent-parse-uri", "component-from-extra"})

    def test_webview_sinks(self):
        sinks = scan_source_dir(SRC)
        rules = {s.rule for s in sinks["WebActivity"]}
        self.assertTrue({"js-bridge", "webview-load-intent-data",
                         "webview-file-access"} <= rules)

    def test_pendingintent_mutable(self):
        rules = {s.rule for s in scan_source_text(
            "PendingIntent.getBroadcast(c, 0, i, PendingIntent.FLAG_MUTABLE);")}
        self.assertIn("pendingintent-mutable", rules)

    def test_clean_source_no_sinks(self):
        self.assertEqual(scan_source_text("int x = 1 + 2;"), [])


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        self.app = load_manifest(VULN)
        self.findings = analyse([self.app], scan_source_dir(SRC))
        self.rules = [f.rule for f in self.findings]

    def test_redirection_chain_critical_reaches_private(self):
        chain = [f for f in self.findings if f.rule == "intent-redirection-chain"][0]
        self.assertEqual(chain.severity, "critical")
        self.assertIn("AdminActivity", " ".join(chain.chain))

    def test_webview_bridge_chain(self):
        f = [x for x in self.findings if x.rule == "deeplink-webview-bridge-chain"][0]
        self.assertGreaterEqual(f.score, 80)
        self.assertIn("JS bridge", " ".join(f.chain))

    def test_hijack_custom_scheme_sensitive(self):
        f = [x for x in self.findings if x.rule == "deeplink-hijack-surface"
             and "vaultpay" in x.title][0]
        self.assertEqual(f.severity, "high")

    def test_provider_exposure(self):
        self.assertIn("provider-exposure", self.rules)

    def test_weak_permission(self):
        self.assertIn("exported-weak-permission", self.rules)

    def test_safe_app_clean(self):
        self.assertEqual(analyse([load_manifest(SAFE)]), [])

    def test_collision_across_apps(self):
        findings = find_collisions([self.app, load_manifest(RIVAL)])
        self.assertEqual(len(findings), 1)
        self.assertIn("vaultpay://open", findings[0].title)
        self.assertEqual(findings[0].severity, "high")

    def test_no_collision_single_app(self):
        self.assertEqual(find_collisions([self.app]), [])

    def test_findings_sorted_by_score(self):
        scores = [f.score for f in self.findings]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_summary(self):
        s = summary([self.app], self.findings)
        self.assertEqual(s["exported"], 5)
        self.assertGreater(s["max_score"], 0)


class ReportAndCliTests(unittest.TestCase):
    def setUp(self):
        self.apps = [load_manifest(VULN), load_manifest(RIVAL)]
        self.findings = analyse(self.apps, scan_source_dir(SRC))

    def test_json_report(self):
        data = json.loads(render_json(self.apps, self.findings))
        self.assertEqual(data["summary"]["findings"], len(self.findings))

    def test_markdown_and_text(self):
        self.assertIn("Intent redirection", render_markdown(self.apps, self.findings))
        self.assertIn("CRITICAL", render_text(self.apps, self.findings))

    def test_sarif_shape(self):
        data = json.loads(render_sarif(self.apps, self.findings))
        self.assertEqual(data["version"], "2.1.0")
        self.assertTrue(data["runs"][0]["results"])

    def test_cli_fail_on_and_json(self):
        proc = subprocess.run(
            [sys.executable, "-m", "intentchain", str(VULN), "--src", str(SRC),
             "--format", "json", "--fail-on", "critical"],
            cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("intent-redirection-chain", proc.stdout)

    def test_cli_safe_exit_zero(self):
        proc = subprocess.run([sys.executable, "-m", "intentchain", str(SAFE)],
                              cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("findings=0", proc.stdout)

    def test_cli_missing_file_exit_2(self):
        proc = subprocess.run([sys.executable, "-m", "intentchain", "nope.xml"],
                              cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
