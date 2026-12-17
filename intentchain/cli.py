"""CLI entry point."""
import argparse
import sys

from .core import SEVERITY_ORDER, analyse, load_manifest, scan_source_dir
from .report import render_json, render_markdown, render_sarif, render_text

RENDERERS = {"text": render_text, "json": render_json,
             "markdown": render_markdown, "sarif": render_sarif}


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="intentchain",
        description="Android intent-redirection chain + deep-link collision auditor "
                    "(offline, static, decoded manifests + optional source).")
    ap.add_argument("manifests", nargs="+",
                    help="decoded AndroidManifest.xml file(s); pass 2+ for collision analysis")
    ap.add_argument("--src", action="append", default=[],
                    help="source dir/file (.java/.kt/.smali) for sink scanning; repeatable")
    ap.add_argument("--format", choices=sorted(RENDERERS), default="text")
    ap.add_argument("--fail-on", choices=sorted(SEVERITY_ORDER), default=None,
                    help="exit 1 if any finding is at or above this severity")
    ap.add_argument("-o", "--output", help="write report to this file instead of stdout")
    args = ap.parse_args(argv)

    try:
        apps = [load_manifest(m) for m in args.manifests]
    except (OSError, Exception) as exc:  # parse/IO errors: clean message
        print(f"error: cannot read manifest: {exc}", file=sys.stderr)
        return 2
    sinks = {}
    for src in args.src:
        for cls, found in scan_source_dir(src).items():
            sinks.setdefault(cls, []).extend(found)
    findings = analyse(apps, sinks)
    report = RENDERERS[args.format](apps, findings)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
    else:
        sys.stdout.write(report)
    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
