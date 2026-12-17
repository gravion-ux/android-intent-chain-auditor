"""Report renderers: text, JSON, Markdown, SARIF."""
import json

from .core import summary


def render_text(apps, findings):
    s = summary(apps, findings)
    out = ["Android Intent Chain & Deep-Link Collision Auditor",
           f"packages={s['packages']} components={s['components']} "
           f"exported={s['exported']} private={s['private']} deep_links={s['deep_links']}",
           f"findings={s['findings']} by_severity={s['by_severity']} max_score={s['max_score']}",
           ""]
    for f in findings:
        out.append(f"[{f.severity.upper()} {f.score}] {f.rule}: {f.title}")
        out.append(f"  component: {f.component}  package: {f.package}")
        for step in f.chain:
            out.append(f"  -> {step}")
        if f.evidence:
            out.append(f"  evidence: {f.evidence}")
        out.append(f"  fix: {f.fix}")
    return "\n".join(out) + "\n"


def render_json(apps, findings):
    return json.dumps({"summary": summary(apps, findings),
                       "findings": [f.to_dict() for f in findings]}, indent=2) + "\n"


def render_markdown(apps, findings):
    s = summary(apps, findings)
    out = ["# Intent Chain Audit", "",
           f"- Packages: {', '.join(s['packages'])}",
           f"- Components: {s['components']} (exported {s['exported']}, private {s['private']})",
           f"- Deep links: {s['deep_links']}",
           f"- Findings: {s['findings']} {s['by_severity']}", ""]
    for f in findings:
        out += [f"## [{f.severity.upper()} {f.score}] {f.title}", "",
                f"- Rule: `{f.rule}`", f"- Component: `{f.component}`",
                "- Chain:"] + [f"  - {step}" for step in f.chain] + \
               [f"- Evidence: `{f.evidence}`", f"- Fix: {f.fix}", ""]
    return "\n".join(out)


def render_sarif(apps, findings):
    level = {"critical": "error", "high": "error", "medium": "warning",
             "low": "note", "info": "note"}
    rules, seen = [], set()
    for f in findings:
        if f.rule not in seen:
            seen.add(f.rule)
            rules.append({"id": f.rule, "name": f.rule,
                          "shortDescription": {"text": f.title}})
    return json.dumps({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {"name": "intentchain",
                                      "informationUri": "https://github.com/gravion-ux/android-intent-chain-auditor",
                                      "rules": rules}},
                  "results": [{"ruleId": f.rule, "level": level[f.severity],
                               "message": {"text": f"{f.title} | " + " -> ".join(f.chain)},
                               "properties": {"score": f.score, "component": f.component}}
                              for f in findings]}]}, indent=2) + "\n"
