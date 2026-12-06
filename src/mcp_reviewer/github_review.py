import argparse
import html
import json
import re
import subprocess
from pathlib import Path
from urllib.parse import quote

from .extract_request import extract_request
from .fetch_source import fetch_source
from .scan_source import scan_source
from .evaluate_policy import evaluate_policy
from .collect_evidence import collect_evidence
from .review_policy_ai import review_policy



def github_api(endpoint: str, payload: dict | None = None):
    command = ["gh", "api", endpoint]
    if payload is not None:
        command.extend(["--method", "POST", "--input", "-"])

    result = subprocess.run(
        command,
        input=json.dumps(payload) if payload is not None else None,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return json.loads(result.stdout)


def cell(value: str | None) -> str:
    if not value:
        return "Not specified"
    value = html.escape(value)
    value = re.sub(r"([\\`*_\[\]{}()!])", r"\\\1", value)
    return (
        value.replace("|", "&#124;")
        .replace("\r", "")
        .replace("\n", "<br>")
        .replace("@", "@\u200b")
    )



def append_scan(lines, request):
    source = fetch_source(
        request.repository_url,
        request.requested_ref,
        request.subdirectory,
    )
    scan = scan_source(source["scan_directory"])

    lines.extend([
        "",
        "## Static security scan",
        "",
        f"Reviewed commit: [{source['commit_sha']}]({source['commit_url']})",
        "",
        "| Check | Result |",
        "| --- | --- |",
        f"| Scan status | {cell(scan['status'])} |",
        f"| Scope | {cell(source['subdirectory'] or 'Repository root')} |",
        f"| Semgrep version | {cell(scan['semgrep_version'])} |",
        f"| Ruleset | {cell(scan['ruleset'])} |",
        f"| Files scanned | {scan['files_scanned']} |",
        f"| Findings | {scan['finding_count']} |",
        f"| Errors / warnings | {scan['error_count']} |",
        "",
    ])

    if scan["findings"]:
        lines.extend([
            "### Findings",
            "",
            "| Severity | Rule | Location | Description |",
            "| --- | --- | --- | --- |",
        ])
        for finding in scan["findings"][:20]:
            extra = finding.get("extra", {})
            location = (
                f"{finding.get('path', 'Unknown')}:"
                f"{finding.get('start', {}).get('line', '?')}"
            )
            lines.append(
                f"| {cell(extra.get('severity'))} "
                f"| {cell(finding.get('check_id'))} "
                f"| {cell(location)} "
                f"| {cell(extra.get('message'))} |"
            )
        if scan["finding_count"] > 20:
            lines.extend(["", "Showing the first 20 findings."])
    else:
        lines.append("No findings were reported by this ruleset.")

    if scan["errors"]:
        lines.extend(["", "### Scan errors / warnings", ""])
        for error in scan["errors"][:5]:
            lines.append(f"- {cell(error.get('message', str(error)))}")
        if scan["error_count"] > 5:
            lines.append("- Additional diagnostics are in the saved report.")

    if scan["status"] != "completed":
        lines.extend([
            "",
            "**Scan coverage is incomplete. This result requires review.**",
        ])

    append_policy(lines, request, source, scan)




def policy_citations(proposal, source):
    if not proposal or not proposal["citations"]:
        return "No cited evidence"

    references = []
    for citation in proposal["citations"][:3]:
        path = citation.get("path")
        start = citation.get("start_line")
        end = citation.get("end_line")

        if path and start is not None and end is not None:
            url = (
                f"{source['repository_url']}/blob/"
                f"{source['commit_sha']}/{quote(path, safe='/')}"
                f"#L{start}-L{end}"
            )
            kind = citation.get("kind", "source")
            label = cell(f"{kind}: {path}:{start}-{end}")
            references.append(f"[{label}]({url})")
        else:
            references.append(cell(citation["evidence_id"]))

    return "; ".join(references)


def append_policy(lines, request, source, scan):
    source_path = str(
        Path(source["source_directory"]).parent / "source.json"
    )
    baseline_result = evaluate_policy(source_path, scan["report_path"])
    baseline = json.loads(
        Path(baseline_result["report_path"]).read_text()
    )

    ai = None
    try:
        evidence = collect_evidence(source_path, scan["report_path"])
        ai_result = review_policy(evidence["report_path"], request.purpose)
        ai = json.loads(Path(ai_result["report_path"]).read_text())
    except Exception as error:
        print(
            f"AI policy assessment failed: {type(error).__name__}",
            file=__import__("sys").stderr,
        )

    proposals = {
        item["control_id"]: item
        for item in (ai["assessments"] if ai else [])
    }

    lines.extend([
        "",
        "## Policy assessment",
        "",
        f"Policy: {cell(baseline['policy_id'])} v{cell(baseline['policy_version'])}",
        f"Overall status: **{cell(baseline['overall_status'])}**",
        "",
        "AI proposals are advisory and do not override validated results.",
        "",
        "| Control | Validated status | AI proposal | Evidence | Reason / missing evidence |",
        "| --- | --- | --- | --- | --- |",
    ])

    for control in baseline["controls"]:
        proposal = proposals.get(control["control_id"])
        proposed = proposal["proposed_status"] if proposal else "Not assessed"
        reason = proposal["rationale"] if proposal else control["reason"]
        missing = (
            proposal["missing_evidence"]
            if proposal else []
        )
        if missing and control["status"] != "pass":
            reason += " Missing: " + "; ".join(missing[:3])

        lines.append(
            f"| {cell(control['control_id'] + ': ' + control['title'])} "
            f"| {cell(control['status'])} "
            f"| {cell(proposed)} "
            f"| {policy_citations(proposal, source)} "
            f"| {cell(reason[:1200])} |"
        )

    if ai:
        rejected = len(ai.get("validation_errors", []))
        lines.extend([
            "",
            f"Controls downgraded for invalid evidence citations: {rejected}.",
        ])
    else:
        lines.extend([
            "",
            "**AI assessment did not complete. Policy review remains incomplete.**",
        ])

    lines.extend([
        "",
        "Source excerpts are limited. Runtime and deployment testing have not run.",
    ])


def review_pr(repo: str, number: int):
    if not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError("Expected repository in owner/name format.")
    if number < 1:
        raise ValueError("PR number must be positive.")

    pr = github_api(f"repos/{repo}/pulls/{number}")
    if pr["state"] != "open":
        raise ValueError("Review requires an open PR.")

    text = f"PR title: {pr['title']}\n\n{pr.get('body') or ''}"
    request = extract_request(text)

    rows = [
        ("Server", request.server_name),
        ("Source repository", request.repository_url),
        ("Purpose", request.purpose),
        ("Subdirectory", request.subdirectory),
        ("Requested version", request.requested_ref),
    ]

    lines = [
        "## MCP request extraction",
        "",
        "| Field | Extracted value |",
        "| --- | --- |",
        *[f"| {label} | {cell(value)} |" for label, value in rows],
        "",
    ]

    if request.clarification_needed:
        lines.append("**Clarification required before scanning:**")
        lines.append("")
        lines.extend(
            f"- {cell(question)}"
            for question in request.clarification_needed
        )
    else:
        lines.append("**Request details extracted successfully.**")

    if request.clarification_needed:
        lines.extend(["", "Scanning paused until the request is clarified."])
    else:
        append_scan(lines, request)
    github_api(
        f"repos/{repo}/issues/{number}/comments",
        {"body": "\n".join(lines)},
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pr", required=True, type=int)
    args = parser.parse_args()
    review_pr(args.repo, args.pr)
