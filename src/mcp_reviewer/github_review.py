import argparse
import html
import json
import re
import subprocess

from .extract_request import extract_request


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

    lines.extend(["", "Security scanning is not connected yet."])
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
