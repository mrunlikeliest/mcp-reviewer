import argparse
import hashlib
import json
import re
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def evaluate_policy(source_path: str, scan_path: str) -> dict:
    policy_path = PROJECT_ROOT / "policies/mcp-baseline.json"
    policy_bytes = policy_path.read_bytes()
    policy = json.loads(policy_bytes)
    source = json.loads(Path(source_path).read_text())
    scan = json.loads(Path(scan_path).read_text())

    expected = Path(source["scan_directory"]).resolve()
    actual = Path(scan["scan_directory"]).resolve()
    if expected != actual:
        raise ValueError("Source metadata and scanner report refer to different directories.")

    if not re.fullmatch(r"[0-9a-f]{40}", source["commit_sha"]):
        raise ValueError("Source metadata does not contain a valid commit SHA.")

    evidence = {
        "source": {
            "repository": source["repository"],
            "commit_sha": source["commit_sha"],
            "subdirectory": source["subdirectory"],
        },
        "scan": {
            "status": scan["status"],
            "files_scanned": scan["files_scanned"],
            "finding_count": scan["finding_count"],
            "error_count": scan["error_count"],
            "semgrep_version": scan["semgrep_version"],
            "ruleset": scan["ruleset"],
        },
    }

    results = []
    for control in policy["controls"]:
        result = {
            "control_id": control["id"],
            "title": control["title"],
            "status": "needs_review",
            "reason": "Required evidence has not yet been assessed.",
            "evidence_ids": [],
            "evidence_required": control["evidence_required"],
        }

        if control["id"] == "MCP-001":
            result["evidence_ids"] = ["source", "scan"]
            if (
                scan["status"] == "completed"
                and scan["files_scanned"] > 0
                and scan["error_count"] == 0
            ):
                result["status"] = "pass"
                result["reason"] = (
                    "Commit, policy version, scan scope, and scanner diagnostics "
                    "are recorded. This passes provenance reporting only."
                )
            else:
                result["reason"] = (
                    "Commit and scan scope are recorded, but scan coverage "
                    "is incomplete or the scan failed."
                )

        if control["id"] == "MCP-003":
            result["evidence_ids"] = ["scan"]
            result["reason"] = (
                "Scanner findings require contextual validation."
                if scan["finding_count"]
                else "No scanner findings alone cannot establish input safety."
            )

        results.append(result)

    statuses = {item["status"] for item in results}
    overall = (
        "fail" if "fail" in statuses
        else "needs_review" if "needs_review" in statuses
        else "pass" if "pass" in statuses
        else "needs_review"
    )

    report = {
        "policy_id": policy["id"],
        "policy_version": policy["version"],
        "policy_sha256": hashlib.sha256(policy_bytes).hexdigest(),
        "commit_sha": source["commit_sha"],
        "overall_status": overall,
        "limitations": [
            "Only provenance and scanner-summary evidence are assessed here.",
            "Scanner exclusions have not been independently inventoried.",
            "Source-context AI review has not run.",
            "Runtime and deployment controls have not been tested.",
        ],
        "evidence": evidence,
        "controls": results,
    }

    output = Path(scan_path).resolve().parent / "policy.json"
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return {"overall_status": overall, "report_path": str(output)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True)
    parser.add_argument("--scan", required=True)
    args = parser.parse_args()

    print(json.dumps(evaluate_policy(args.source, args.scan), indent=2))
