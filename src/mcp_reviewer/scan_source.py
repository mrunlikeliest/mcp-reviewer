import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def scan_source(directory: str) -> dict:
    target = Path(directory).resolve()
    if not target.is_dir():
        raise ValueError("Scan directory does not exist.")

    semgrep = PROJECT_ROOT / ".tools/semgrep/bin/semgrep"
    if not semgrep.is_file():
        raise ValueError("Install Semgrep in .tools/semgrep first.")

    workspace = PROJECT_ROOT / ".review-work"
    workspace.mkdir(exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix="scan-", dir=workspace))
    raw_path = run / "semgrep.json"
    report_path = run / "report.json"

    # Do not pass the reviewer's API tokens to the scanner.
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in {
            "OPENAI_API_KEY", "OPENAI_ADMIN_KEY",
            "GH_TOKEN", "GITHUB_TOKEN",
        } and not key.startswith("SEMGREP_")
    }
    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"

    version = subprocess.run(
        [str(semgrep), "--version"],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
        env=env,
    ).stdout.strip()

    command = [
        str(semgrep), "scan",
        "--config", "p/security-audit",
        "--oss-only",
        "--metrics=off",
        "--disable-version-check",
        "--disable-nosem",
        "--no-git-ignore",
        "--jobs", "2",
        "--timeout", "5",
        "--json",
        "--output", str(raw_path),
        str(target),
    ]

    errors = []
    exit_code = None
    with (
        (run / "stdout.log").open("w") as stdout,
        (run / "stderr.log").open("w") as stderr,
    ):
        try:
            process = subprocess.run(
                command,
                cwd=PROJECT_ROOT,
                env=env,
                stdout=stdout,
                stderr=stderr,
                timeout=300,
            )
            exit_code = process.returncode
        except subprocess.TimeoutExpired:
            errors.append({"message": "Semgrep exceeded the 300-second limit."})

    raw = {}
    try:
        raw = json.loads(raw_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Expected a JSON object.")
    except (OSError, ValueError) as error:
        raw = {}
        errors.append({"message": f"Could not read scanner output: {error}"})

    errors.extend(raw.get("errors", []))
    findings = raw.get("results", [])
    scanned = raw.get("paths", {}).get("scanned", [])

    if exit_code != 0 or not scanned:
        status = "failed"
        if not scanned:
            errors.append({"message": "No files were reported as scanned."})
    elif errors:
        status = "partial"
    else:
        status = "completed"

    report = {
        "status": status,
        "semgrep_version": version,
        "ruleset": "p/security-audit",
        "scan_directory": str(target),
        "exit_code": exit_code,
        "files_scanned": len(scanned),
        "finding_count": len(findings),
        "error_count": len(errors),
        "findings": findings,
        "errors": errors,
        "raw_report": str(raw_path),
        "report_path": str(report_path),
        "stderr_log": str(run / "stderr.log"),
    }
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory")
    args = parser.parse_args()

    result = scan_source(args.directory)
    summary = {
        key: value for key, value in result.items()
        if key not in {"findings", "errors"}
    }
    print(json.dumps(summary, indent=2))
    raise SystemExit(1 if result["status"] == "failed" else 0)
