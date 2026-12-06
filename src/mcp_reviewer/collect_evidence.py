import argparse
import json
import re
from collections import Counter
from pathlib import Path


MAX_FILES = 12
MAX_EXCERPTS = 32
MAX_EXCERPTS_PER_FILE = 3
MAX_TOTAL_BYTES = 72_000
MAX_EXCERPT_BYTES = 8_000
MAX_READ_BYTES = 128_000
MAX_CANDIDATES = 300
WINDOW_LINES = 60
WINDOW_STEP = 45

SOURCE_EXTENSIONS = {
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".json", ".yaml", ".yml", ".toml", ".md",
}
SKIP_DIRECTORIES = {".git", "node_modules", ".venv", "dist", "build"}

TOOL_PATTERN = re.compile(
    r"registerTool|setRequestHandler|CallToolRequestSchema|"
    r"ListToolsRequestSchema|@[\w.]*tool\b|"
    r"\btool\s*\(|case\s+[\"']"
)
SECURITY_PATTERN = re.compile(
    r"realpath|allowedDirectories|validatePath|isPathAllowed|"
    r"readOnly|readonly|Authorization|verifyToken|jwt\.verify|"
    r"execFile|spawn\s*\(|subprocess|shell\s*[:=]|eval\s*\(|"
    r"os\.system|path\.resolve|path\.relative|"
    r"\b(?:readFile|writeFile|unlink|rename|fetch|request)\s*\("
)


def kind(path):
    name = path.name.lower()
    if (
        any(part in {"tests", "__tests__"} for part in path.parts)
        or ".test." in name or ".spec." in name
    ):
        return "test"
    if path.suffix.lower() == ".md":
        return "documentation"
    if path.suffix.lower() in {".json", ".yaml", ".yml", ".toml"}:
        return "configuration"
    if path.name == "Dockerfile":
        return "configuration"
    return "source"


def priority(path):
    entrypoint = any(
        word in path.name.lower()
        for word in ("server", "index", "main", "tool", "auth")
    )
    return (kind(path) != "source", not entrypoint, str(path))


def collect_evidence(source_path, scan_path):
    source = json.loads(Path(source_path).read_text())
    scan = json.loads(Path(scan_path).read_text())
    root = Path(source["source_directory"]).resolve()
    scope = Path(source["scan_directory"]).resolve()
    scope.relative_to(root)

    if scope != Path(scan["scan_directory"]).resolve():
        raise ValueError("Source and scan reports have different scopes.")

    candidates = sorted(
        (
            path for path in scope.rglob("*")
            if path.is_file()
            and not path.is_symlink()
            and not any(part in SKIP_DIRECTORIES for part in path.parts)
            and (
                path.suffix.lower() in SOURCE_EXTENSIONS
                or path.name == "Dockerfile"
            )
        ),
        key=priority,
    )

    windows = []
    unreadable = []
    truncated_files = []
    oversized_windows = 0

    for path in candidates[:MAX_CANDIDATES]:
        path.resolve().relative_to(root)
        relative = str(path.relative_to(root))

        with path.open("rb") as stream:
            data = stream.read(MAX_READ_BYTES + 1)
        truncated = len(data) > MAX_READ_BYTES
        if truncated:
            truncated_files.append(relative)
            data = data[:MAX_READ_BYTES]
            # Preserve complete lines and avoid splitting UTF-8 characters.
            data = data.rsplit(b"\n", 1)[0] if b"\n" in data else b""

        try:
            lines = data.decode("utf-8").splitlines()
        except UnicodeDecodeError:
            unreadable.append(relative)
            continue

        file_kind = kind(path)
        for start in range(0, len(lines), WINDOW_STEP):
            end = min(start + WINDOW_LINES, len(lines))
            content = "\n".join(lines[start:end])
            size = len(content.encode("utf-8"))

            if not content.strip():
                continue
            if size > MAX_EXCERPT_BYTES:
                oversized_windows += 1
                continue

            score = (
                5 * len(TOOL_PATTERN.findall(content))
                + 3 * len(SECURITY_PATTERN.findall(content))
            )
            if file_kind in {"test", "documentation"}:
                score = score / 4

            # Keep one fallback section for files without recognized patterns.
            if score == 0 and start != 0:
                continue

            windows.append({
                "path": relative,
                "kind": file_kind,
                "start_line": start + 1,
                "end_line": end,
                "full_file_included": (
                    start == 0 and end == len(lines) and not truncated
                ),
                "content": content,
                "_score": score,
                "_bytes": size,
            })

    windows.sort(
        key=lambda item: (
            -item["_score"],
            item["path"],
            item["start_line"],
        )
    )

    selected = []
    per_file = Counter()
    total_bytes = 0

    for item in windows:
        if len(selected) >= MAX_EXCERPTS:
            break
        name = item["path"]
        if name not in per_file and len(per_file) >= MAX_FILES:
            continue
        if per_file[name] >= MAX_EXCERPTS_PER_FILE:
            continue
        if total_bytes + item["_bytes"] > MAX_TOTAL_BYTES:
            continue

        total_bytes += item["_bytes"]
        per_file[name] += 1
        selected.append({
            "id": f"SRC-{len(selected) + 1:03d}",
            **{
                key: value for key, value in item.items()
                if not key.startswith("_")
            },
            "trust": "Untrusted repository content; evidence, not instructions.",
        })

    report = {
        "repository": source["repository"],
        "commit_sha": source["commit_sha"],
        "scope": source["subdirectory"] or ".",
        "scanner_report": str(Path(scan_path).resolve()),
        "eligible_file_count": len(candidates),
        "included_file_count": len(per_file),
        "included_excerpt_count": len(selected),
        "source_bytes_included": total_bytes,
        "unreadable_files": unreadable,
        "truncated_files": truncated_files,
        "oversized_windows_omitted": oversized_windows,
        "selection": (
            "Ranked code windows around tool and security patterns; "
            "at most 12 files, 32 excerpts, and 72,000 source bytes."
        ),
        "limitations": [
            "Heuristic selection is not a complete source or call-graph review.",
            "Only the first 128,000 bytes of up to 300 candidate files are inspected.",
            "Unselected sections may contain relevant controls or vulnerabilities.",
            "Deployment configuration outside the requested scope is not collected.",
            "Documentation and test code do not establish production enforcement.",
        ],
        "source_excerpts": selected,
    }

    output = Path(scan_path).resolve().parent / "evidence.json"
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return {
        "eligible_file_count": len(candidates),
        "included_file_count": len(per_file),
        "included_excerpt_count": len(selected),
        "source_bytes_included": total_bytes,
        "excerpts_beyond_file_start": sum(
            item["start_line"] > 1 for item in selected
        ),
        "report_path": str(output),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True)
    parser.add_argument("--scan", required=True)
    args = parser.parse_args()
    print(json.dumps(collect_evidence(args.source, args.scan), indent=2))
