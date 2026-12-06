import argparse
import json
import re
import subprocess
from pathlib import PurePosixPath
from urllib.parse import quote


def github_get(endpoint: str) -> dict:
    result = subprocess.run(
        ["gh", "api", "--hostname", "github.com", endpoint],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return json.loads(result.stdout)


def resolve_source(
    repository_url: str,
    requested_ref: str | None = None,
    subdirectory: str | None = None,
) -> dict:
    match = re.fullmatch(
        r"https://github\.com/([A-Za-z0-9-]+)/([A-Za-z0-9_.-]+)/?",
        repository_url,
    )
    if not match:
        raise ValueError("Expected https://github.com/owner/repository")

    owner, name = match.groups()
    if name.endswith(".git"):
        name = name[:-4]
    slug = f"{owner}/{name}"

    if subdirectory:
        path = PurePosixPath(subdirectory)
        if (
            path.is_absolute()
            or ".." in path.parts
            or "\\" in subdirectory
            or any(ord(character) < 32 for character in subdirectory)
        ):
            raise ValueError("Subdirectory must stay inside the repository.")
        subdirectory = str(path)

    metadata = github_get(f"repos/{slug}")
    if metadata.get("private") is not False:
        raise ValueError("Only public source repositories are supported.")

    ref = requested_ref or metadata["default_branch"]
    if not ref.strip() or len(ref) > 256:
        raise ValueError("Invalid branch, tag, or commit.")

    commit = github_get(f"repos/{slug}/commits/{quote(ref, safe='')}")
    sha = commit["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("GitHub returned an unexpected commit identifier.")

    canonical_slug = metadata["full_name"]
    return {
        "repository": canonical_slug,
        "repository_url": f"https://github.com/{canonical_slug}",
        "resolved_ref": ref,
        "commit_sha": sha,
        "commit_url": f"https://github.com/{canonical_slug}/commit/{sha}",
        "subdirectory": subdirectory,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-url", required=True)
    parser.add_argument("--ref")
    parser.add_argument("--subdirectory")
    args = parser.parse_args()

    try:
        source = resolve_source(
            args.repo_url,
            args.ref,
            args.subdirectory,
        )
        print(json.dumps(source, indent=2))
    except subprocess.CalledProcessError:
        parser.exit(
            1,
            "GitHub lookup failed. Check the repository, version, and gh authentication.\n",
        )
    except (ValueError, KeyError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"Source resolution failed: {error}\n")
