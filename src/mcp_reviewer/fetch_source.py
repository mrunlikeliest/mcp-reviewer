import argparse
import json
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from urllib.request import urlopen

from .resolve_source import resolve_source


MAX_DOWNLOAD = 50 * 1024 * 1024
MAX_EXPANDED = 250 * 1024 * 1024
MAX_ENTRIES = 20_000


def fetch_source(repository_url, requested_ref=None, subdirectory=None):
    source = resolve_source(repository_url, requested_ref, subdirectory)

    workspace = Path(".review-work").resolve()
    workspace.mkdir(exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix="source-", dir=workspace))
    archive = run / "source.zip"
    destination = run / "repository"

    try:
        url = (
            f"https://codeload.github.com/{source['repository']}"
            f"/zip/{source['commit_sha']}"
        )

        downloaded = 0
        with urlopen(url, timeout=30) as response, archive.open("wb") as output:
            while chunk := response.read(1024 * 1024):
                downloaded += len(chunk)
                if downloaded > MAX_DOWNLOAD:
                    raise ValueError("Archive exceeds the 50 MiB download limit.")
                output.write(chunk)

        destination.mkdir()
        roots = set()
        written = 0
        seen = set()

        with zipfile.ZipFile(archive) as bundle:
            entries = bundle.infolist()
            if len(entries) > MAX_ENTRIES:
                raise ValueError("Archive exceeds the entry limit.")
            if sum(item.file_size for item in entries) > MAX_EXPANDED:
                raise ValueError("Archive exceeds the 250 MiB expanded limit.")

            for item in entries:
                name = item.orig_filename
                path = PurePosixPath(name)
                mode = item.external_attr >> 16

                if (
                    path.is_absolute()
                    or ".." in path.parts
                    or "\\" in name
                    or any(ord(character) < 32 for character in name)
                    or not path.parts
                ):
                    raise ValueError("Archive contains an unsafe path.")

                if stat.S_ISLNK(mode):
                    raise ValueError("Symbolic links are not supported yet.")

                roots.add(path.parts[0])
                if len(roots) != 1:
                    raise ValueError("Archive must have one repository root.")

                relative = Path(*path.parts[1:])
                target = destination / relative

                if item.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue

                if len(path.parts) < 2 or relative in seen:
                    raise ValueError("Archive contains an invalid or duplicate file.")
                seen.add(relative)

                target.parent.mkdir(parents=True, exist_ok=True)
                with bundle.open(item) as incoming, target.open("xb") as output:
                    while chunk := incoming.read(1024 * 1024):
                        written += len(chunk)
                        if written > MAX_EXPANDED:
                            raise ValueError("Expanded source exceeds size limit.")
                        output.write(chunk)

        scan_path = destination
        if source["subdirectory"]:
            scan_path = destination / source["subdirectory"]

        if not scan_path.is_dir():
            raise ValueError("Requested subdirectory does not exist.")

        archive.unlink()
        source["source_directory"] = str(destination)
        source["scan_directory"] = str(scan_path)
        (run / "source.json").write_text(
            json.dumps(source, indent=2), encoding="utf-8"
        )
        return source

    except Exception:
        shutil.rmtree(run, ignore_errors=True)
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-url", required=True)
    parser.add_argument("--ref")
    parser.add_argument("--subdirectory")
    args = parser.parse_args()

    result = fetch_source(args.repo_url, args.ref, args.subdirectory)
    print(json.dumps(result, indent=2))
