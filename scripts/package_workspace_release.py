"""Package a reviewed Angular build and optional rendered public docs."""

import argparse
import hashlib
import json
import re
import zipfile
from pathlib import Path

MAX_BYTES = 64 * 1024 * 1024
MAX_FILES = 1024
DOCS_SUFFIXES = {
    ".html",
    ".json",
    ".example",
    ".yml",
    ".yaml",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".pdf",
}


def package(
    root: Path, output: Path, commit: str, docs_root: Path | None = None
) -> str:
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("invalid source commit")
    if root.is_symlink() or not root.is_dir():
        raise ValueError("invalid workspace directory")
    root = root.resolve()
    if output.resolve().is_relative_to(root):
        raise ValueError("output must be outside workspace")
    total = 0
    count = 0

    def collect(source: Path) -> dict[str, bytes]:
        nonlocal total, count
        result = {}
        for path in sorted(source.rglob("*")):
            if path.is_symlink():
                raise ValueError("release symlinks are not supported")
            rel = path.relative_to(source).as_posix()
            if any(
                not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*", part)
                for part in rel.split("/")
            ):
                raise ValueError("invalid release asset path")
            if path.is_dir():
                continue
            if not path.is_file() or path.suffix == ".map":
                raise ValueError("unexpected release asset")
            total += path.stat().st_size
            count += 1
            if total > MAX_BYTES or count > MAX_FILES:
                raise ValueError("release exceeds bounds")
            result[rel] = path.read_bytes()
        return result

    files = collect(root)
    docs = None
    if docs_root is not None:
        if docs_root.is_symlink() or not docs_root.is_dir():
            raise ValueError("invalid rendered docs directory")
        docs_root = docs_root.resolve()
        if (
            output.resolve().is_relative_to(docs_root)
            or docs_root.is_relative_to(root)
            or root.is_relative_to(docs_root)
        ):
            raise ValueError("release inputs and output must be disjoint")
        if any(name == "docs" or name.startswith("docs/") for name in files):
            raise ValueError("Workspace cannot own the public docs namespace")
        docs = collect(docs_root)
        if any(Path(name).suffix.lower() not in DOCS_SUFFIXES for name in docs):
            raise ValueError("unexpected rendered documentation asset")
        if not docs.get("index.html") or not docs.get("README.html"):
            raise ValueError("rendered documentation index missing")
    if not files.get("index.html") or not any(
        re.fullmatch(r"main-[A-Za-z0-9]+\.js", name) and data
        for name, data in files.items()
    ):
        raise ValueError("workspace index or main bundle missing")
    metadata = {
        "schema": 1,
        "source_commit": commit,
        "files": {
            name: hashlib.sha256(data).hexdigest() for name, data in files.items()
        },
    }
    if docs is not None:
        metadata["schema"] = 2
        metadata["docs"] = {
            name: hashlib.sha256(data).hexdigest() for name, data in docs.items()
        }
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED) as archive:

        def add(name, data):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED)

        add("WORKSPACE_RELEASE.json", json.dumps(metadata, sort_keys=True).encode())
        for name, data in files.items():
            add("browser/" + name, data)
        for name, data in (docs or {}).items():
            add("docs/" + name, data)
    return hashlib.sha256(output.read_bytes()).hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--docs-root", type=Path)
    args = parser.parse_args()
    print(package(args.root, args.output, args.commit, args.docs_root))
