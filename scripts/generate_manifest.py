#!/usr/bin/env python3
"""
Read-only integrity manifest generator for Counter-Strike: Reborn.
Reads clean CS:GO May 31 2018 Steam depots (depot_731 + depot_732) and
merges required CS: Reborn core/patched binaries from the CS: Reborn game directory.
NEVER modifies any file in depot_731, depot_732, or the game directory!
"""
import argparse
import concurrent.futures
import hashlib
import os
import sys
from pathlib import Path

EXCLUDED_CLEAN = {
    "csgo.signatures",
    "csgo/modelsounds.cache",
}

REBORN_REQUIRED = [
    "CSReborn.exe",
    "bin/gameservice.dll",
    "bin/engine.dll",
    "bin/launcher.dll",
    "csgo/bin/client.dll",
    "bin/steam_appid.txt",
    "steam_appid.txt",
    "csgo/resource/flash/inventorypanel.swf",
    "csgo/resource/flash/mainmenuselectpanel.swf",
]

def sha256_file(path: str) -> tuple[int, str]:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(4 * 1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            h.update(chunk)
    return size, h.hexdigest()

def walk_depot(root: str):
    out = []
    for dp, _, fns in os.walk(root):
        for fn in fns:
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root).replace("\\", "/")
            out.append((rel, full))
    return out

def parse_args() -> argparse.Namespace:
    default_out = str(Path(__file__).resolve().parent.parent / "assets" / "manifest.tsv")
    parser = argparse.ArgumentParser(
        description="Generate read-only SHA-256 integrity manifest.tsv for Counter-Strike: Reborn."
    )
    parser.add_argument(
        "--depot-731",
        required=True,
        help="Path to clean CS:GO May 31 2018 content depot (depot_731).",
    )
    parser.add_argument(
        "--depot-732",
        required=True,
        help="Path to clean CS:GO May 31 2018 Win32 binaries depot (depot_732).",
    )
    parser.add_argument(
        "--game-dir",
        required=True,
        help="Path to CS: Reborn installation directory containing patched binaries.",
    )
    parser.add_argument(
        "--output",
        default=default_out,
        help=f"Output TSV manifest path (default: {default_out}).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=8,
        help="Number of concurrent SHA-256 hashing worker threads (default: 8).",
    )
    return parser.parse_args()

def main():
    args = parse_args()
    for flag, dpath in (
        ("--depot-731", args.depot_731),
        ("--depot-732", args.depot_732),
        ("--game-dir", args.game_dir),
    ):
        if not os.path.isdir(dpath):
            print(f"ERROR: {flag} directory does not exist: {dpath}", file=sys.stderr)
            sys.exit(1)

    reborn_lower = {r.lower() for r in REBORN_REQUIRED}
    jobs = []

    for rel in REBORN_REQUIRED:
        full = os.path.join(args.game_dir, rel.replace("/", os.sep))
        if not os.path.isfile(full):
            print(f"ERROR: required CS: Reborn file missing: {full}", file=sys.stderr)
            sys.exit(1)
        jobs.append((0, "reborn", rel, full))

    for rel, full in walk_depot(args.depot_732):
        low = rel.lower()
        if low in EXCLUDED_CLEAN or low in reborn_lower:
            continue
        jobs.append((1, "bin", rel, full))

    for rel, full in walk_depot(args.depot_731):
        low = rel.lower()
        if low in EXCLUDED_CLEAN or low in reborn_lower:
            continue
        jobs.append((2, "content", rel, full))

    jobs.sort(key=lambda x: (x[0], x[2].lower()))
    print(f"Hashing {len(jobs)} manifest entries (strictly READ-ONLY)...")

    def process(job):
        grp, cat, rel, full = job
        sz, digest = sha256_file(full)
        return (grp, cat, sz, digest, rel)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
        results = list(ex.map(process, jobs))

    total_bytes = sum(r[2] for r in results)
    counts = {}
    for _, cat, _, _, _ in results:
        counts[cat] = counts.get(cat, 0) + 1

    out_path = os.path.abspath(args.output)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("# CSReborn Integrity Manifest v1\n")
        f.write("# Build: CS:GO 1.36.3.7 (ClientVersion 677, SourceRevision 4540650, May 31 2018) + CS: Reborn\n")
        f.write(f"# TotalFiles: {len(results)} TotalBytes: {total_bytes}\n")
        for _, cat, sz, digest, rel in results:
            f.write(f"{cat}\t{sz}\t{digest}\t{rel}\n")

    print(f"Wrote {out_path}: {len(results)} files, {total_bytes / 1e9:.2f} GB, file size {os.path.getsize(out_path):,} B")
    print("Breakdown:", counts)

if __name__ == "__main__":
    main()
