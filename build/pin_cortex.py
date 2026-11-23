#!/usr/bin/env python3
"""Move CORTEX_IMAGE in Taskfile.yml to another Cortex tag, pinned by digest.

    pin_cortex.py <tag>        (task cortex -- 4.1.0-1.3)

Pulls <repository>:<tag> (the repository of the current CORTEX_IMAGE) and pins the digest docker
reports for it; docker reads certs.d, where buildx may not. For a new tag VERSION_DL starts again
at "1"; for the same tag with a moved digest it is kept.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

TASKFILE = Path(__file__).resolve().parent.parent / "Taskfile.yml"
PLATFORM = "linux/amd64"

TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
CORTEX_IMAGE = re.compile(r"^(  CORTEX_IMAGE: )(\S+):([^:/@\s]+)@(sha256:[0-9a-f]{64})$", re.M)
VERSION_DL = re.compile(r'^(  VERSION_DL: )"(\d+)"$', re.M)


def fail(message: str) -> None:
    sys.exit(f"pin_cortex: {message}")


def one(pattern: re.Pattern, text: str, name: str) -> re.Match:
    matches = list(pattern.finditer(text))
    if len(matches) != 1:
        fail(f"{TASKFILE.name} needs exactly one {name} line like {pattern.pattern!r}, found {len(matches)}")
    return matches[0]


def docker(*args: str) -> str:
    result = subprocess.run(["docker", *args], capture_output=True, text=True)
    if result.returncode != 0:
        fail(f"docker {' '.join(args)}: {result.stderr.strip()}")
    return result.stdout


def digest_of(repository: str, tag: str) -> str:
    ref = f"{repository}:{tag}"
    docker("pull", "-q", "--platform", PLATFORM, ref)
    repo_digests = json.loads(docker("image", "inspect", "--format", "{{json .RepoDigests}}", ref)) or []
    for repo_digest in repo_digests:
        name, _, digest = repo_digest.partition("@")
        if name == repository and re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            return digest
    fail(f"docker reports no digest of {ref} from {repository}: {repo_digests}")


def main() -> None:
    if len(sys.argv) != 2 or not TAG.fullmatch(sys.argv[1]):
        fail("give the Cortex tag: task cortex -- 4.1.0-1.3")
    new_tag = sys.argv[1]

    text = TASKFILE.read_text()
    image = one(CORTEX_IMAGE, text, "CORTEX_IMAGE")
    version = one(VERSION_DL, text, "VERSION_DL")
    prefix, repository, old_tag, old_digest = image.groups()
    old_image = f"{repository}:{old_tag}@{old_digest}"

    new_image = f"{repository}:{new_tag}@{digest_of(repository, new_tag)}"
    if new_image == old_image:
        print(f"CORTEX_IMAGE is already {old_image}")
        return

    old_version = version.group(2)
    new_version = old_version if new_tag == old_tag else "1"
    # Replace the later match first so the earlier one's offsets stay valid.
    for match, line in sorted(
        [(image, prefix + new_image), (version, f'{version.group(1)}"{new_version}"')],
        key=lambda pair: pair[0].start(),
        reverse=True,
    ):
        text = text[: match.start()] + line + text[match.end() :]
    TASKFILE.write_text(text)

    print(f"CORTEX_IMAGE: {old_image}")
    print(f"          ->  {new_image}")
    if new_version == old_version:
        print(f"VERSION_DL:   {old_version} (same tag, moved digest: release {new_tag}.{new_version})")
    else:
        print(f"VERSION_DL:   {old_version} -> 1 (release {new_tag}.1)")


if __name__ == "__main__":
    main()
