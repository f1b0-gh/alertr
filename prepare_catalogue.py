"""Stage the complete ECSpect-next catalogue with Detectr's native match selection."""

import argparse
import json
import shutil
import subprocess
from pathlib import Path

DATASET = "datasets/detect/native_matches"
SELECTION = "sigma_match"
# ECSpect evaluated digest of the Detectr dataset shipped in schema/native_matches.ncl.
DATASET_SHA256 = "2c62cf0a7a3b9000944736ecf870da5c5f809f9ee932bcba974c746beabd477f"
DATASET_NAME = "detectr.matches"
NATIVE_MATCHES = Path(__file__).parent / "schema" / "native_matches.ncl"


def stage(source, target, binary):
    result = subprocess.run(
        [binary, "inspect", source / "catalogue/manifest.ncl"],
        stdout=subprocess.PIPE,
        check=True,
        timeout=180,
    )
    manifest = json.loads(result.stdout)
    release = {"id": "release", "kind": "release", "module": "release/main.ncl"}
    upstream = {entry["id"]: entry for entry in manifest["entries"]}
    if (
        manifest["format_version"] != 1
        or manifest["ecs_version"] != "9.5.0"
        or upstream.get("release") != release
        or DATASET in upstream
    ):
        raise ValueError("Incompatible upstream release or duplicate Detectr dataset")
    target.mkdir()
    for area in (
        "catalogue",
        "reference",
        "correspondences",
        "crates/ecspect-core/reference",
    ):
        shutil.copytree(source / area, target / area)
    catalogue = target / "catalogue"
    original = catalogue / "detectr-original-manifest.ncl"
    dataset = catalogue / (DATASET + ".ncl")
    if original.exists() or dataset.exists():
        raise ValueError("Staged source already contains a Detectr catalogue input")
    manifest_path = catalogue / "manifest.ncl"
    manifest_path.rename(original)
    dataset.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(NATIVE_MATCHES, dataset)
    manifest_path.write_text(
        'let base = import "detectr-original-manifest.ncl" in\n'
        "base & { entries | force = base.entries @ [{\n"
        f'  id = "{DATASET}", kind = "dataset_config",\n'
        f'  module = "{DATASET}.ncl",\n'
        "}] }\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path)
    parser.add_argument(
        "--ecspect", type=Path, required=True, help="native ECSpect-next CLI"
    )
    args = parser.parse_args()
    stage(args.source, args.target, args.ecspect)
