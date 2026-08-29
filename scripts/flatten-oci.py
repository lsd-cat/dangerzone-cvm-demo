#!/usr/bin/env python3
"""flatten-oci.py UNPACK_DIR OUT_DIR

Flatten a docker-save / dockerTools image tarball (already extracted to
UNPACK_DIR) into a single rootfs tree at OUT_DIR, applying each layer in
manifest order and honoring OCI whiteout files (.wh.*).
"""
import json
import os
import shutil
import subprocess
import sys

unpack, out = sys.argv[1], sys.argv[2]

with open(os.path.join(unpack, "manifest.json")) as f:
    manifest = json.load(f)
layers = manifest[0]["Layers"]

for layer in layers:
    layer_path = os.path.join(unpack, layer)
    # List entries to find whiteouts before extracting.
    listing = subprocess.run(
        ["tar", "-tf", layer_path], capture_output=True, text=True, check=True
    ).stdout.splitlines()
    for entry in listing:
        base = os.path.basename(entry.rstrip("/"))
        if base == ".wh..wh..opq":
            # Opaque: clear directory contents in the merged tree.
            d = os.path.join(out, os.path.dirname(entry))
            if os.path.isdir(d):
                for child in os.listdir(d):
                    p = os.path.join(d, child)
                    shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else os.remove(p)
        elif base.startswith(".wh."):
            target = os.path.join(out, os.path.dirname(entry), base[4:])
            if os.path.lexists(target):
                shutil.rmtree(target, ignore_errors=True) if os.path.isdir(
                    target
                ) and not os.path.islink(target) else os.remove(target)
    # Extract the layer over the merged tree, skipping whiteout markers.
    subprocess.run(
        ["tar", "-C", out, "-xf", layer_path, "--exclude=*/.wh.*", "--exclude=.wh.*"],
        check=True,
    )

print(f"flattened {len(layers)} layers into {out}")
