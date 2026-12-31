#!/usr/bin/env python3
"""Keep the helper build entry point and standalone artifact for existing callers."""

import argparse
import shutil

from build_gist_sync import BUILD, ROOT, build_native, main as build_package


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-package", action="store_true")
    args = parser.parse_args()
    output = ROOT / "dist/kano-f50-helper-linux-arm64"
    if args.skip_package:
        build_native("arm64", output)
    else:
        build_package()
        output.parent.mkdir(exist_ok=True)
        shutil.copy2(BUILD / "bin/kano-gist-sync-linux-arm64", output)
    print("built " + str(output.relative_to(ROOT)))


if __name__ == "__main__":
    main()
