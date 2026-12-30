#!/usr/bin/env python3
"""Run unchanged Go function bodies against a native C double, in both build modes."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent


def main():
    with tempfile.TemporaryDirectory(prefix="ymir-libjail-unit-") as temporary:
        work = Path(temporary)
        shutil.copy2(ROOT / "go.mod", work / "go.mod")
        for source in (ROOT / "lib").glob("*.go"):
            text = source.read_text()
            # Only platform selection and C system includes/linking change.
            # Function bodies and the descriptor build tag remain untouched.
            text = text.replace("freebsd && cgo", "cgo")
            text = text.replace("#cgo LDFLAGS: -ljail", "")
            for header in ("sys/param.h", "sys/jail.h", "jail.h"):
                text = text.replace(f"#include <{header}>", "")
            (work / source.name.replace("_freebsd", "")).write_text(text)
        header = (ROOT / "lib/jail_freebsd.h").read_text()
        for name in ("sys/param.h", "sys/jail.h", "jail.h"):
            header = header.replace(f"#include <{name}>", "")
        header = (HERE / "testdata/system.h").read_text() + "\n" + header
        (work / "jail_freebsd.h").write_text(header)
        for source in (HERE / "testdata").iterdir():
            if source.name != "system.h":
                shutil.copy2(source, work / source.name)
        env = os.environ.copy()
        # Do not inherit a cross-compilation environment from an editor/shell.
        for name in ("GOOS", "GOARCH", "GOFLAGS", "CC", "CXX", "CGO_CFLAGS",
                     "CGO_CPPFLAGS", "CGO_CXXFLAGS", "CGO_LDFLAGS"):
            env.pop(name, None)
        env.update(CGO_ENABLED="1", GOWORK="off")
        for tags in ("jail_unit_test", "jail_unit_test,jail_descriptors"):
            print(f"\n=== {tags} ===", flush=True)
            subprocess.run(["go", "test", "-count=1", "-cover", "-tags", tags,
                            *sys.argv[1:], "./..."], cwd=work, env=env, check=True)


if __name__ == "__main__":
    main()
