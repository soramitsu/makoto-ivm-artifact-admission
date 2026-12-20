"""Replay Rust's public standalone C10 loader decisions or regenerate from matching rlibs."""
import argparse
import gzip
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REFERENCE = "a1fce15b3107a013076970f0cba0b91b6e4fe681"
CORPUS = HERE / f"executables-{REFERENCE[:10]}.bin.gz"
SHA256 = "f330dd0c78a6aa9991fae71a6937a3d686211ffed90e8d8353bccf20b5bf336c"
CRATES = ("ivm", "ivm_abi", "norito")


def generate(args):
    with tempfile.TemporaryDirectory() as tmp:
        oracle = Path(tmp) / "executable-reference"
        build = [args.rustc, "--edition=2024", "-C", "strip=debuginfo"]
        for name in CRATES:
            path = getattr(args, f"{name}_rlib").resolve(strict=True)
            build.extend(["-L", f"dependency={path.parent}", "--extern", f"{name}={path}"])
        subprocess.run([*build, HERE / "reference.rs", "-o", oracle], check=True)
        return subprocess.check_output([oracle])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--rustc", default="rustc")
    parser.add_argument("--write-fixture", action="store_true")
    for name in CRATES:
        parser.add_argument(f"--{name.replace('_', '-')}-rlib", type=Path)
    args = parser.parse_args()
    libs = [getattr(args, f"{name}_rlib") for name in CRATES]
    if any(libs) or args.write_fixture:
        if not all(libs):
            parser.error("regeneration requires ivm, ivm_abi and norito from one Rust build")
        vectors = generate(args)
        if not args.write_fixture and vectors != gzip.decompress(CORPUS.read_bytes()):
            raise ValueError("Rust decisions differ from the stored stream")
    else:
        vectors = gzip.decompress(CORPUS.read_bytes())
    if hashlib.sha256(vectors).hexdigest() != SHA256:
        raise ValueError(f"unexpected decision stream for {REFERENCE}")
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    checker = HERE / "target/debug/c10_executable_vectors"
    result = subprocess.run([checker], input=vectors, env={**os.environ, "PATH": ""}, capture_output=True)
    if result.returncode:
        raise RuntimeError(f"Makoto mismatch at case {result.stdout.decode().strip()}: "
                           f"{result.stderr.decode().strip()}")
    if args.write_fixture:
        CORPUS.write_bytes(gzip.compress(vectors, mtime=0))
    print(f"Makoto matched all 6,495 C10 standalone loader cases from Rust {REFERENCE[:10]}.")


if __name__ == "__main__":
    main()
