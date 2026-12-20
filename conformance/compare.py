"""Compare the checked Makoto stage with stock Iroha libraries and compiler-produced contracts."""
import argparse
import gzip
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REFERENCE = "a1fce15b3107a013076970f0cba0b91b6e4fe681"
CORPUS = HERE / f"literals-{REFERENCE[:10]}.bin.gz"
SHA256 = "6f5413d51260497a22b6b9b4419169eb3ab208eb9d788984a362ed4fff6c8a70"
CRATES = ("ivm_artifact_admission", "ivm_abi", "iroha_primitives", "norito", "iroha_data_model", "iroha_model_base")
FIXTURES = (
    "crates/kotodama_lang/src/samples/tuple_return_demo.to",
    "demo/irohaswap.to",
    "demo/prediction_market.to",
)


def generate(args):
    with tempfile.TemporaryDirectory() as tmp:
        oracle = Path(tmp) / "literal-reference"
        build = [args.rustc, "--edition=2024", "-C", "strip=debuginfo"]
        for name in CRATES:
            path = getattr(args, f"{name}_rlib").resolve(strict=True)
            build.extend(["-L", f"dependency={path.parent}", "--extern", f"{name}={path}"])
        subprocess.run([*build, HERE / "reference.rs", "-o", oracle], check=True)
        expected = subprocess.run([oracle, *(args.iroha / f for f in FIXTURES)],
                                  capture_output=True)
        if expected.returncode:
            raise RuntimeError(expected.stderr.decode())
        return expected.stdout, expected.stderr.decode().strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--iroha", type=Path)
    parser.add_argument("--rustc", default="rustc")
    parser.add_argument("--write-fixture", action="store_true")
    for name in CRATES:
        parser.add_argument(f"--{name.replace('_', '-')}-rlib", type=Path)
    args = parser.parse_args()
    libs = [getattr(args, f"{name}_rlib") for name in CRATES]
    if args.iroha or any(libs) or args.write_fixture:
        if not args.iroha or not all(libs):
            parser.error("regeneration requires --iroha and all six Rust libraries")
        vectors, summary = generate(args)
        if not args.write_fixture and vectors != gzip.decompress(CORPUS.read_bytes()):
            raise ValueError("stored corpus differs from the regenerated Rust stream")
    else:
        vectors = gzip.decompress(CORPUS.read_bytes())
        summary = f"1805 Rust {REFERENCE[:10]} literal comparisons"
    digest = hashlib.sha256(vectors).hexdigest()
    if digest != SHA256:
        raise ValueError(f"vector digest {digest} differs from the {REFERENCE} pin")

    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    actual = subprocess.run([HERE / "target/debug/literal_vectors"], input=vectors,
                            env={**os.environ, "PATH": ""}, capture_output=True)
    if actual.returncode:
        raise RuntimeError(f"Makoto mismatch at case {actual.stdout.decode().strip()}: "
                           f"{actual.stderr.decode().strip()}")
    if args.write_fixture:
        CORPUS.write_bytes(gzip.compress(vectors, mtime=0))
    print(summary, "matched checked Makoto")


if __name__ == "__main__":
    main()
