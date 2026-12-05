"""Compare the checked Makoto stage with stock Iroha libraries and compiler-produced contracts."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
CRATES = ("ivm_artifact_admission", "ivm_abi", "iroha_primitives", "norito", "iroha_data_model")
FIXTURES = (
    "crates/kotodama_lang/src/samples/tuple_return_demo.to",
    "demo/irohaswap.to",
    "demo/prediction_market.to",
)


def model_base_path(admission):
    """Resolve the rlib from the same Cargo build when no explicit path was supplied."""
    admission = admission.resolve(strict=True)
    deps = admission.parent
    fingerprints = deps.parent / ".fingerprint"
    build = admission.stem.removeprefix("lib")
    record = json.loads((fingerprints / build / "lib-ivm_artifact_admission.json").read_bytes())
    stamp, = [s for _, name, _, s in record["deps"] if name == "iroha_model_base"]
    expected = stamp.to_bytes(8, "little").hex()
    matched, = [f.parent.name for f in fingerprints.glob("*/lib-iroha_model_base")
                if f.read_text().strip() == expected]
    return deps / f"lib{matched}.rlib"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--iroha", required=True, type=Path)
    parser.add_argument("--rustc", default="rustc")
    parser.add_argument("--iroha-model-base-rlib", type=Path,
                        help="model-base dependency (defaults to the admission Cargo fingerprint)")
    for name in CRATES:
        parser.add_argument(f"--{name.replace('_', '-')}-rlib", required=True, type=Path)
    args = parser.parse_args()
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        oracle = Path(tmp) / "literal-reference"
        build = [args.rustc, "--edition=2024", "-C", "strip=debuginfo"]
        for name in CRATES:
            path = getattr(args, f"{name}_rlib").resolve(strict=True)
            build.extend(["-L", f"dependency={path.parent}", "--extern", f"{name}={path}"])
        base = args.iroha_model_base_rlib or model_base_path(args.ivm_artifact_admission_rlib)
        build.extend(["--extern", f"iroha_model_base={base.resolve(strict=True)}"])
        subprocess.run([*build, HERE / "reference.rs", "-o", oracle], check=True)
        expected = subprocess.run([oracle, *(args.iroha / f for f in FIXTURES)],
                                  capture_output=True)
        if expected.returncode:
            raise RuntimeError(expected.stderr.decode())
        actual = subprocess.run([HERE / "target/debug/literal_vectors"], input=expected.stdout,
                                env={**os.environ, "PATH": ""}, capture_output=True)
        if actual.returncode:
            raise RuntimeError(f"Makoto refused case {actual.stdout.decode().strip()}: "
                               f"{actual.stderr.decode().strip()}")
        print(expected.stderr.decode().strip())


if __name__ == "__main__":
    main()
