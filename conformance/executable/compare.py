"""Replay Rust C10 loader and signed entry decisions or regenerate from matching rlibs."""
import argparse
import gzip
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REFERENCE = "a1fce15b3107a013076970f0cba0b91b6e4fe681"
CRATES = ("ivm", "ivm_abi", "norito")
SIGNING = ("iroha_crypto", "iroha_allocation", "kotodama_lang")
STREAMS = (
    ("executables", "reference.rs", CRATES, "6,495 standalone loader",
     "f330dd0c78a6aa9991fae71a6937a3d686211ffed90e8d8353bccf20b5bf336c"),
    ("bool", "unit.rs", CRATES + SIGNING, "24 signed Bool",
     "93a6bb82b80ed4667b36f94ba8bf996110d4af7cb46d89679e0ff375f9449809"),
    ("multi-bool", "unit.rs", CRATES + SIGNING, "45 signed multi-argument Bool",
     "9494551a7f65b77ec2c0d7a81d07fc160bbe8ca22d943de1490e9ef0f6b60410"),
    ("int", "unit.rs", CRATES + SIGNING, "26 signed Int",
     "775258f822f5fc710a0711ea78e51db84eac5123d5fff9fe14bc5e87d8d2c978"),
    ("int-math", "unit.rs", CRATES + SIGNING, "35 signed Int arithmetic",
     "4bc0ca6bc8fa8c3a3be81b7a9dfbbf1c1fb72b73ff7a0cceddbad8f9107f1bb9"),
    ("mixed", "unit.rs", CRATES + SIGNING, "43 signed mixed Bool and Int",
     "1b07f7aef71d13d7703db989685c0d9ea11ea52cb64271223ecbdbe79794e0e6"),
    ("state-reader", "unit.rs", CRATES + SIGNING, "27 signed state reader",
     "abf6ca47c673d6cfae996bc6431a10ca964440c3a693c1376f66d60e65ccc95a"),
    ("state-map", "unit.rs", CRATES + SIGNING, "48 signed Boolean-key map",
     "ea199bdd9441cacde08f9a97e7700fb430feb54e6a037815d139c04fb9d6e29d"),
    ("state-range", "unit.rs", CRATES + SIGNING, "48 signed map reader",
     "98302da75fc6b2f54dd3ce0a8e19c640b1abf87b6224ceca5fd2f0b77e87d6df"),
    ("state-writer", "unit.rs", CRATES + SIGNING, "193 signed state writer",
     "85f976580b96a2baa1a9e65b93e3393b850bc8683b1b2f216d30349cb261b6f1"),
    ("unit-args", "unit.rs", CRATES + SIGNING, "17 signed Unit argument",
     "87d781331b6813a54b946094544b836e09e00bbb905c5425207ce182baa186be"),
    ("unit", "unit.rs", CRATES + SIGNING, "68 signed Unit",
     "42dd9a94c1116f9af8067f010831723226be8128387e05e5dc8327bb45261fba"),
)


def generate(args, source, crates, name, work):
    # The signed entry suites use the same compiler and verifier.
    oracle = work / Path(source).stem
    if not oracle.exists():
        build = [args.rustc, "--edition=2024", "-C", "strip=debuginfo"]
        for crate in crates:
            path = getattr(args, f"{crate}_rlib").resolve(strict=True)
            build.extend(["-L", f"dependency={path.parent}", "--extern", f"{crate}={path}"])
        subprocess.run([*build, HERE / source, "-o", oracle], check=True)
    return subprocess.check_output([oracle] if name in ("executables", "unit") else [oracle, "--" + name])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--rustc", default="rustc")
    parser.add_argument("--write-fixture", action="store_true")
    for name in CRATES + SIGNING:
        parser.add_argument(f"--{name.replace('_', '-')}-rlib", type=Path)
    args = parser.parse_args()
    libs = {name for name in CRATES + SIGNING if getattr(args, f"{name}_rlib")}
    if (libs or args.write_fixture) and not set(CRATES).issubset(libs):
        parser.error("regeneration requires ivm, ivm_abi and norito from one Rust build")
    if libs.intersection(SIGNING) and not set(SIGNING).issubset(libs):
        parser.error("signed cases additionally require iroha_crypto, iroha_allocation and kotodama_lang")
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        compare(args, libs, Path(tmp))


def compare(args, libs, work):
    checker = HERE / "target/debug/c10_executable_vectors"
    for name, source, crates, label, digest in STREAMS:
        corpus = HERE / f"{name}-{REFERENCE[:10]}.bin.gz"
        regenerate = set(crates).issubset(libs)
        if regenerate:
            vectors = generate(args, source, crates, name, work)
            if not args.write_fixture and vectors != gzip.decompress(corpus.read_bytes()):
                raise ValueError(f"Rust {name} decisions differ from the stored stream")
        else:
            vectors = gzip.decompress(corpus.read_bytes())
        if hashlib.sha256(vectors).hexdigest() != digest:
            raise ValueError(f"unexpected {name} stream for {REFERENCE}")
        result = subprocess.run([checker], input=vectors, env={**os.environ, "PATH": ""}, capture_output=True)
        if result.returncode:
            raise RuntimeError(f"Makoto mismatch at {name} case {result.stdout.decode().strip()}: "
                               f"{result.stderr.decode().strip()}")
        if args.write_fixture and regenerate:
            corpus.write_bytes(gzip.compress(vectors, mtime=0))
        print(f"Makoto matched all {label} cases from Rust {REFERENCE[:10]}.")


if __name__ == "__main__":
    main()
