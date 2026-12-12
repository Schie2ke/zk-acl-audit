"""Check the saved experiment records and optionally restore ACL_Audit_Evidence.zip."""
import argparse
import csv
import hashlib
import io
from pathlib import Path
from zipfile import ZipFile

from moj.paper_tables import calculate

ROOT = Path(__file__).resolve().parent
DIGEST = "7db38a673bce14629eb6be518137a2f9b75c0050d560e18df880e5bcdf1bbcb8"
INVENTORY = {
    "replacement/evidence/results/proofs/*/v*.json": 594,
    "capacity/run/*/step?.json": 48,
    "histories/proofs/*/step_*.json": 3400,
    "moj/evidence/*/step_*.json": 2844,
    "moj/fullpipe/*/step_*.json": 216,
}


def check(archive):
    rows = archive.read("SHA256SUMS.txt").decode("utf-8").splitlines()
    hashes = {}
    for row in rows:
        digest, name = row.split("  ", 1)
        if name in hashes:
            raise ValueError(f"Duplicate manifest entry {name}")
        hashes[name] = digest
    names = archive.namelist()
    if len(hashes) != 8694 or len(names) != len(hashes) + 1 or set(names) != set(hashes) | {"SHA256SUMS.txt"}:
        raise ValueError("Archive inventory differs from the manifest")
    mirrored = 0
    for name, digest in hashes.items():
        content = archive.read(name)
        if hashlib.sha256(content).hexdigest() != digest:
            raise ValueError(f"Checksum mismatch for {name}")
        # The repository includes selected inputs and code for direct inspection.
        local = ROOT / name
        if name != "README.md" and local.is_file():
            if content != local.read_bytes():
                raise ValueError(f"Checkout and ZIP differ for {name}")
            mirrored += 1
    print(f"Checked {len(hashes):,} archive entries and {mirrored} matching files in the checkout.")
    for pattern, expected in INVENTORY.items():
        count = sum(Path(name).match(pattern) for name in names)
        if count != expected:
            raise ValueError(f"Expected {expected} files matching {pattern}, found {count}")
        print(f"{count:5,}  {pattern}")

    tables = calculate(lambda name: archive.read("moj/" + name).decode("utf-8-sig"))
    for name, values in tables.items():
        path = "paper_tables/" + name.replace(" ", "_") + ".csv"
        text = archive.read(path).decode("utf-8-sig")
        if values != list(csv.reader(io.StringIO(text))):
            raise ValueError(f"Recalculated values differ from {path}")
        print(f"Matched {path} ({len(values) - 1} rows)")
    print("7,102 proof records inventoried. Integrity and descriptive checks passed.")
    print("See experiments/README.md for cryptographic verification.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save-archive", type=Path, metavar="PATH",
                        help="Write the verified ZIP to a new path outside the checkout.")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run Python without -O to enable the table checks.")
    data = b"".join((ROOT / "archive" / f"ACL_Audit_Evidence.zip.{i:03d}").read_bytes()
                    for i in (1, 2))
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError("The combined archive failed the SHA-256 check.")
    with ZipFile(io.BytesIO(data)) as archive:
        check(archive)
    if args.save_archive:
        dest = args.save_archive.resolve()
        if dest.is_relative_to(ROOT.parent):
            parser.error("Choose an output path outside this manifest-checked repository.")
        with dest.open("xb") as out:
            out.write(data)
        print(f"Saved {dest}  SHA-256 {DIGEST}")


if __name__ == "__main__":
    main()

