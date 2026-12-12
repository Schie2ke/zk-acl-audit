"""Unpack the zip before running. This check needs only Python's standard library."""
import hashlib,json,sys
from pathlib import Path
root=Path(__file__).resolve().parent
if not __debug__:
    raise SystemExit("Use Python without -O.")
manifest=json.loads((root/'SHA256.json').read_text(encoding='utf-8-sig'))
for name,sha in manifest.items():
    path=root/name
    assert path.is_file(),name
    assert hashlib.sha256(path.read_bytes()).hexdigest()==sha,name
print(len(manifest),'data and program files match the manifest.')
