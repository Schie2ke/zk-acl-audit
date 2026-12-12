"""Standard-library integrity and structural checks. An unsigned manifest detects accidental file changes."""
import hashlib,json,sys
from pathlib import Path
root=Path(__file__).resolve().parent
if not __debug__:raise RuntimeError("Use Python without -O")
manifest=json.loads((root/'SHA256.json').read_text(encoding='utf8'))
for name,h in manifest.items():
    f=root/name
    assert f.is_file() and hashlib.sha256(f.read_bytes()).hexdigest()==h,name
assert len([x for x in manifest if x.startswith('proofs/') and '/step_' in x])==3400
assert len([x for x in manifest if x.startswith('inputs/') and not x.endswith('manifest.json')])==1128
print(len(manifest),'files checked, including 3,400 proofs and 1,128 inputs.')

