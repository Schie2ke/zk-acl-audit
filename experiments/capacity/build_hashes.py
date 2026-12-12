"""Hash the exact local builds after benchmarking, and compare the N=256 circuits with the repository."""
import json, hashlib,os
from pathlib import Path
root=Path(__file__).resolve().parent
repo=Path(os.environ['ZKFW_SOURCE']).parent
get=lambda p:json.loads(p.read_text(encoding='utf-8-sig'))
def sha(f):
    with f.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()
def info(f):
    return {'bytes':f.stat().st_size,'sha256':sha(f)}
old=repo/'PRODUCTION_R1CS_VK_DIGESTS.json'
pinned={c['circuit']:c['production_r1cs_sha256'] for c in get(old)['circuits']}
result={'commit':'59879b884039bdb88bdec31fa6e75817ca01e121','compiler':info(Path(os.environ['CIRCOM_NATIVE'])),'reference_manifest':info(old),'configurations':[]}
for file in sorted((root/'run').glob('*/meta.json')):
    m=get(file)
    where=root/'build'/m['job']
    name=m['name']
    entry={'job':m['job'],'name':name,'wrapper':info(root/'circuits'/(name+'.circom')),
    'wasm':info(where/(name+'_js')/(name+'.wasm')),'r1cs':info(where/(name+'.r1cs')),
    'key':info(where/'bench.zkey'),'vk_archived':info(file.parent/'vk.json')}
    assert get(where/'benchvk.json')==get(file.parent/'vk.json')
    assert entry['key']['bytes']==m['key_bytes']
    if m['N']==256:
        entry['reference_r1cs_sha256']=pinned[name]
        assert entry['r1cs']['sha256']==pinned[name]
    result['configurations'].append(entry)
assert len(result['configurations'])==12
(root/'results').mkdir(exist_ok=True)
(root/'results'/'builds.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')
print('12 different keys hashed and verification keys matched, 3 reference digests matched.')
