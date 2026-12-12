"""Index compiled circuits and test keys. Binary build products are not required to verify saved proofs."""
import hashlib,json,os
from pathlib import Path
root=Path(__file__).resolve().parent
old=Path(os.environ['BENCH_OLD'])
repo=Path(os.environ['ZKFW_SOURCE']).parent
def info(p):
    with p.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
    return {'bytes':p.stat().st_size,'sha256':digest}
def read(f):return json.loads(f.read_text(encoding='utf-8-sig'))
ref=read(repo/'PRODUCTION_R1CS_VK_DIGESTS.json')
pinned={c['circuit']:c['production_r1cs_sha256'] for c in ref['circuits']}
compiled=[]
for n in [256,512,1024,2048]:
    for k in ['pure','freeze','lock','ckpt']:
        b=root if k=='ckpt' else old
        job=f'{k}_{n}'+('_28' if k in ('freeze','lock') else '')
        d=b/'build'/job
        m=read(d/'compiled.json')
        name=m['name']
        src=b/'circuits'/(name+'.circom')
        rr=d/(name+'.r1cs')
        wasm=d/(name+'_js')/(name+'.wasm')
        ck=d/'bench.zkey'
        proof=root/'proofs'/f'{k}_{n}'
        assert read(d/'benchvk.json')==read(proof/'vk.json')
        assert m['name']==read(proof/'meta.json')['name']
        entry=dict(job=job,N=n,name=name,kind=k,wrapper=info(src),r1cs=info(rr),wasm=info(wasm),pk=info(ck),vk=info(proof/'vk.json'))
        if n==256:
            assert pinned[name]==entry['r1cs']['sha256'],name
            entry.update(reference=pinned[name])
        compiled.append(entry)
result=dict(compiler=info(Path(os.environ['CIRCOM_NATIVE'])),commit='59879b884039bdb88bdec31fa6e75817ca01e121',circuits=compiled)
(root/'results'/'builds.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')
print('All 16 keys and builds hashed. Four N=256 R1CS digests matched the pinned reference.')

