"""Post hoc circuit size diagnostic. No proving or key generation for k=1 or 2."""
import json,os,csv,math,struct,subprocess as sp,hashlib
from pathlib import Path as T
def stats(file):
 with file.open('rb') as f:
  assert f.read(4)==b'r1cs'
  rev,sz=struct.unpack('<II',f.read(8))
  for j in range(sz):
   a,l=struct.unpack('<IQ',f.read(12))
   if a==1:
    p=struct.unpack('<I',f.read(4))[0];f.read(p)
    wires,out,n,priv,labels,m=struct.unpack('<IIIIQI',f.read(28))
    assert out==0
    return n,m,wires,1<<(m+n).bit_length()
   f.seek(l,1)
 raise ValueError(file)
def run():
 r=[]
 for key in ['pure','ckpt','freeze','lock','replace']:
  path=T('circuits')/(key+'.circom');base=path.read_text('utf8')
  for k in ([4] if key in ('pure','ckpt') else [4,2,1]):
   name=key
   if k!=4:
    name=key+str(k)
    src=path.with_name(name+'.circom')
    assert base.count('(5, 4, 4')==1
    src.write_text(base.replace('(5, 4, 4','(5, 4, '+str(k)),'utf8')
    d=T('build')/name;d.mkdir(exist_ok=True)
    sp.run([os.environ['CIRCOM_NATIVE'],src,'-l','circuits','-l','circomlib','--r1cs','--O2','-o',d],check=True)
   file=T('build')/name/(name+'.r1cs')
   n,m,w,domain=stats(file)
   r.append(dict(circuit=key,kmax=k if key not in ('pure','ckpt') else 'NA',public=n,constraints=m,wires=w,domain=domain,sha256=hashlib.sha256(file.read_bytes()).hexdigest()))
 T('results').mkdir(exist_ok=True)
 with open('results/size_diagnostic.csv','w',encoding='utf-8-sig',newline='') as f:
  a=csv.DictWriter(f,fieldnames=list(r[0]));a.writeheader();a.writerows(r)
 for j in r:print(j['circuit'],j['kmax'],j['constraints'],j['domain'])
if __name__=='__main__':run()
