from pathlib import Path as T
import hashlib,sys
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
root=T(__file__).resolve().parent
if __name__=="__main__":
 dest=root/'SHA256SUMS.txt'
 if sys.argv[1]=='check':
  lines=dest.read_text('utf-8').splitlines()
  for l in lines:
   dig,name=l.split('  ',1)
   if sha(root/name)!=dig:raise ValueError(name)
  print('Verified',len(lines),'files')
 else:raise ValueError('Use check')
