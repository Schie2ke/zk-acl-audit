"""Read pinned MoJ files once, then parse cached HCL and environment JSON on every request."""
import sys,os,subprocess,io,json,time,dataclasses,hashlib
from pathlib import Path as T
R=T(os.environ['ZKREPO']);repo=T(os.environ['MOJ'])
sys.path.insert(0,str(R/'moj_pilot'))
import run_stageA_moj_audit as parser
import models as M
from exact_oracle import exact_safe_box_subtract
src=json.loads(T('data/cases.json').read_text('utf8'))
cases=src['cases'][:4]
pol=M.Policy('P_admin_rdp',tuple(M.Box5D(*b) for b in src['policy']))
def git(args,b=None):return subprocess.check_output(['git','-C',str(repo),*args],input=b)
bad='c45212d8d36b0c80c32538f480ff03a210250344'
assert git(['rev-parse','c45212d8d']).decode().strip()==bad
c=json.loads(json.dumps(cases[0])); c['tag']='recovery'; c['id']=59
badrows=json.loads(json.dumps(c['stages'][0][1]))
assert badrows[9]['prio']==5000 and badrows[9]['action']=='DENY'
badrows[9]['action']='ALLOW'
c['stages'].insert(1,['unsafe',badrows]);c['commits'].insert(1,bad);c['stages'][2][0]='recover';cases.append(c)
module='terraform/modules/vpc-nacls/'
names=sorted({sha+':'+path for case in cases for sha in case['commits'] for path in [module+x+'.tf' for x in ['data','main','locals']]+['environments-networks/'+case['table'].split('/')[0]+'.json']})
stream=io.BytesIO(git(['cat-file','--batch'],('\n'.join(names)+'\n').encode()))
raw={};dig={}
for k in names:
 row=stream.readline().decode().strip()
 if row.endswith(' missing'):
  assert k.endswith('.tf')
  raw[k]='';dig[k]='missing';continue
 blob,ty,n=row.split();assert ty=='blob'
 raw[k]=stream.read(int(n)).decode('utf8')
 assert stream.read(1)==b'\n';dig[k]=blob
parser.git=lambda cmd,ref:raw[ref]
index={case['id']:case for case in cases}
slots={case['id']:{r['prio']:j for _,st in case['stages'] for j,r in enumerate(st) if r['action']!='DUMMY'} for case in cases}
def export(i,v):
 c=index[i];sha=c['commits'][v];env,sub,direction=c['table'].split('/')
 cfg=json.loads(raw[sha+':environments-networks/'+env+'.json'])
 assert not cfg['options']['additional_cidrs'] and not cfg['options']['additional_vpcs']
 cidr=cfg['cidr']['subnet_sets']['general']['cidr']
 status,err,t,_=parser.evaluate_commit_for_vpc(sha,env,cidr,[],[],{env:cidr})
 assert status=='ok',(sha,err)
 rows=[dict(prio=0,action='DUMMY',box=[0]*9) for _ in range(16)]
 for _,r in t[sub,direction]:
  cat,rule=parser.normalize_rule_to_5d(r,cidr,direction)
  assert isinstance(rule,M.Rule)
  slot=slots[i][rule.prio]
  assert rows[slot]['action']=='DUMMY'
  rows[slot]=dict(prio=rule.prio,action=rule.action,box=list(dataclasses.astuple(rule.box)))
 return rows
for case in cases:
 for j,(op,expected) in enumerate(case['stages']):
  new=export(case['id'],j)
  assert new==expected,(case['id'],j,[(a,b) for a,b in zip(new,expected) if a!=b])
  good=exact_safe_box_subtract([M.Rule(r['prio'],r['action'],M.Box5D(*r['box'])) for r in new],pol)[0]
  assert good==(op!='unsafe')
if '--check' in sys.argv:
 T('data/sources.json').write_text(json.dumps(dig,indent=2),'utf8')
 T('data/export_cases.json').write_text(json.dumps(dict(cases=cases),separators=(',',':')),'utf8')
 print('Reconstructed all snapshots and the unsafe revision, matched slot by slot.',len(dig))
else:
 print('READY',flush=True)
 for line in sys.stdin:
  i,v=map(int,line.strip().split())
  print(json.dumps(export(i,v),separators=(',',':')),flush=True)
