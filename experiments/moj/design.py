from pathlib import Path as T
import json,sys,os,hashlib,collections,csv
R=T(os.environ['ZKREPO'])
sys.path.insert(0,str(R))
import models as M
from exact_oracle import exact_safe_box_subtract
D=json.loads(T('data/tables.json').read_text('utf8'));tabs=D['tables'];boxes=D['policy']
P=M.Policy('P_admin_rdp',tuple(M.Box5D(*b) for b in boxes))
def h(a):return hashlib.sha256(('CN-ACL-operational-v1|'+a).encode()).hexdigest()
def wr(name,obj):T(name).write_text(json.dumps(obj,ensure_ascii=False,separators=(',',':'))+'\n','utf8')
def csvout(n,rows):
 with open(n,'w',newline='',encoding='utf-8-sig') as o:
  w=csv.DictWriter(o,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
def fmt(t):
 return [dict(prio=p,action=a,box=b) for p,a,b in t]
def raw(t):return [M.Rule(r['prio'],r['action'],M.Box5D(*r['box'])) for r in t]
def check(t):
 a=raw(t)
 assert len(a)<=32 and exact_safe_box_subtract(a,P)[0]
 assert len({r.prio for r in a if r.action!='DUMMY'})==sum(r.action!='DUMMY' for r in a)
 return sum(not q.intersect(r.box).is_empty() for r in a if r.action=='ALLOW' for q in P.forbidden_boxes)
def match(t,x,port):
 for r in sorted(raw(t),key=lambda r:r.prio):
  b=r.box
  if b.src_l<=x<=b.src_u and b.dp_l<=port<=b.dp_u and b.proto_mask&1 and b.dst_l==0 and b.sp_l==0:return r.action=='ALLOW'
 return False
def earlier(t,a):
 need=[q.intersect(a.box) for q in P.forbidden_boxes if not q.intersect(a.box).is_empty()]
 assert need
 return all(any(b.prio<a.prio and b.action=='DENY' and b.box.intersect(q)==q for b in raw(t)) for q in need)
def deny(i,late=False):return fmt([[(5050 if late else 4800)+i,'DENY',[0xc6336401+i,0xc6336401+i,0,2**32-1,0,65535,0,65535,1]]])[0]
routine=fmt([[4700,'ALLOW',[0xcb00710e,0xcb00710e,0,2**32-1,0,65535,443,443,1]]])[0]
empty=dict(prio=0,action='DUMMY',box=[0]*9)
def group(k):return k.split('/')[1]
def sample(g):return sorted([k for k in tabs if group(k)==g],key=h)[:3]
cases=[];screen=[];cnt=collections.Counter()
def add(label,k,stages,**m):
 z=0
 for i,(op,rules) in enumerate(stages):
  n=check(rules)
  if i:
   prev=stages[i-1][1]
   z=sum(a!=b for a,b in zip(prev+[empty]*(32-len(prev)),rules+[empty]*(32-len(rules))))
   assert 1<=z<=4,(label,k,z)
  assert n<=8
 cases.append(dict(id=len(cases)+1,tag=label,table=k,group=group(k),risk=n,stages=stages,**m))
traces=json.loads((R/'moj_pilot/moj_stageB_traces.json').read_text('utf8'))['traces']
for k,v in traces.items():
 snaps=[v['init_snapshot']]+v['steps']
 add('history',k,[('init' if i==0 else 'update',s['rules']) for i,s in enumerate(snaps)],commits=[s['sha'] for s in snaps])
for k,v in tabs.items():
 b=fmt(v);n=check(b);cnt[n]+=1
 x=0xc6336401
 t=b+[deny(0)];a=t+[routine];r=b+[empty,routine]
 assert n==check(t)==check(a)==check(r) and not match(t,x,8443)
 e=earlier(r,raw([deny(0)])[0]);l=earlier(r,raw([deny(0,True)])[0])
 assert not e and l==bool(n)
 orig=match(b,x,8443)
 assert orig==match(r,x,8443)
 # Test removal of the indispensable deny as a distinct negative control.
 unsafe=False
 if n:
  without=[a for a in b if a['prio']!=5000]
  unsafe=not exact_safe_box_subtract(raw(without),P)[0];assert unsafe
 screen.append(dict(table=k,group=group(k),active=len(v),risks=n,selected=int(k in sample(group(k))),blocked_8443=int(orig),early_replacement=int(e),late_replacement=int(l),unsafe_if_permanent_removed=int(unsafe) if n else 'NA'))
 if k in sample(group(k)):add('incident',k,[('init',b),('block',t),('routine',a),('release',r)])
assert cnt=={4:76,8:38,0:38}
for g in ['general-data','general-public']:
 k=sample(g)[0];base=fmt(tabs[k])
 for count in [1,2,4,8]:
  for late in (range(5) if count==4 else [0,count]):
   for batch in ([1,2,4] if count==4 else [min(4,count)]):
    d=[deny(i,i<late) for i in range(count)]
    assert sum(earlier(base,x) for x in raw(d))==late
    stages=[('init',base)]
    for j in range(0,count,4):stages.append(('block',base+d[:j+4]))
    for j in range(0,count,batch):
     d[j:j+batch]=[empty]*batch
     stages.append(('release',base+d.copy()))
    add('cleanup',k,stages,count=count,late=late,batch=batch)
csvout('data/screen.csv',screen)
wr('data/cases.json',dict(source=D['source'],policy=boxes,cases=cases))
print(cnt,collections.Counter(i['tag'] for i in cases),sum(row['blocked_8443'] for row in screen),sum(len(i['stages']) for i in cases))
print([(i['id'],i['tag'],i.get('late')) for i in cases[:26]])
