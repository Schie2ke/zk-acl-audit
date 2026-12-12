import json,csv,statistics as st,collections,math,sys,itertools
from pathlib import Path as T
read=lambda f:json.loads(T(f).read_text('utf8'))
lines=lambda f:[json.loads(t) for t in T(f).read_text('utf8').splitlines() if t.strip()]
med=st.median
dest=T('results');dest.mkdir(exist_ok=True)
def write(fn,a):
 if not a:return
 keys=list(dict.fromkeys(k for v in a for k in v))
 with (dest/fn).open('w',newline='',encoding='utf-8-sig') as f:
  w=csv.DictWriter(f,fieldnames=keys);w.writeheader()
  for v in a:w.writerow({k:round(j,6) if type(j)==float else j for k,j in v.items()})
M=['Freeze','Freeze-Replace','Lock','Hybrid-FL']
meta={i['id']:i for i in read('data/cases.json')['cases']}
meta.update({i['id']:i for i in read('data/export_cases.json')['cases']})
def cases(tag):return [i for i in meta if meta[i]['tag']==tag]
def record(i):return {k:v for k,v in meta[i].items() if k not in ('stages','commits')}
def value(c,t,m,view='total',src='norm'):
 return by[(src,c,t,m)][view]
def costs(c,m,view='total',src='norm'):
 return [value(c,t,m,view,src) for t in (1,2,3)]
def meanofmed(ids,m,view='total',src='norm'):
 return med(med(costs(i,m,view,src)) for i in ids)
def group(ids,view='total',src='norm'):
 return [meanofmed(ids,m,view,src) for m in M]
def pair(ids,m1,m2,view='total',src='norm'):
 return [med([v1-v2 for v1,v2 in zip(costs(i,m1,view,src),costs(i,m2,view,src))]) for i in ids]
def addcols(rows):
 for r in rows:r['export_ms']=r.get('export_ms',0.0)
 return rows
def measures(rows):
 out=[]
 for name in ['export_ms','parse_ms','commit_ms','sign_ms','prep_ms','witness_ms','prover_wall_ms','proof_ms','r1cs_ms','encode_ms','tcp_ms','decode_ms','verify_ms','total_ms','bytes']:
  z=[r[name] for r in rows]
  out.append(dict(metric=name,n=len(z),median=med(z),minimum=min(z),maximum=max(z),p95_nearest_rank=sorted(z)[math.ceil(len(z)*.95)-1]))
 return out
def run(part=False):
 global a,b,bad,by,tab,idsBy,pipe,wide,metrics,rel,combo
 a=addcols(lines('evidence/raw.jsonl'));b=addcols(lines('fullpipe/raw.jsonl')) if not part else [];bad=lines('fullpipe/failure.jsonl') if not part else []
 if not part:assert (len(a),len(b),len(bad))==(2844,216,12)
 by={};tab=[];metrics=[];wide=[];pipe=[];rel=[]
 groups=collections.defaultdict(list)
 for source,rs in [('norm',a),('raw',b)]:
  for r in rs:
   groups[(source,r['case'],r['trial'],r['method'])].append(r)
   assert all(r[j]>=0 for j in r if j.endswith('_ms'))
   ss=sum(r[j+'_ms'] for j in 'export parse commit sign prep witness prover_wall encode tcp decode verify'.split())
   assert abs(ss-r['total_ms'])<1e-6
   assert r['proof_ms']<=r['prover_wall_ms']+0.1
   assert r['r1cs_ms']<=r['proof_ms']
   assert (r['type']=='pure' if r['op'] in ('init','recover') and r['method'].startswith('Freeze') else True)
  for key in ('pure','ckpt','lock','freeze','replace'):
   sub=[r for r in rs if r['type']==key]
   if sub:metrics.extend(dict(source=source,route=key,**v) for v in measures(sub))
 for (src,i,t,m),rows in groups.items():
  if len(rows)!=len(meta[i]['stages'])-(i==59):
   if part:continue
   raise ValueError(i)
  f=rows[0];assert f['op']=='init'
  def tot(x):return sum(z['total_ms'] for z in x)
  us=rows[1:];ds=[z for z in rows if z['op']=='release']
  v=dict(total=tot(rows),init=f['total_ms'],updates=tot(us),release=tot(ds),n_ok=len(rows),n_full_update=sum(z['type'] in ('pure','ckpt') for z in us),n_replace=sum(z['type']=='replace' for z in us),routing='>'.join(r['type'] for r in rows),bytes=sum(z['bytes'] for z in rows))
  if meta[i]['tag']=='cleanup' and m=='Freeze-Replace':assert v['n_replace']==meta[i]['late']//meta[i]['batch']
  if meta[i]['tag']=='incident':
   assert len(ds)==1 and ds[0]['type']==('pure' if m.startswith('Freeze') else 'lock')
  if i==59:assert rows[1]['op']=='recover' and rows[1]['type'] in ('pure','ckpt')
  tab.append(dict(source=src,**record(i),trial=t,method=m,**v));by[(src,i,t,m)]=v
 if part:
  print(len(a),'measured',len(tab),'complete schedules')
  return
 idsBy={'incident_all':cases('incident'),'incident_effective':[i for i in cases('incident') if meta[i]['risk']],'incident_control':[i for i in cases('incident') if not meta[i]['risk']],'history':cases('history')}
 for src,ids in [('norm',list(range(1,59))),('raw',[1,2,3,4,59])]:
  for i in ids:
   for v in ['total','init','updates','release']:
    if v=='release' and i not in cases('incident')+cases('cleanup'):continue
    obs={m:costs(i,m,v,src) for m in M}
    w=dict(source=src,**record(i),metric=v,**{m:med(s) for m,s in obs.items()})
    for m in M[1:]:
     delta=[x-y for x,y in zip(obs[M[0]],obs[m])]
     w['Freeze_minus_'+m]=med(delta);w[m+'_wins_of3']=sum(z>0 for z in delta)
    w['lowest_median']=min(M,key=lambda m:w[m])
    wide.append(w)
 for name,ids in idsBy.items():
  for view in ['total','updates','release','init']:
   if name=='history' and view=='release':continue
   for m in M[1:]:
    z=pair(ids,'Freeze',m,view)
    rel.append(dict(set=name,metric=view,comparison=m,n_cases=len(ids),paired_saving_ms=med(z),lowest=min(z),highest=max(z),n_positive=sum(x>0 for x in z),n_all3_positive=sum(all(u>v for u,v in zip(costs(i,'Freeze',view),costs(i,m,view))) for i in ids)))
 for k in (1,2,4):
  subset=[i for i in cases('cleanup') if meta[i]['count']==4 and meta[i]['batch']==k]
  for view in ['total','updates','release']:
   for m in M[1:]:
    z=pair(subset,'Freeze',m,view)
    rel.append(dict(set='cleanup_4_batch_'+str(k),metric=view,comparison=m,n_cases=len(subset),paired_saving_ms=med(z),lowest=min(z),highest=max(z),n_positive=sum(x>0 for x in z),n_all3_positive=sum(all(u>v for u,v in zip(costs(i,'Freeze',view),costs(i,m,view))) for i in subset)))
 for m in M:
  for op in ['init','update','recover','resume']:
   sub=[r for r in b if r['method']==m and (r['op']==op and (r['case']!=59 or op=='recover') or (op=='resume' and r['case']==59 and r['ver']==3))]
   pipe.extend(dict(method=m,op=op,**v) for v in measures(sub))
 allraw=[dict(source=src,**r) for src,rs in [('norm',a),('raw',b)] for r in rs]
 combo=[]
 for k in [1,2,4]:
  for j in range(5):
   v=[]
   for s in itertools.combinations(range(4),j):
    v.append(sum(all(x in s for x in range(l,l+k)) for l in range(0,4,k)))
   combo.append(dict(batch=k,covered=j,placements=len(v),min_replace=min(v),max_replace=max(v),tested_order=j//k,removal_batches=4//k))
 write('step_timings.csv',allraw);write('paired_trials.csv',tab);write('case_medians.csv',wide);write('paired_savings.csv',rel);write('route_cost.csv',metrics);write('pipeline.csv',pipe);write('batch_order_bounds.csv',combo)
 write('rejections.csv',[{k:v for k,v in r.items() if k not in ('snapshot','prior_anchor')} for r in bad])
 print('summary OK',len(tab),len(wide),len(a),len(b),len(bad))
 for key,ids in idsBy.items():
  print(key, [round(i) for i in group(ids)])
  if 'incident' in key:print('savings',[(m,round(med(pair(ids,'Freeze',m))),sum(k>0 for k in pair(ids,'Freeze',m))) for m in M[1:]])
if __name__=='__main__':run('--partial' in sys.argv)

