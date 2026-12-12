import os,math,subprocess as sp,json,shutil
from pathlib import Path as T
C=T(os.environ["ZKFW_SOURCE"])
for sub in ['circuits','circomlib']:
 shutil.copytree(C/sub,sub,dirs_exist_ok=True)
for key,pattern in [('pure','fw_full_pure_lookup_N16_Q4_b0_K4'),('ckpt','fw_full_ckpt_lookup_N16_Q4_b0_K4'),('freeze','fw_delta_light_freeze_N16_Q4_k4'),('lock','fw_delta_light_strong_N16_Q4_k4'),('replace','fw_replace1_N128_Q2_k4')]:
 a=(C/('m12_replacement' if key=='replace' else 'circuits')/(pattern+'.circom')).read_text('utf8')
 a=a.replace('DeltaReplace(7, 2, 4)','DeltaReplace(5, 4, 4)').replace('FullAuditLookup(4, 4, 0, 4,','FullAuditLookup(5, 4, 0, 8,').replace('DeltaLight(4, 4, 4,','DeltaLight(5, 4, 4,').replace('DeltaLightFreeze(4, 4, 4)','DeltaLightFreeze(5, 4, 4)')
 d=T('build')/key;d.mkdir(exist_ok=True,parents=True)
 src=T('circuits')/(key+'.circom');src.write_text(a,'utf8')
 if (d/'vk.json').exists():continue
 print('compile',key,flush=True)
 sp.run([os.environ['CIRCOM_NATIVE'],src,'-l','circuits','-l','circomlib','--r1cs','--wasm','--O2','-o',d],check=True)
 sp.run([str(T('benchkey.exe').resolve()),'setup',d/(key+'.r1cs'),d/'bench.zkey'],check=True)
 sp.run(['node','-r','./threads.cjs',T(os.environ['ZKFW_NODE_MODULES'])/'snarkjs/build/cli.cjs','zkey','export','verificationkey',d/'bench.zkey',d/'vk.json'],check=True)
print('READY')
