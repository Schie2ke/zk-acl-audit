const fs=require('fs'), path=require('path'), {spawnSync}=require('child_process'), os=require('os');
const deps=process.env.ZKFW_NODE_MODULES;
process.chdir(__dirname);
function run(cmd,args) {
 const x=spawnSync(cmd,args,{stdio:'inherit',windowsHide:true});
 if(x.status!==0) throw Error([cmd,x.status,x.signal,x.error].join(' '));
}
const tpl={freeze:'fw_delta_light_freeze_N256_Q2_k4',lock:'fw_delta_light_strong_N256_Q2_k4',pure:'fw_full_pure_lookup_N256_Q2_b2_K28',ckpt:'fw_full_ckpt_lookup_N256_Q2_b2_K28'};
for (let job of process.argv.slice(2)){
 const [what,slot,k='28']=job.split('_'), depth=Math.log2(Number(slot));
 const name=tpl[what].replace('N256','N'+slot).replace('K28','K'+k);
 const source=fs.readFileSync('circuits/'+tpl[what]+'.circom','utf8').replace('(8, 2,','('+depth+', 2,').replace(', 28,',', '+k+',');
 const dir='build/'+job, input='circuits/'+name+'.circom';
 fs.mkdirSync(dir,{recursive:true});
 fs.writeFileSync(input,source);
 const id=dir+'/'+name, t=Date.now();
 console.log(new Date(),job,name);
 const args=[input,'-l','circuits','-l','circomlib','--r1cs','--wasm','--O2','-o',dir];
 if (!fs.existsSync(dir+'/compiled.json')) {
   if(process.env.CIRCOM_NATIVE)run(process.env.CIRCOM_NATIVE,args);
   else run(process.execPath,['compiler.cjs',...args]);
   const fd=fs.openSync(id+'.r1cs','r');let header=Buffer.alloc(128);let offset=12;
   for(;;){if(fs.readSync(fd,header,0,128,offset-12)<88)throw Error('missing header');if(header.readUInt32LE(12)===1)break;offset+=12+Number(header.readBigUInt64LE(16));}
   fs.closeSync(fd);
   if(header.readUInt32LE(12)!==1)throw Error('header');
   const ptr=28+header.readUInt32LE(24);
   const stats={name,job,N:+slot,ts:new Date().toISOString(),compile_ms:Date.now()-t,wires:header.readUInt32LE(ptr),public:header.readUInt32LE(ptr+8),constraints:header.readUInt32LE(ptr+24)};
   stats.power=Math.ceil(Math.log2(stats.constraints+stats.public+1));
   fs.writeFileSync(dir+'/compiled.json',JSON.stringify(stats,null,2));console.log(stats);
 }
 const data=JSON.parse(fs.readFileSync(dir+'/compiled.json'));
 const ptau=(data.power<=17?process.env.ZKFW_PTAU17:data.power<=20?process.env.ZKFW_PTAU20:process.env['ZKFW_PTAU'+data.power]);
 if (!ptau || fs.existsSync(dir+'/vk.json')||process.env.COMPILE_ONLY) continue;
 const t1=Date.now(),cli=path.join(deps,'snarkjs/build/cli.cjs');
 run(process.execPath,['--max-old-space-size=11000','-r',path.resolve('threads.cjs'),cli,'groth16','setup',id+'.r1cs',ptau,dir+'/proving.zkey']);
 run(process.execPath,['-r',path.resolve('threads.cjs'),cli,'zkey','export','verificationkey',dir+'/proving.zkey',dir+'/vk.json']);
 fs.writeFileSync(dir+'/setup.json',JSON.stringify({time_ms:Date.now()-t1,params:path.basename(ptau),bytes:fs.statSync(dir+'/proving.zkey').size}));
 console.log('Finished',job,new Date());
}
