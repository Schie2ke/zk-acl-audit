'use strict';
const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');
require('../project_dependencies.cjs');
const deps = process.env.ZKFW_NODE_MODULES;
const {CircomRunner, bindings} = require(path.join(deps, 'circom2'));
const name = 'fw_replace1_N128_Q2_k4';
async function build() {
  const out = path.resolve(process.argv[2]);
  const ptau = path.resolve(process.argv[3]);
  fs.mkdirSync(out, {recursive:true});
  fs.cpSync(path.join(__dirname,'../circuits'), path.join(out,'circuits'), {recursive:true});
  fs.cpSync(path.join(__dirname,'../circomlib'), path.join(out,'circomlib'), {recursive:true});
  fs.copyFileSync(path.join(__dirname,name+'.circom'), path.join(out,name+'.circom'));
  process.chdir(out);
  const compiler = fs.readFileSync(path.join(deps,'circom2/circom.wasm'));
  fs.mkdirSync(name,{recursive:true});
  const runner = new CircomRunner({args:[name+'.circom','-l','circuits','-l','circomlib','--r1cs','--wasm','--O2','-o',name],
    env:process.env, preopens:{'.':'.'}, bindings:{...bindings,fs,path:path.posix}});
  await runner.execute(compiler);
  const r1cs = path.join(out,name,name+'.r1cs');
  const cli = path.join(deps,'snarkjs/build/cli.cjs');
  const zkey = path.join(out,name,name+'.zkey');
  const run = args => execFileSync(process.execPath,[cli,...args],{stdio:'inherit'});
  run(['groth16','setup',r1cs,ptau,zkey]);
  run(['zkey','export','verificationkey',zkey,path.join(out,name,'verification_key.json')]);
}
build().catch(e=>{console.error(e);process.exitCode=1;});
