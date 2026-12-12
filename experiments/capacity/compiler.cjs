const path=require("path"),fs=require("fs"),deps=process.env.ZKFW_NODE_MODULES;
const {CircomRunner,bindings}=require(path.join(deps,"circom2"));
new CircomRunner({args:process.argv.slice(2),env:process.env,preopens:{'.':'.'},bindings:{...bindings,fs,path:path.posix}}).execute(fs.readFileSync(path.join(deps,'circom2/circom.wasm'))).catch(e=>{console.error(e);process.exit(1)});
