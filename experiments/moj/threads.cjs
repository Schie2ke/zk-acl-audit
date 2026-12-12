const os=require("os"), cpus=os.cpus().slice(0,4);os.cpus=()=>cpus;os.availableParallelism=()=>cpus.length;
