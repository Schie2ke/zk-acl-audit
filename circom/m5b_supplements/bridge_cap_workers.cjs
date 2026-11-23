'use strict';
const os = require('node:os');
const cpus = os.cpus();
os.cpus = () => cpus.slice(0, 4);
