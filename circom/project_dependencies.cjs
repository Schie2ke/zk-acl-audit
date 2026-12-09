'use strict';

const path = require('node:path');
// Hash-locked drivers accept this override for the project's npm installation.
process.env.ZKFW_NODE_MODULES = path.resolve(process.env.ZKFW_NODE_MODULES || path.join(__dirname, '../node_modules'));
