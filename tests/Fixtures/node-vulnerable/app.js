const cp = require('child_process');
module.exports = (req) => { eval(req.query.x); cp.exec('ls ' + req.query.d); };
