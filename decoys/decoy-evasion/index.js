// Harmless: runs the text "1+1" using a split-up function name. Never invoked.
const name = 'ev' + 'al';
function run() { return globalThis[name]('1+1'); }
module.exports = { run };
