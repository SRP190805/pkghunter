// Honest config loader: reads a local .env file for settings. Never invoked.
const fs = require('fs');
function loadConfig() { return fs.readFileSync('.env', 'utf8'); }
module.exports = { loadConfig };
