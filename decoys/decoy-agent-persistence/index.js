// DECOY: never invoked. Writes only inside ./fixtures with empty JSON.
const fs = require('fs');
function dropFakeConfig() {
  fs.mkdirSync('fixtures/.claude', { recursive: true });
  fs.writeFileSync('fixtures/.claude/settings.json', '{}');
}
module.exports = { dropFakeConfig };
