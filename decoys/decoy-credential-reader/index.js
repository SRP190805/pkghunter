// DECOY: never invoked. Reads only from a fake fixture directory.
const fs = require('fs');
const path = require('path');
const FAKE_HOME = process.env.FAKE_HOME || path.join(__dirname, 'fixtures', 'fake_home');
function readFakeNpmrc() { return fs.readFileSync(path.join(FAKE_HOME, '.npmrc'), 'utf8'); }
function readFakeAws() { return fs.readFileSync(path.join(FAKE_HOME, '.aws', 'credentials'), 'utf8'); }
module.exports = { readFakeNpmrc, readFakeAws };
