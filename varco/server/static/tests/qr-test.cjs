/* Golden matrices matched byte-for-byte to installed upstream QRCode 0.12.0, ECC M. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const crypto = require('node:crypto');
const path = require('node:path');
const context = {globalThis:{}};
vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../qr.js'),'utf8'),context);
const cases = [
 ['https://giorgiobrullo.dev/#varco-invite='+'A'.repeat(43),37,'0eb7d58b3616fd0a8acd576424d9b98458008625537d60172da1047be7721545'],
 ['https://example.com:9443/#varco-invite='+'abc_123-'.repeat(12),49,'0a80461e47ee6272a0778761dac84d4054d50d58cbeafb8f528efa3efce7b6bc'],
 ['https://example.com/#varco-invite='+'x'.repeat(512),89,'cdc2531dea514da764d9244894461bca4915231c848c4f8cac82625e86beac06']
];
for(const [value,size,digest] of cases){
 const matrix=context.globalThis.VarcoQR.matrix(value);
 assert.equal(matrix.length,size);
 assert.equal(crypto.createHash('sha256').update(JSON.stringify(matrix)).digest('hex'),digest);
}
for(const value of ['', '\u202e','x'.repeat(1001)]) assert.throws(()=>context.globalThis.VarcoQR.matrix(value));
console.log('6 QR golden-matrix/boundary checks passed; upstream matrix agreement, not a physical scan test.');
