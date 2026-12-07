import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';
import {webcrypto,createPublicKey,publicEncrypt,constants} from 'node:crypto';
const code=readFileSync(new URL('../custom_components/intelbras_mfr/pin-browser-crypto.js',import.meta.url),'utf8');
function browser(random=true){
  const context=vm.createContext({isSecureContext:false,navigator:{appName:'Netscape',userAgent:'MFR test browser'},crypto:random?{getRandomValues:a=>webcrypto.getRandomValues(a)}:undefined,
    setTimeout,clearTimeout,Uint8Array,Uint32Array,ArrayBuffer,TextEncoder,TextDecoder});
  context.window=context;context.self=context;
  vm.runInContext(code,context);
  return context.IntelbrasMFRPinCrypto;
}
const label=new TextEncoder().encode(JSON.stringify(['intelbras_mfr.browser_pin.v1','a'.repeat(32),'b'.repeat(32)]));
function encrypt(challenge,pin,oaepLabel=label){
  const key=createPublicKey({key:Buffer.from(challenge.public_key,'base64'),format:'der',type:'spki'});
  assert.equal(key.asymmetricKeyDetails.modulusLength,2048);
  assert.equal(key.asymmetricKeyDetails.publicExponent,65537n);
  return publicEncrypt({key,padding:constants.RSA_PKCS1_OAEP_PADDING,oaepHash:'sha256',oaepLabel},Buffer.from(pin)).toString('base64');
}
test('HTTP browser with getRandomValues but no subtle interoperates with OpenSSL and consumes challenge once',{timeout:45000},async()=>{
  const api=browser();assert.equal(api.available(),true);
  const c=await api.create();assert.match(c.public_key,/^[A-Za-z0-9+/]{392}$/);
  const ciphertext=encrypt(c,'12345678');
  assert.equal(new TextDecoder().decode(c.decrypt(ciphertext,label)),'12345678');
  assert.throws(()=>c.decrypt(ciphertext,label));
  c.close();
});
test('HTTP reveal rejects mismatched OAEP label and burns key',{timeout:45000},async()=>{
  const c=await browser().create();
  const ciphertext=encrypt(c,'654321',new TextEncoder().encode('wrong label'));
  assert.throws(()=>c.decrypt(ciphertext,label));
  assert.throws(()=>c.decrypt(encrypt(c,'654321'),label));
});
test('HTTP reveal fails closed without cryptographic random or after cancellation',async()=>{
  const api=browser(false);assert.equal(api.available(),false);await assert.rejects(api.create());
  await assert.rejects(browser().create(()=>false));
});
