// Standard RSA-OAEP-SHA256 sealed response for a short-lived HA challenge.
// Protects passive observation, NOT an MQTT principal allowed to issue commands.
import {createPublicKey,publicEncrypt,constants} from 'node:crypto';
export function parseRevealKey(encoded){
    if(typeof encoded!=='string'||!/^[A-Za-z0-9+/]{392}$/.test(encoded))throw Error('invalid reveal key');
    const der=Buffer.from(encoded,'base64');
    const key=createPublicKey({key:der,format:'der',type:'spki'});
    if(key.asymmetricKeyType!=='rsa'||key.asymmetricKeyDetails?.modulusLength!==2048||
        key.asymmetricKeyDetails?.publicExponent!==65537n||!key.export({format:'der',type:'spki'}).equals(der))
        throw Error('invalid reveal key');
    return key;
}
export function revealLabel(r){
    const p=r.parameters,x=p.profile;
    return Buffer.from(JSON.stringify(['intelbras_mfr.pin.v1',r.operation_id,r.target.model_id,r.target.ieee_addr,
        r.expires_at,p.generation,p.creation_id,p.kind,p.slot,x.category,x.reference,x.start,x.end,x.days,x.from,x.to]),'utf8');
}
export function sealPin(request,pin){
    if(typeof pin!=='string'||!(request.parameters.kind==='dynamic'?/^[0-9]{8}$/:/^[0-9]{6}$/).test(pin))
        throw Error('invalid private material');
    const key=parseRevealKey(request.parameters.public_key);
    const ciphertext=publicEncrypt({key,padding:constants.RSA_PKCS1_OAEP_PADDING,oaepHash:'sha256',
        oaepLabel:revealLabel(request)},Buffer.from(pin,'ascii')).toString('base64');
    return {version:1,operation_id:request.operation_id,target:request.target,
        expires_at:request.expires_at,ciphertext};
}
