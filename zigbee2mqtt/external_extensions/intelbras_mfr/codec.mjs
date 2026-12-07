import {createHash, createCipheriv, createDecipheriv, randomBytes} from 'node:crypto';
import {MFR_MODELS, normalizedIeee, fail} from './common.mjs';
// Fixed-width control field validated on the MFR 3000 V; its meaning and compatibility with other firmware remain unverified.
const CONTROL_FIELD = Buffer.alloc(8);

/* Keep the codec local to the extension; never log decrypted payloads or derived key material. */
let seq = randomBytes(1)[0];
const asId = (v) => {
    if (!Number.isInteger(v) || v < 1 || v > 65535) throw new RangeError('userId must be 1..65535');
    return v;
};
function frame(type, aux, body) {
    if (!Buffer.isBuffer(body) || body.length > 128) throw new TypeError('body');
    const b = Buffer.alloc(7 + body.length);
    b[0] = 4;
    b.writeUInt16BE(body.length + 4, 1);
    b[3] = type; b[4] = aux;
    b.writeUInt16BE(body.length, 5);
    body.copy(b, 7);
    return b;
}
function encrypt({ieeeAddr, modelId, clear, sequence}) {
    if (typeof ieeeAddr !== 'string' || !normalizedIeee(ieeeAddr)) {
        throw new Error('Unexpected lock IEEE');
    }
    if (!MFR_MODELS.has(modelId)) throw new Error('Unexpected lock Model ID');
    if (modelId === 'LC0001') fail('MFR 7000 generic codec is receive-only');
    const macLE = Buffer.from(ieeeAddr.slice(2), 'hex').reverse();
    const key = createHash('sha256').update(macLE).digest();
    const iv = createHash('sha256').update(Buffer.from(modelId,'ascii')).digest().subarray(0,16);
    const cipher = createCipheriv('aes-256-cbc',key,iv); // PKCS7 implicit
    const n = sequence === undefined ? (seq = (seq + 1) & 255) : sequence;
    if (!Number.isInteger(n) || n < 0 || n > 255) throw new RangeError('sequence');
    return Buffer.concat([Buffer.from([n]),cipher.update(clear),cipher.final()]);
}
function createUserClear(id, profile=null) {
    if (profile !== null) return frame(0xcd,0,policyBody(id,profile));
    const b = Buffer.alloc(16);
    b.writeUInt16BE(asId(id),0);
    // Default permanent-profile policy.
    b[13] = 23; b[14] = 59; b[15] = 0x7f;
    return frame(0xcd,0,b);
}
/* Policy changes use the Registry-provided local schedule; commit requires an exact correlated echo. */
function policyBody(id, p) {
    if (!p || typeof p !== 'object' || Array.isArray(p) ||
        Object.keys(p).sort().join(',') !== 'days_mask,end_epoch,from_hh,from_mm,mode,start_epoch,to_hh,to_mm')
        fail('CE profile shape mismatch');
    const required=['start_epoch','end_epoch','from_hh','from_mm','to_hh','to_mm','days_mask'];
    if (!required.every(k=>typeof p[k]==='number' && Number.isInteger(p[k])))
        fail('CE profile requires numeric integers');
    if (!['period','permanent'].includes(p.mode) ||
        p.start_epoch < 0 || p.end_epoch < 0 ||
        p.start_epoch > 0xffffffff || p.end_epoch > 0xffffffff ||
        p.from_hh<0 || p.from_hh>23 || p.to_hh<0 || p.to_hh>23 ||
        p.from_mm<0 || p.from_mm>59 || p.to_mm<0 || p.to_mm>59 ||
        p.days_mask<1 || p.days_mask>127) fail('CE invalid fields');
    if (p.mode === 'permanent' && (p.start_epoch !== 0 || p.end_epoch !== 0 ||
        p.from_hh !== 0 || p.from_mm !== 0 || p.to_hh !== 23 || p.to_mm !== 59 || p.days_mask !== 127))
        fail('CE permanent must use safe canonical full-access profile');
    if (p.mode === 'period' && (p.start_epoch === 0 || p.end_epoch === 0 ||
        p.start_epoch>p.end_epoch || p.from_hh*60+p.from_mm>=p.to_hh*60+p.to_mm))
        fail('CE invalid period');
    const b=Buffer.alloc(16); b.writeUInt16BE(asId(id),0);
    b[2]=p.mode==='period'?1:0;
    b.writeUInt32BE(p.start_epoch,3); b.writeUInt32BE(p.end_epoch,7);
    b[11]=p.from_hh; b[12]=p.from_mm; b[13]=p.to_hh; b[14]=p.to_mm;
    b[15]=p.days_mask;
    return b;
}
/* Manual clock synchronization uses explicit installation time and has no application-level acknowledgement. */
// Explicit writes require an installation time zone; passive observations may use the host.
function validatedClockZone(zone) {
    if (typeof zone !== 'string' || zone.length > 64 ||
        !/^[A-Za-z0-9_+./-]+$/.test(zone)) fail('invalid IANA timezone');
    try { new Intl.DateTimeFormat('en-US',{timeZone:zone}).format(new Date()); }
    catch { fail('unknown IANA timezone'); }
    return zone;
}
function hostClockZone() {
    return validatedClockZone(Intl.DateTimeFormat().resolvedOptions().timeZone || 'Etc/UTC');
}
function zoneClock(nowMs=Date.now(),timeZone=hostClockZone()) {
    timeZone=validatedClockZone(timeZone);
    const d=new Date(nowMs);
    if (!Number.isFinite(nowMs) || d.getUTCFullYear()<2020 || d.getUTCFullYear()>2100)
        fail('server clock outside safe range; check NTP before RTC sync');
    const parts=Object.fromEntries(new Intl.DateTimeFormat('en-GB', {
        timeZone, year:'numeric', month:'2-digit', day:'2-digit',
        hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'
    }).formatToParts(d).filter(p=>p.type!=='literal').map(p=>[p.type,Number(p.value)]));
    const adjusted=Math.floor(nowMs/1000);
    const local=Math.floor(Date.UTC(parts.year,parts.month-1,parts.day,parts.hour,parts.minute,parts.second)/1000);
    const offset=local-adjusted;
    if (Math.abs(offset)>14*3600 || adjusted<0 || local<0 || adjusted>0xffffffff || local>0xffffffff)
        fail('invalid clock or timezone offset');
    return {adjusted,local,offset,timeZone};
}
function clockSyncClear(c) {
    const b=Buffer.alloc(11);
    b[0]=0x24; b.writeUInt16BE(8,1);
    b.writeUInt32BE(c.adjusted,3);b.writeUInt32BE(c.local,7);
    return b;
}
function editUserPolicyClear(id,p) {return frame(0xce,0,policyBody(id,p));}
/* Temporary PIN builders must not log credential values or encoded requests. */
function temporaryPinBody(p, edit=false) {
    if (!p || typeof p !== 'object') fail('temporary PIN profile missing');
    const reference=asId(p.reference_id);
    const credential=edit ? asId(p.credential_id) : 0;
    if (typeof p.pin !== 'string' || !/^[0-9]{6}$/.test(p.pin)) fail('temporary PIN must be six ASCII digits');
    const unique=p.mode==='one_time';
    if (!unique && p.mode!=='scheduled') fail('temporary PIN mode invalid');
    if (edit && unique) fail('editing one-time PIN unsupported by evidence');
    if (!Number.isInteger(p.start_epoch) || !Number.isInteger(p.end_epoch) ||
        p.start_epoch < 1577836800 || p.end_epoch > 4102444800 || p.end_epoch<=p.start_epoch)
        fail('invalid temporary PIN validity');
    let days=0,from=[0,0],to=[0,0];
    if (!unique) {
        days=p.days_mask;
        if (!Number.isInteger(days) || days<1 || days>0x7f) fail('invalid scheduled days');
        for (const k of ['from_hh','to_hh']) if (!Number.isInteger(p[k]) || p[k]<0 || p[k]>23) fail('invalid hour');
        for (const k of ['from_mm','to_mm']) if (!Number.isInteger(p[k]) || p[k]<0 || p[k]>59) fail('invalid minute');
        from=[p.from_hh,p.from_mm];to=[p.to_hh,p.to_mm];
        if (from[0]*60+from[1]>=to[0]*60+to[1]) fail('empty daily access window');
    }
    const b=Buffer.alloc(27);
    b.writeUInt16BE(reference,0);b[2]=0;b[3]=1;b.writeUInt16BE(credential,4);
    b.writeUInt32BE(p.start_epoch,6);b.writeUInt32BE(p.end_epoch,10);
    b[14]=unique?0:2;b[15]=days;b[16]=from[0];b[17]=from[1];b[18]=to[0];b[19]=to[1];
    b[20]=unique?1:0;b.write(p.pin,21,6,'ascii');
    return b;
}
function temporaryDeleteBody(p) {
    if (!p || typeof p !== 'object') fail('temporary PIN delete profile missing');
    const b=Buffer.from([0,0,0,1,0,0]);
    b.writeUInt16BE(asId(p.reference_id),0);
    b.writeUInt16BE(asId(p.credential_id),4);
    return b;
}
function temporaryCreateClear(p) {return frame(0x18,0,temporaryPinBody(p));}
function temporaryEditClear(p) {return frame(0x1a,0,temporaryPinBody(p,true));}
function temporaryDeleteClear(p) {return frame(0x19,0,temporaryDeleteBody(p));}
/* Removing a profile also removes its credentials; individual credential removal uses a separate operation. */
function deleteUserClear(id) {
    const body=Buffer.alloc(2);
    body.writeUInt16BE(asId(id), 0);
    return frame(0xcf, 0, body);
}
function deleteCredentialClear(userId, credentialId, kind) {
    const type=kind === 'bio' ? 3 : kind === 'pin' ? 1 : null;
    if (type === null) fail('credential deletion kind must be bio or pin');
    const b=Buffer.from([type,0,1,0,0,0,0,1]);
    b.writeUInt16BE(asId(userId),3);
    b.writeUInt16BE(asId(credentialId),5);
    return frame(0x37,0,b);
}
function enrollClear(id, kind=3, mode=0) {
    if (![0,0xfe].includes(mode) || ![1,3].includes(kind)) fail('unsupported enrollment mode/kind');
    const b=Buffer.alloc(7);
    b[0]=kind; b[1]=mode; b[2]=1; b.writeUInt16BE(asId(id),3); b[5]=3; b[6]=0xe7;
    return frame(0x36,0,b);
}
/** Remote control payload with fixed-length control field. */
function controlClear(value) {
    if (value !== 0 && value !== 1) fail('remote control: only 0=lock or 1=unlock');
    return frame(0x31, 0, Buffer.concat([Buffer.from([value,0,1]),CONTROL_FIELD,Buffer.from([0,1])]));
}
// Only this fixed-operation encoder is exported for the volume trial. No arbitrary TX input.
function encodeMfr7000Volume({ieeeAddr,volume,mode}) {
    if (!normalizedIeee(ieeeAddr) || mode!=='plaintext' || !Number.isInteger(volume) || volume<0 || volume>3)
        fail('invalid MFR 7000 volume trial: plaintext and integer 0..3 only');
    const sequence=seq=(seq+1)&127;
    return Buffer.concat([Buffer.from([sequence]),frame(0x13,4,Buffer.from([volume]))]);
}
// Fixed remote-control trial only. Never accepts a caller-supplied credential
// or registers one. No automatic fallback on refusal.
function encodeMfr7000RemoteTrial({ieeeAddr,value}) {
    if (!normalizedIeee(ieeeAddr) || ![0,1].includes(value)) fail('invalid MFR 7000 remote trial');
    const sequence=seq=(seq+1)&127;
    return Buffer.concat([Buffer.from([sequence]),controlClear(value)]);
}
// Only ephemeral, locally generated authorization trial records are passed here.
// No production credential storage, no caller-supplied MQTT secret.
const MFR7000_AUTH_TRIAL_SECONDS=1800;
function trialCode(code) {
    if(typeof code!=='string'||!/^\d{8}$/.test(code))fail('invalid authorization trial record');
    return Buffer.from(code,'ascii');
}
function encodeMfr7000AuthorizationTrial({ieeeAddr,code,start,end}) {
    if(!normalizedIeee(ieeeAddr)||!Number.isInteger(start)||!Number.isInteger(end)||
        start<1577836800||end>4102444800||end-start!==MFR7000_AUTH_TRIAL_SECONDS)
        fail('invalid authorization trial validity');
    const body=Buffer.alloc(21);
    body.set([1,0,1]);body.writeUInt32BE(start,3);body.writeUInt32BE(end,7);
    body.writeUInt16BE(0xffff,11);trialCode(code).copy(body,13);
    return Buffer.concat([Buffer.from([seq=(seq+1)&127]),frame(0x30,0,body)]);
}
function encodeMfr7000AuthorizedControl({ieeeAddr,code,value}) {
    if(!normalizedIeee(ieeeAddr)||![0,1].includes(value))fail('invalid authorized trial action');
    const body=Buffer.concat([Buffer.from([value,0,1]),trialCode(code),Buffer.from([0,1])]);
    return Buffer.concat([Buffer.from([seq=(seq+1)&127]),frame(0x31,0,body)]);
}
// Manual, explicitly zoned time sync; construct at actual queue submission.
function encodeMfr7000ClockTrial({ieeeAddr,timeZone,nowMs=Date.now()}) {
    if (!normalizedIeee(ieeeAddr)) fail('invalid MFR 7000 clock trial target');
    const clock=zoneClock(nowMs,validatedClockZone(timeZone));
    return Buffer.concat([Buffer.from([seq=(seq+1)&127]),clockSyncClear(clock)]);
}
// Owner-present enrollment trial: no supplied PIN, biometric data or RFID identifier.
function encodeMfr7000CredentialTrial({ieeeAddr,action,kind,group,slot}) {
    if(!normalizedIeee(ieeeAddr)||![1,2,3].includes(kind)||!Number.isInteger(group)||group<1||group>=999)
        fail('invalid credential trial target');
    let clear;
    if(action==='START'||action==='CLOSE') {
        const body=Buffer.from([kind,action==='START'?0:0xfe,1,0,0,3,0xe7]);
        body.writeUInt16BE(group,3);clear=frame(0x36,0,body);
    } else if(action==='DELETE'&&Number.isInteger(slot)&&slot>=1&&slot<999) {
        const body=Buffer.from([kind,0,1,0,0,0,0,1]);
        body.writeUInt16BE(group,3);body.writeUInt16BE(slot,5);clear=frame(0x37,0,body);
    } else fail('invalid credential trial action');
    return Buffer.concat([Buffer.from([seq=(seq+1)&127]),clear]);
}
// LC0001 temporary credentials use a category byte, unlike legacy models.
function validMfr7000TemporaryProfile(p) {
    return !!p&&[0,0x20].includes(p.category)&&Number.isInteger(p.reference)&&p.reference>=1&&p.reference<=255&&
        typeof p.pin==='string'&&/^[0-9]{6}$/.test(p.pin)&&
        Number.isInteger(p.start)&&Number.isInteger(p.end)&&p.start>=1577836800&&p.end<=4102444800&&
        (p.category===0 ? p.end-p.start===86400&&p.days===0&&p.from===0&&p.to===0 :
            p.end-p.start>=600&&p.end-p.start<=86400&&Number.isInteger(p.days)&&p.days>=1&&p.days<=127&&
            Number.isInteger(p.from)&&Number.isInteger(p.to)&&p.from>=0&&p.to<=1439&&p.from<p.to);
}
function encodeMfr7000TemporaryTrial({ieeeAddr,action,profile,group}) {
    if(!normalizedIeee(ieeeAddr))fail('invalid temporary trial target');
    let clear;
    if(action==='DELETE_EMPTY_GROUP'){
        if(!Number.isInteger(group)||group<1||group>=999)fail('invalid test group');
        const b=Buffer.from([0,0,1,0,0,3,0xe7,0]);b.writeUInt16BE(group,3);clear=frame(0x37,0,b);
    } else {
        if(!validMfr7000TemporaryProfile(profile))fail('invalid temporary trial profile');
        const {category,reference,pin,start,end,days,from,to,slot}=profile;
        if(action==='DELETE'){
            if(!Number.isInteger(slot)||slot<1||slot>=999)fail('invalid temporary test slot');
            const b=Buffer.from([category,reference,0,1,0,0]);b.writeUInt16BE(slot,4);clear=frame(0x19,0,b);
        }else if(action==='CREATE'||action==='EDIT'){
            if(action==='EDIT'&&(category!==0x20||!Number.isInteger(slot)||slot<1||slot>=999))fail('invalid scheduled test edit');
            const b=Buffer.alloc(27);b.set([category,reference,0,1]);
            b.writeUInt16BE(action==='EDIT'?slot:0,4);b.writeUInt32BE(start,6);b.writeUInt32BE(end,10);
            b.set([category===0?0:2,days,Math.floor(from/60),from%60,Math.floor(to/60),to%60,category===0?1:0],14);
            b.write(pin,21,6,'ascii');clear=frame(action==='CREATE'?0x18:0x1a,0,b);
        }else fail('invalid temporary trial action');
    }
    return Buffer.concat([Buffer.from([seq=(seq+1)&127]),clear]);
}
const MFR7000_DYNAMIC_SECONDS=300;
function encodeMfr7000DynamicTrial({ieeeAddr,pin,start,end}) {
    if(!normalizedIeee(ieeeAddr)||typeof pin!=='string'||!/^[0-9]{8}$/.test(pin)||
        !Number.isInteger(start)||!Number.isInteger(end)||start<1577836800||end>4102444800||
        end-start!==MFR7000_DYNAMIC_SECONDS)fail('invalid dynamic PIN trial record');
    const data=Buffer.alloc(16);
    data[0]=seq=(seq+1)&127;data[1]=0xc1;data.writeUInt16BE(12,2);
    data.writeUInt32BE(end,4);data.write(pin,8,8,'ascii');
    return data;
}
function volumeClear(v) {
    if (!Number.isInteger(v) || v < 0 || v > 5) throw new RangeError('volume 0..5');
    return frame(0xd3,4,Buffer.from([v]));
}
/** Structurally validating READ-ONLY decoder for the lock's proprietary APS replies.
 * Returns safe metadata, never plaintext credential data or AES material.
 * The caller never treats the presence of a reply as successful enrollment.
 */
/* Publish structured metadata only. Structural validation is not cryptographic authentication or proof of application success. */
// LC0001: explicit model-specific receive-only grammar from issue #4, sessions A-D.
// Administrative replies are observations only, not registry confirmation.
// References remain opaque until correlated with a validated operation.
function decodeMfr7000(data) {
    const reject=reason=>({decoded:null,reason});
    if (!Buffer.isBuffer(data) || data.length<4 || data.length>128)
        return reject('mfr7000_invalid_aps_length');
    const format=data[1], length=data.readUInt16BE(2), body=data.subarray(4);
    if (length!==body.length) return reject('mfr7000_length_mismatch');
    const result={format,type:null,aux:null,bodyLength:length,tlvTypes:[],events:[],
        userId:null,credentialId:null,kind:null,statusByte:null,step:null,detailByte:null,
        clockLocalSeconds:null,volumeReported:null,batteryReported:null};
    const ok=()=>({decoded:result,reason:'ok'});
    if (format===0x24 && length===0) {
        result.events.push({event:'heartbeat'});return ok();
    }
    // Issue #4 A-D: reserved zero followed by UTC epoch, or all zeros when unsynced.
    if (format===0x23) {
        if (length<9 || body[0]!==0) return reject('mfr7000_rx23_prefix');
        const epoch=body.readUInt32BE(1);
        if(epoch!==0 && (epoch<1577836800 || epoch>4102444800)) return reject('mfr7000_rx23_prefix');
        result.clockUtcSeconds=epoch||null;
        const dp=body[5], aux=body[6], n=body.readUInt16BE(7), v=body.subarray(9);
        if(n!==v.length) return reject('mfr7000_tlv_length_mismatch');
        result.bodyLength=length-5;
        result.tlvTypes=[dp];
        const method={1:'fingerprint',2:'pin',5:'rfid',7:'inside'}[dp];
        if (method && aux===2 && n===4) {
            result.events.push({event:'access',method,...(method==='inside'?{}:{access_ref_be32:v.readUInt32BE(0)})});
            return ok();
        }
        if(dp===8 && aux===1 && n===1 && [0,1].includes(v[0])){
            result.events.push({event:'lock_state',lock_source:'dp08',lock_state:v[0]?'unlocked':'locked',lock_state_raw:v[0]});
            return ok();
        }
        if([3,4,0x29].includes(dp) && aux===2 && n===4){
            result.events.push({event:'access_candidate',method:({3:'temporary_pin',4:'dynamic_pin',0x29:'remote'})[dp],access_ref_be32:v.readUInt32BE(0)});
            return ok();
        }
        if(dp===0x16&&aux===1&&n===1&&[0,1].includes(v[0])){
            result.events.push({event:'auxiliary_dp16',value:v[0]});return ok();
        }
        return reject('mfr7000_unverified_dp');
    }
    if(format===0x05 && length>=4) {
        const type=body[0],aux=body[1],n=body.readUInt16BE(2),v=body.subarray(4);
        if(n!==v.length)return reject('mfr7000_body_length_mismatch');
        Object.assign(result,{type,aux,bodyLength:n});
        if(type===0x2f&&aux===4&&n===1&&[0,1].includes(v[0])){
            result.events.push({event:'lock_state',lock_source:'state2f',lock_state:v[0]?'locked':'unlocked',lock_state_raw:v[0]});return ok();
        }
        if(type===0x39&&aux===1&&n===1&&[0,1].includes(v[0])){
            result.events.push({event:'state_correlation',value:v[0]});return ok();
        }
        if(type===0x0a&&aux===2&&n===4&&v.readUInt32BE(0)<=100){
            result.events.push({event:'battery_candidate',value:v.readUInt32BE(0)});return ok();
        }
        if(type===0x09&&aux===4&&n===1&&[0,1,2].includes(v[0])){
            result.events.push({event:({0:'incorrect_fingerprint',1:'incorrect_pin',2:'incorrect_rfid'})[v[0]],code:v[0]});return ok();
        }
        if(type===0x13&&aux===4&&n===1&&v[0]<=3){
            result.volumeReported=v[0];result.events.push({event:'volume_report',volume:v[0]});return ok();
        }
        if(type===0x36&&aux===0&&n===9&&[1,2,3].includes(v[0])&&[0,0xfc,0xfd,0xfe,0xff].includes(v[1])&&v[2]===1){
            result.events.push({event:'enrollment_observation',kind:v[0],stage:v[1],group_ref:v.readUInt16BE(3),slot_ref:v.readUInt16BE(5),progress:v[7],detail:v[8]});return ok();
        }
        if(type===0x37&&aux===0&&n===9&&[0,1,2,3].includes(v[0])&&v[1]===0&&v[2]===1&&
            ((v[0]===0&&v.readUInt16BE(5)===999&&v[7]===0)||(v[0]!==0&&v[7]===1))&&[0,255].includes(v[8])){
            result.events.push({event:'deletion_observation',kind:v[0],group_ref:v.readUInt16BE(3),slot_ref:v.readUInt16BE(5),status:v[8]});return ok();
        }
        if([0x18,0x19,0x1a].includes(type)&&aux===0&&n===7&&[0,0x20].includes(v[0])&&v.readUInt16BE(2)===1){
            result.events.push({event:'temporary_pin_observation',opcode:type,reference:v.readUInt16BE(0),slot_ref:v.readUInt16BE(4),status:v[6]});return ok();
        }
        if(type===0x30&&aux===0&&n===3&&v[1]===0&&v[2]===1){
            result.events.push({event:'remote_reply_observation',opcode:type,status:v[0]});return ok();
        }
        if(type===0x31&&aux===0&&n===3){
            result.events.push({event:'remote_reply_observation',opcode:type,status:v[0],detail_bytes:[v[1],v[2]],
                known_success_shape:v.equals(Buffer.from([0,0,1])), known_refusal_shape:v.equals(Buffer.from([3,0,1]))||v.equals(Buffer.from([2,0,1]))});return ok();
        }
        return reject('mfr7000_unverified_type');
    }
    if(format===0xc1&&length===1&&body[0]===0){
        result.events.push({event:'dynamic_pin_observation',status:body[0]});return ok();
    }
    return reject('mfr7000_unverified_format');
}

function decodeInboundDiagnostic({ieeeAddr, modelId, data}) {
    if (typeof ieeeAddr !== 'string' || !normalizedIeee(ieeeAddr)) {
        return {decoded: null, reason: 'wrong_ieee'};
    }
    if (!MFR_MODELS.has(modelId)) return {decoded: null, reason: 'wrong_model'};
    if (modelId === 'LC0001') return decodeMfr7000(data);
    if (!Buffer.isBuffer(data) || data.length < 17 || (data.length - 1) % 16 !== 0) {
        return {decoded: null, reason: 'invalid_aps_length'};
    }
    const macLE = Buffer.from(ieeeAddr.slice(2), 'hex').reverse();
    const key = createHash('sha256').update(macLE).digest();
    const iv = createHash('sha256').update(Buffer.from(modelId,'ascii')).digest().subarray(0,16);
    let clear;
    try {
        const cipher = createDecipheriv('aes-256-cbc', key, iv);
        clear = Buffer.concat([cipher.update(data.subarray(1)), cipher.final()]);
    } catch {
        return {decoded: null, reason: 'cbc_padding_invalid'};
    }
    if (clear.length < 7) return {decoded: null, reason: 'clear_frame_too_short'};
    const fmt = clear[0];
    if (fmt === 0x23) {
        // Parse bounded TLV-style notification fields.
        const declared = clear.readUInt16BE(1);
        const end = declared + 3;
        if (end < 8 || end + 9 !== clear.length) {
            return {decoded: null, reason: 'tlv_envelope_length_mismatch'};
        }
        const tlvTypes=[];
        const events=[];
        let pos=8;
        while (pos < end) {
            if (pos + 4 > end) return {decoded: null, reason: 'tlv_header_truncated'};
            const dp=clear[pos];
            const n=clear.readUInt16BE(pos+2);
            if (pos + 4 + n > end) return {decoded: null, reason: 'tlv_value_truncated'};
            const value=clear.subarray(pos+4, pos+4+n);
            tlvTypes.push(dp);
            // Interpret only verified fields.
            // 0x08 = lock actuator state; NOT physical door open/closed.
            if (dp === 0x08 && n === 1 && (value[0] === 0 || value[0] === 1)) {
                events.push({event: 'lock_state', lock_state: value[0] ? 'unlocked' : 'locked', lock_state_raw: value[0], lock_source:'dp08'});
            }
            // Fingerprint and personal PIN credential references are method-scoped; unknown bits must not be interpreted as a user ID.
            if ((dp === 0x01 || dp === 0x02) && n === 4) {
                const id=value.readUInt16BE(2);
                events.push({event: 'access', method:dp === 0x01 ? 'fingerprint' : 'pin',
                    access_ref_be32:value.readUInt32BE(0),
                    ...(id !== 0 ? {credential_id:id} : {})});
            }
            // A temporary credential event does not distinguish one-time from scheduled PIN use.
            if (dp === 0x03 && n === 4) {
                const id=value.readUInt16BE(2);
                events.push({event:'access', method:'temporary_pin',
                    access_ref_be32:value.readUInt32BE(0),
                    ...(id !== 0 ? {credential_id:id} : {})});
            }
            // An administrator PIN event does not identify an ordinary credential.
            if (dp === 0xd5 && n === 4 && value[0] === 1) {
                events.push({event:'access', method:'administrator_pin'});
            }
            // A remote access report does not identify an actor or credential.
            if (dp === 0x29 && n === 4 && clear[pos+1] === 0x02) {
                events.push({event:'access', method:'remote'});
            }
            if (dp === 0x07 && n === 4) {
                events.push({event: 'access', method: 'inside'});
            }
            // D6 change notification (7 bytes). BE16 at +4 is a distinct
            // reference, NOT the canonical credential ID from RX 0x36 +5.
            if (dp === 0xd6 && n === 7) {
                const credentialType={0:'personal_pin',2:'fingerprint',3:'temporary_pin',6:'user'}[value[0]];
                const change={0:'added',1:'removed',3:'edited'}[value[1]];
                events.push({event: 'registry_change',
                    credential_kind:credentialType ?? 'unknown', kind_code:value[0],
                    change:change ?? 'unknown', change_code:value[1],
                    user_id:value.readUInt16BE(2),
                    credential_ref_d6:value.readUInt16BE(4)});
            }
            pos += 4 + n;
        }
        if (pos !== end) return {decoded: null, reason: 'tlv_parse_mismatch'};
        // Use the reported clock for drift measurement, not identity.
        const clockLocalSeconds=clear[3]===0 ? clear.readUInt32BE(4) : null;
        return {decoded: {format: fmt, type: null, aux: null, bodyLength: end-8,
            tlvTypes, events, userId: null, credentialId: null,
            kind: null, statusByte: null, step: null, detailByte: null,
            clockLocalSeconds: clockLocalSeconds !== null && clockLocalSeconds >= 1577836800 && clockLocalSeconds <= 4102444800 ? clockLocalSeconds : null}, reason: 'ok'};
    }
    if (fmt !== 0x04 && fmt !== 0x05) {
        return {decoded: null, reason: 'unexpected_frame_type'};
    }
    const bodyLength = clear.readUInt16BE(5);
    const declared = 7 + bodyLength;
    if (clear.readUInt16BE(1) !== bodyLength + 4 ||
        clear.length !== declared + (fmt === 0x05 ? 9 : 0)) {
        return {decoded: null, reason: 'frame_envelope_length_mismatch'};
    }
    const type=clear[3], aux=clear[4];
    const body=clear.subarray(7,declared);
    const enrollment=type === 0x36 && body.length >= 9;
    const volumeReported=type === 0xd3 && body.length === 1 && body[0] <= 5 ? body[0] : null;
    // Proprietary battery reports use whole percent, unlike standard half-percent reports.
    const batteryReported=type === 0x0a && aux === 0x02 && body.length === 4 &&
        body[0] === 0 && body[1] === 0 && body[2] === 0 && body[3] <= 100 ? body[3] : null;
    const userCreatedId=fmt === 0x05 && type === 0xcd && aux === 0 && body.length === 17 && body[0] === 0 ? body.readUInt16BE(1) : null;
    const userDeletedId=fmt === 0x05 && type === 0xcf && aux === 0 && body.length === 3 && body[0] === 0 ? body.readUInt16BE(1) : null;
    const userPolicyReply=fmt === 0x05 && type === 0xce && aux === 0 && body.length === 17 ? body : null;
    // Distinguish explicit obstruction alarms from abnormal actuator state.
    const jamAlarm = fmt === 0x05 && type === 0x09 && aux === 0x04 && body.length === 1 && body[0] === 0x04;
    const tamperAlarm = modelId === '4UYLTLTE' && fmt === 0x05 && type === 0x09 && aux === 0x04 && body.length === 1 && body[0] === 0x07;
    const normalActuator = fmt === 0x05 && type === 0x2f && aux === 0x04 && body.length === 1 && (body[0] === 0 || body[0] === 1);
    const jamActuator = fmt === 0x05 && type === 0x2f && aux === 0x04 && body.length === 1 && body[0] === 0x02;
    // Failed access reports do not convey person or credential identity.
    const securityEvents = fmt === 0x05 && type === 0x09 && body.length === 1 &&
        (body[0] === 0 || body[0] === 1) ?
        [{event:'security_alert',method:body[0] === 0 ? 'fingerprint' : 'pin',
          alert_code:body[0], alert_kind:'repeated_access_failures'}] : [];
    const alarmEvents = [
        ...(tamperAlarm ? [{event:'tamper_alarm', alert_code:7}] : []),
        ...(jamAlarm ? [{event:'bolt_obstruction', alert_code:4}] : []),
        ...(jamAlarm || jamActuator ? [{event:'lock_state', lock_state:'jammed',
            lock_source:jamAlarm ? 'alarm09' : 'state2f',
            jam_source:jamAlarm ? 'bolt_alarm_09_04' : 'bolt_state_2f_02'}] : []),
        ...(normalActuator ? [{event:'lock_state',
            lock_state:body[0] === 0 ? 'unlocked' : 'locked',
            lock_state_raw:body[0], lock_source:'state2f'}] : []),
    ];
    // Temporary credential replies require correlation; change notifications alone cannot identify the assigned credential.
    const temporaryResult=fmt===0x05 && aux===0 && [0x18,0x19,0x1a].includes(type) &&
        body.length===7 ? {opcode:type,reference_id:body.readUInt16BE(0),
            credential_id:body.readUInt16BE(4),status:body[6],reported_success:body[6]===1} : null;
    const individualDelete=fmt === 0x05 && type === 0x37 && aux === 0 &&
        body.length === 9 && (body[0] === 1 || body[0] === 3);
    const state=enrollment ? body[1] : null;
    const detail=enrollment ? body[8] : null;
    return {decoded: {
        format: fmt, type, aux, bodyLength: body.length, tlvTypes: [],
        events: [...(volumeReported === null ? [] : [{event:'volume_report', volume:volumeReported}]), ...(batteryReported === null ? [] : [{event:'battery_report', battery:batteryReported}]), ...alarmEvents, ...securityEvents],
        userId: (enrollment || individualDelete) ? body.readUInt16BE(3) : (userCreatedId ?? userDeletedId ?? (userPolicyReply ? body.readUInt16BE(1) : null)),
        credentialId: (enrollment || individualDelete) ? body.readUInt16BE(5) : null,
        kind: (enrollment || individualDelete) ? body[0] : null,
        statusByte: enrollment ? state : (individualDelete ? body[8] : ((type === 0xcd || type === 0xcf || type === 0xce || type === 0x31) && body.length ? body[0] : null)),
        step: enrollment && body[0] === 3 && (state === 0xfc || state === 0xff) && detail === 0 &&
            body[7] >= 1 && body[7] <= 5 ? body[7] : null,
        // Raw +7 is the enrollment progress/expected-count field. At 0x36/00,
        // the observed 5 (bio) or 2 (PIN) means EXPECTED readings, not completed.
        // Keep `step` unchanged for existing consumers of rx_meta.
        enrollmentProgress: enrollment && fmt === 0x05 && body.length === 9 ? body[7] : null,
        detailByte: detail, volumeReported, batteryReported,
        // Only retain the single alarm byte from a structurally valid RX05/09.
        // Unknown values are evidence for investigation, not alarm classifications.
        alert09Code: fmt === 0x05 && type === 0x09 && body.length === 1 ? body[0] : null,
        userPolicyEcho: userPolicyReply ? body.subarray(1).toString('hex') : null,
        userCreateEcho: userCreatedId !== null ? body.subarray(1).toString('hex') : null,
        temporaryResult,
    }, reason: 'ok'};
}
function decodeInbound(args) {
    return decodeInboundDiagnostic(args).decoded;
}

const codec = {
    decodeInbound, decodeInboundDiagnostic,
    createUser: ({userId,ieeeAddr,profile=null,modelId}) => encrypt({ieeeAddr,modelId,clear:createUserClear(userId,profile)}),
    deleteUser: ({userId,ieeeAddr,modelId}) => encrypt({ieeeAddr,modelId,clear:deleteUserClear(userId)}),
    editUserPolicy: ({userId,profile,ieeeAddr,modelId}) => encrypt({ieeeAddr,modelId,clear:editUserPolicyClear(userId,profile)}),
    syncClock: ({ieeeAddr,clock,modelId}) => encrypt({ieeeAddr,modelId,clear:clockSyncClear(clock)}),
    temporaryCreate: ({ieeeAddr,profile,modelId}) => encrypt({ieeeAddr,modelId,clear:temporaryCreateClear(profile)}),
    temporaryEdit: ({ieeeAddr,profile,modelId}) => encrypt({ieeeAddr,modelId,clear:temporaryEditClear(profile)}),
    temporaryDelete: ({ieeeAddr,profile,modelId}) => encrypt({ieeeAddr,modelId,clear:temporaryDeleteClear(profile)}),
    deleteCredential: ({userId,credentialId,kind,ieeeAddr,modelId}) => encrypt({ieeeAddr,modelId,clear:deleteCredentialClear(userId,credentialId,kind)}),
    enrollBio: ({userId,ieeeAddr,modelId}) => encrypt({ieeeAddr,modelId,clear:enrollClear(userId,3)}),
    enrollPin: ({userId,ieeeAddr,modelId}) => encrypt({ieeeAddr,modelId,clear:enrollClear(userId,1)}),
    cancelEnrollment: ({userId,kind,ieeeAddr,modelId}) => encrypt({ieeeAddr,modelId,clear:enrollClear(userId,kind === 'bio' ? 3 : kind === 'pin' ? 1 : 0,0xfe)}),
    setVolume: ({volume,ieeeAddr,modelId}) => encrypt({ieeeAddr,modelId,clear:volumeClear(volume)}),
    remoteControl: ({value,ieeeAddr,modelId}) => encrypt({ieeeAddr,modelId,clear:controlClear(value)}),
};

export {codec, MFR7000_DYNAMIC_SECONDS, encodeMfr7000DynamicTrial, validMfr7000TemporaryProfile, encodeMfr7000TemporaryTrial, encodeMfr7000CredentialTrial, encodeMfr7000Volume, encodeMfr7000RemoteTrial, encodeMfr7000ClockTrial, encodeMfr7000AuthorizationTrial, encodeMfr7000AuthorizedControl, MFR7000_AUTH_TRIAL_SECONDS, asId, createUserClear, policyBody, validatedClockZone, hostClockZone, zoneClock};
