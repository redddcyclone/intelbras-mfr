// LC0001 plaintext protocol. Encoding and structural validation are pure
// protocol concerns: no MQTT, transport queue, persistence or HA state here.
import {normalizedIeee,fail} from './common.mjs';
import {frame,nextSequence,zoneClock,validatedClockZone,clockSyncClear} from './wire.mjs';
// Only this fixed-operation encoder is exported for the volume trial. No arbitrary TX input.
function encodeMfr7000Volume({ieeeAddr,volume,mode}) {
    if (!normalizedIeee(ieeeAddr) || mode!=='plaintext' || !Number.isInteger(volume) || volume<0 || volume>3)
        fail('invalid MFR 7000 volume trial: plaintext and integer 0..3 only');
    const sequence=nextSequence(127);
    return Buffer.concat([Buffer.from([sequence]),frame(0x13,4,Buffer.from([volume]))]);
}
// Fixed remote-control trial only. Never accepts a caller-supplied credential
// or registers one. No automatic fallback on refusal.
function encodeMfr7000RemoteTrial({ieeeAddr,value}) {
    if (!normalizedIeee(ieeeAddr) || ![0,1].includes(value)) fail('invalid MFR 7000 remote trial');
    const sequence=nextSequence(127);
    return Buffer.concat([Buffer.from([sequence]),frame(0x31,0,Buffer.concat([Buffer.from([value,0,1]),Buffer.alloc(8),Buffer.from([0,1])]))]);
}
// Only ephemeral, locally generated authorization trial records are passed here.
// No production credential storage, no caller-supplied MQTT secret.
const MFR7000_AUTH_TRIAL_SECONDS=1800;
const MFR7000_AUTH_MANAGED_SECONDS=365*24*60*60;
function trialCode(code) {
    if(typeof code!=='string'||!/^\d{8}$/.test(code))fail('invalid authorization trial record');
    return Buffer.from(code,'ascii');
}
function encodeAuthorization({ieeeAddr,code,start,end},duration) {
    if(!normalizedIeee(ieeeAddr)||!Number.isInteger(start)||!Number.isInteger(end)||
        start<1577836800||end>4102444800||end-start!==duration)
        fail('invalid authorization validity');
    const body=Buffer.alloc(21);
    body.set([1,0,1]);body.writeUInt32BE(start,3);body.writeUInt32BE(end,7);
    body.writeUInt16BE(0xffff,11);trialCode(code).copy(body,13);
    return Buffer.concat([Buffer.from([nextSequence(127)]),frame(0x30,0,body)]);
}
function encodeMfr7000AuthorizationTrial(record) {
    return encodeAuthorization(record,MFR7000_AUTH_TRIAL_SECONDS);
}
function encodeMfr7000ManagedAuthorization(record) {
    return encodeAuthorization(record,MFR7000_AUTH_MANAGED_SECONDS);
}
function encodeMfr7000AuthorizedControl({ieeeAddr,code,value}) {
    if(!normalizedIeee(ieeeAddr)||![0,1].includes(value))fail('invalid authorized trial action');
    const body=Buffer.concat([Buffer.from([value,0,1]),trialCode(code),Buffer.from([0,1])]);
    return Buffer.concat([Buffer.from([nextSequence(127)]),frame(0x31,0,body)]);
}
// Manual, explicitly zoned time sync; construct at actual queue submission.
function encodeMfr7000ClockTrial({ieeeAddr,timeZone,nowMs=Date.now()}) {
    if (!normalizedIeee(ieeeAddr)) fail('invalid MFR 7000 clock trial target');
    const clock=zoneClock(nowMs,validatedClockZone(timeZone));
    return Buffer.concat([Buffer.from([nextSequence(127)]),clockSyncClear(clock)]);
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
    return Buffer.concat([Buffer.from([nextSequence(127)]),clear]);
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
    return Buffer.concat([Buffer.from([nextSequence(127)]),clear]);
}
const MFR7000_DYNAMIC_SECONDS=300;
function encodeMfr7000DynamicTrial({ieeeAddr,pin,start,end}) {
    if(!normalizedIeee(ieeeAddr)||typeof pin!=='string'||!/^[0-9]{8}$/.test(pin)||
        !Number.isInteger(start)||!Number.isInteger(end)||start<1577836800||end>4102444800||
        end-start!==MFR7000_DYNAMIC_SECONDS)fail('invalid dynamic PIN trial record');
    const data=Buffer.alloc(16);
    data[0]=nextSequence(127);data[1]=0xc1;data.writeUInt16BE(12,2);
    data.writeUInt32BE(end,4);data.write(pin,8,8,'ascii');
    return data;
}
// LC0001: explicit model-specific receive grammar from issue #4, sessions A-D.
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
            const ref=v.readUInt32BE(0);
            // Issue #4 session C: administrator PIN is set locally, outside
            // password groups, and reports DP02 with reference zero.
            result.events.push(method==='pin'&&ref===0?{event:'access',method:'administrator_pin'}:
                {event:'access',method,...(method==='inside'?{}:{access_ref_be32:ref})});
            return ok();
        }
        if(dp===8 && aux===1 && n===1 && [0,1].includes(v[0])){
            result.events.push({event:'lock_state',lock_source:'dp08',lock_state:v[0]?'unlocked':'locked',lock_state_raw:v[0]});
            return ok();
        }
        if([3,4,0x29].includes(dp) && aux===2 && n===4){
            const ref=v.readUInt32BE(0);
            // Physical trials corroborate DP03/04 with value 1. It is a
            // method observation, not a slot, category or creation identity.
            const event=dp!==0x29&&ref===1?'access':'access_candidate';
            result.events.push({event,method:({3:'temporary_pin',4:'dynamic_pin',0x29:'remote'})[dp],access_ref_be32:ref});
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


// Validate the fully encoded payload at the transport boundary. Only the
// dedicated operation encoders are permitted to reach this function.
function validateMfr7000Outbound(trial,data){
    if(!Buffer.isBuffer(data))return false;
    return (trial==='remote' ? (data.length===21 && data.subarray(1,8).equals(Buffer.from('0400113100000d','hex')) &&
                    [0,1].includes(data[8]) && data.subarray(9).equals(Buffer.from('000100000000000000000001','hex'))) :
                    (trial==='auth_register'||trial==='auth_managed_register') ? (data.length===29 && data.subarray(1,11).equals(Buffer.from('04001930000015010001','hex')) &&
                    data.readUInt32BE(11)>=1577836800 && data.readUInt32BE(15)<=4102444800 &&
                    data.readUInt32BE(15)-data.readUInt32BE(11)===(trial==='auth_register'?MFR7000_AUTH_TRIAL_SECONDS:MFR7000_AUTH_MANAGED_SECONDS) &&
                    data.readUInt16BE(19)===0xffff && /^\d{8}$/.test(data.subarray(21).toString('ascii'))) :
                    trial==='auth_control' ? (data.length===21 && data.subarray(1,8).equals(Buffer.from('0400113100000d','hex')) &&
                    [0,1].includes(data[8]) && data.readUInt16BE(9)===1 && data.readUInt16BE(19)===1 &&
                    /^\d{8}$/.test(data.subarray(11,19).toString('ascii'))) :
                    trial==='credential' ? ((data.length===15||data.length===16) &&
                    [1,2,3].includes(data[8]) && data[10]===1 && data.readUInt16BE(11)>0 && data.readUInt16BE(11)<999 &&
                    (data.length===15 ? (data.subarray(1,8).equals(Buffer.from('04000b36000007','hex')) &&
                        [0,0xfe].includes(data[9]) && data.readUInt16BE(13)===999) :
                        (data.subarray(1,8).equals(Buffer.from('04000c37000008','hex')) &&
                        data[9]===0 && data.readUInt16BE(13)>0 && data.readUInt16BE(13)<999 && data[15]===1))) :
                    trial==='temporary' ? (
                        (data.length===16&&data.subarray(1,11).equals(Buffer.from('04000c37000008000001','hex'))&&
                            data.readUInt16BE(11)>0&&data.readUInt16BE(11)<999&&data.subarray(13).equals(Buffer.from('03e700','hex')))||
                        (data.length===14&&data.subarray(1,8).equals(Buffer.from('04000a19000006','hex'))&&
                            [0,0x20].includes(data[8])&&data[9]>0&&data.readUInt16BE(10)===1&&data.readUInt16BE(12)>0&&data.readUInt16BE(12)<999)||
                        (data.length===35&&data[1]===4&&data.readUInt16BE(2)===31&&[0x18,0x1a].includes(data[4])&&
                            data[5]===0&&data.readUInt16BE(6)===27&&data.readUInt16BE(10)===1&&
                            (data[4]===0x18?data.readUInt16BE(12)===0:data[8]===0x20&&data.readUInt16BE(12)>0&&data.readUInt16BE(12)<999)&&
                            data[22]===(data[8]===0?0:2)&&data[28]===(data[8]===0?1:0)&&
                            data[24]<=23&&data[25]<=59&&data[26]<=23&&data[27]<=59&&
                            validMfr7000TemporaryProfile({category:data[8],reference:data[9],start:data.readUInt32BE(14),end:data.readUInt32BE(18),
                                days:data[23],from:data[24]*60+data[25],to:data[26]*60+data[27],pin:data.subarray(29).toString('ascii')}))) :
                    trial==='dynamic' ? (data.length===16&&data.subarray(1,4).equals(Buffer.from('c1000c','hex'))&&
                    /^[0-9]{8}$/.test(data.subarray(8).toString('ascii'))&&
                    data.readUInt32BE(4)>Math.floor(Date.now()/1000)&&
                    data.readUInt32BE(4)-Math.floor(Date.now()/1000)<=MFR7000_DYNAMIC_SECONDS) :
                    trial==='clock' ? (data.length===12 && data.subarray(1,4).equals(Buffer.from('240008','hex')) &&
                    Math.abs(data.readUInt32BE(4)-data.readUInt32BE(8))<=14*3600) :
                    (trial===true && data.length===9 && data.subarray(1,8).equals(Buffer.from('04000513040001','hex')) && data[8]<=3));
}

export {decodeMfr7000,validateMfr7000Outbound,MFR7000_DYNAMIC_SECONDS, encodeMfr7000DynamicTrial, validMfr7000TemporaryProfile, encodeMfr7000TemporaryTrial, encodeMfr7000CredentialTrial, encodeMfr7000Volume, encodeMfr7000RemoteTrial, encodeMfr7000ClockTrial, encodeMfr7000AuthorizationTrial, encodeMfr7000AuthorizedControl, MFR7000_AUTH_TRIAL_SECONDS, MFR7000_AUTH_MANAGED_SECONDS, encodeMfr7000ManagedAuthorization};
