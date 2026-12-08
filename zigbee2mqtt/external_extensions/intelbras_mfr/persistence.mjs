import * as fs from 'node:fs';
import {validTemporalProfile,temporalKey,validTemporalSlot} from './temporal-profile.mjs';
import {validMfr7000TemporaryProfile} from './codec.mjs';
import {fileURLToPath} from 'node:url';
import {dirname} from 'node:path';
import {randomBytes} from 'node:crypto';
import {MFR_MODELS, normalizedIeee, TEMPORARY_TX_LIMIT} from './common.mjs';

const RECOVERY_MAX_AGE_MS = 180000;
const RECOVERY_FILE = fileURLToPath(new URL('../../intelbras_mfr_confirmations.json', import.meta.url));
const RECOVERY_EVENTS = new Set(['temporary_deleted', 'temporary_edited', 'temporary_created']);
const RECOVERY_FIELDS = ['event','ieee_addr','observed_at','application_confirmed','operation_id','reference_id','credential_id'];

function recoveryEvidence(event) {
    if (!event || typeof event !== 'object' || !RECOVERY_EVENTS.has(event.event) ||
        event.application_confirmed !== true || typeof event.ieee_addr !== 'string' || normalizedIeee(event.ieee_addr) !== event.ieee_addr ||
        typeof event.operation_id !== 'string' || !/^[a-f0-9]{32}$/.test(event.operation_id) ||
        typeof event.observed_at !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(event.observed_at) ||
        !Number.isFinite(Date.parse(event.observed_at)) ||
        ![event.reference_id,event.credential_id].every(v => Number.isInteger(v) && v>=1 && v<=65535)) return null;
    return Object.fromEntries(RECOVERY_FIELDS.map(k => [k,event[k]]));
}

function recoveryFresh(event, now=Date.now()) {
    const age=now-Date.parse(event.observed_at);
    return age>=0 && age<=RECOVERY_MAX_AGE_MS;
}

function sameRecoveryEvidence(a,b) {
    return RECOVERY_FIELDS.every(k => a[k]===b[k]);
}

// A bounded outbox holds correlated edit, revoke and scheduled creation evidence. It is not a TX journal.
class ConfirmationOutbox {
    constructor(path, logger) {
        this.path=path;
        this.logger=logger;
        this.rows=new Map();
        this.usable=true;
    }
    load() {
        try {
            const stat=fs.lstatSync(this.path);
            if (!stat.isFile() || stat.size>65536) throw new Error('invalid outbox');
            const data=JSON.parse(fs.readFileSync(this.path,'utf8'));
            if (!Array.isArray(data) || data.length>TEMPORARY_TX_LIMIT) throw new Error('invalid outbox');
            const seen=new Set();
            for (const row of data) {
                const event=recoveryEvidence(row?.event);
                if (!event || Object.keys(row.event).length!==RECOVERY_FIELDS.length ||
                    Object.keys(row).length!==3 || !MFR_MODELS.has(row.model) ||
                    typeof row.base!=='string' || !/^[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/.test(row.base) ||
                    seen.has(event.operation_id)) throw new Error('invalid outbox');
                seen.add(event.operation_id);
                if (recoveryFresh(event)) this.rows.set(event.operation_id,{event,model:row.model,base:row.base});
            }
            if (this.rows.size!==data.length) this.save();
        } catch (error) {
            if (error?.code==='ENOENT') return;
            this.rows.clear();
            this.usable=false;
            this.logger.warn?.('[MFR] Confirmation recovery storage unavailable');
        }
    }
    save() {
        if (!this.usable) return false;
        const temp=this.path+'.'+randomBytes(8).toString('hex')+'.tmp';
        let fd;
        try {
            fd=fs.openSync(temp,'wx',0o600);
            fs.writeFileSync(fd,JSON.stringify([...this.rows.values()]),'utf8');
            fs.fsyncSync(fd);
            fs.closeSync(fd); fd=undefined;
            fs.renameSync(temp,this.path);
            if (process.platform!=='win32') {
                const dir=fs.openSync(dirname(this.path),'r');
                try { fs.fsyncSync(dir); } finally { fs.closeSync(dir); }
            }
            return true;
        } catch (_) {
            this.usable=false;
            this.logger.warn?.('[MFR] Confirmation recovery storage unavailable');
            return false;
        } finally {
            if (fd!==undefined) try { fs.closeSync(fd); } catch (_) {}
            try { fs.unlinkSync(temp); } catch (_) {}
        }
    }
    prune(base,ieee,model) {
        let changed=false;
        for (const [key,row] of this.rows) {
            if (!recoveryFresh(row.event) || row.base!==base ||
                (ieee && (row.event.ieee_addr!==ieee || row.model!==model))) {
                this.rows.delete(key); changed=true;
            }
        }
        if (changed) this.save();
    }
    add(event,model,base,creationMode=null) {
        if (event?.event==='temporary_created' && creationMode!=='scheduled') return;
        const evidence=recoveryEvidence(event);
        if (!this.usable || !evidence || !recoveryFresh(evidence) || !MFR_MODELS.has(model) || !base) return;
        this.prune(base,evidence.ieee_addr,model);
        if (!this.usable || this.rows.has(evidence.operation_id) || this.rows.size>=TEMPORARY_TX_LIMIT) return;
        this.rows.set(evidence.operation_id,{event:evidence,model,base});
        this.save();
    }
    acknowledge(event,base,ieee,model) {
        const evidence=recoveryEvidence(event);
        const row=evidence && this.rows.get(evidence.operation_id);
        if (!this.usable || !row || row.base!==base || row.model!==model ||
            row.event.ieee_addr!==ieee || !sameRecoveryEvidence(row.event,evidence)) return;
        this.rows.delete(evidence.operation_id);
        this.save();
    }
}

const ACCESS_FILE = fileURLToPath(new URL('../../intelbras_mfr_access_outbox.json', import.meta.url));
const ACCESS_MAX_AGE = 24 * 60 * 60 * 1000;
const ACCESS_LIMIT = 1024;
const ACCESS_METHODS = new Set(['inside','fingerprint','pin','temporary_pin','administrator_pin','remote']);
const ACCESS_FIELDS = ['ieee_addr','observed_at','event','method','access_ref_be32','credential_id','remote_operation_id'];
function accessEvidence(event,model) {
    if (!event || typeof event !== 'object' || Array.isArray(event) ||
        Object.keys(event).some(k => !ACCESS_FIELDS.includes(k)) ||
        event.event !== 'access' || !(model==='LC0001'?
            ['inside','fingerprint','pin','administrator_pin','rfid','temporary_pin','dynamic_pin','remote'].includes(event.method):
            ACCESS_METHODS.has(event.method)) ||
        !event.ieee_addr || normalizedIeee(event.ieee_addr) !== event.ieee_addr ||
        typeof event.observed_at !== 'string' ||
        !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(event.observed_at) ||
        !Number.isFinite(Date.parse(event.observed_at))) return null;
    if ('remote_operation_id' in event && (event.method!=='remote' ||
        typeof event.remote_operation_id!=='string' || !/^[a-f0-9]{32}$/.test(event.remote_operation_id))) return null;
    for (const [k,max] of [['credential_id',65535],['access_ref_be32',0xffffffff]]) {
        if (k in event && (!Number.isInteger(event[k]) || event[k]<0 || event[k]>max)) return null;
    }
    if(model==='LC0001'){
        const fields=['ieee_addr','observed_at','event','method'];
        if(event.method==='remote'){
            if(!Object.hasOwn(event,'remote_operation_id'))return null;
            fields.push('remote_operation_id');
        }else if(!['inside','administrator_pin'].includes(event.method)){
            if(!Object.hasOwn(event,'access_ref_be32')||
                (['temporary_pin','dynamic_pin'].includes(event.method)&&event.access_ref_be32!==1))return null;
            fields.push('access_ref_be32');
        }
        if(Object.keys(event).length!==fields.length||fields.some(k=>!Object.hasOwn(event,k)))return null;
    }
    return Object.fromEntries(ACCESS_FIELDS.filter(k => k in event).map(k => [k,event[k]]));
}
function accessKey(event,model) {
    if(model==='LC0001')return JSON.stringify(event.method==='remote'?
        [model,event.ieee_addr,'remote',event.remote_operation_id]:
        [model,event.ieee_addr,event.observed_at,event.method,event.access_ref_be32??null]);
    return JSON.stringify([event.ieee_addr,event.observed_at,event.method,event.credential_id||0]);
}
function accessFresh(event, now=Date.now()) {
    const age=now-Date.parse(event.observed_at);
    return age>=0 && age<=ACCESS_MAX_AGE;
}
function accessBase(base) {
    return typeof base==='string' && /^[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/.test(base);
}
// A receive-only, bounded queue. It cannot contain radio commands or PIN values.
class AccessOutbox {
    constructor(path,logger) {
        this.path=path; this.logger=logger; this.rows=new Map(); this.usable=true;
        this.fullWarned=false;
    }
    fault() {
        this.usable=false;
        this.logger.warn?.('[MFR] Access recovery storage unavailable; live delivery continues');
        return false;
    }
    load() {
        try {
            const stat=fs.lstatSync(this.path);
            if (!stat.isFile() || stat.size>1024*1024) throw new Error('invalid access outbox');
            const data=JSON.parse(fs.readFileSync(this.path,'utf8'));
            if (!Array.isArray(data) || data.length>ACCESS_LIMIT) throw new Error('invalid access outbox');
            for (const row of data) {
                const event=accessEvidence(row?.event,row?.model);
                if (!event || Object.keys(row).length!==3 || !MFR_MODELS.has(row.model) || !accessBase(row.base))
                    throw new Error('invalid access outbox row');
                const key=accessKey(event,row.model);
                if (this.rows.has(key)) throw new Error('duplicate access outbox row');
                this.rows.set(key,{event,model:row.model,base:row.base});
            }
            this.prune();
        } catch (error) {
            if (error?.code==='ENOENT') return;
            this.rows.clear(); this.fault();
        }
    }
    save() {
        if (!this.usable) return false;
        const temp=this.path+'.'+randomBytes(8).toString('hex')+'.tmp';
        let fd;
        try {
            fd=fs.openSync(temp,'wx',0o600);
            fs.writeFileSync(fd,JSON.stringify([...this.rows.values()]),'utf8');
            fs.fsyncSync(fd); fs.closeSync(fd); fd=undefined;
            fs.renameSync(temp,this.path);
            if (process.platform!=='win32') {
                const dir=fs.openSync(dirname(this.path),'r');
                try { fs.fsyncSync(dir); } finally { fs.closeSync(dir); }
            }
            return true;
        } catch (_) { return this.fault(); }
        finally {
            if (fd!==undefined) try { fs.closeSync(fd); } catch (_) {}
            try { fs.unlinkSync(temp); } catch (_) {}
        }
    }
    prune(now=Date.now()) {
        if (!this.usable) return;
        let expired=0;
        for (const [key,row] of this.rows) {
            // Keep future-dated rows until their clock is valid again.
            if (now-Date.parse(row.event.observed_at)>ACCESS_MAX_AGE) {
                this.rows.delete(key); expired++;
            }
        }
        if (expired) {
            this.logger.warn?.(`[MFR] ${expired} unacknowledged access event(s) expired`);
            this.save();
        }
        if (this.rows.size<ACCESS_LIMIT) this.fullWarned=false;
    }
    add(raw,model,base) {
        const event=accessEvidence(raw,model);
        if (!this.usable || !event || !MFR_MODELS.has(model) || !accessBase(base) || !accessFresh(event)) return false;
        this.prune();
        const key=accessKey(event,model);
        if (this.rows.has(key)) return true;
        if (this.rows.size>=ACCESS_LIMIT) {
            if (!this.fullWarned) this.logger.warn?.('[MFR] Access recovery queue full; live delivery continues');
            this.fullWarned=true; return false;
        }
        this.rows.set(key,{event,model,base});
        return this.save();
    }
    acknowledge(envelope,base,ieee,model) {
        const event=accessEvidence(envelope?.event,model);
        if (!this.usable || !event || envelope.model_id!==model || Object.keys(envelope).length!==2) return false;
        const key=accessKey(event,model), row=this.rows.get(key);
        if (!row || row.base!==base || row.model!==model || event.ieee_addr!==ieee ||
            JSON.stringify(event)!==JSON.stringify(row.event)) return false;
        this.rows.delete(key);
        return this.save();
    }
}

export {ConfirmationOutbox, AccessOutbox, RECOVERY_FILE, ACCESS_FILE, RECOVERY_FIELDS, recoveryFresh, accessFresh};

 // Isolated, opt-in LC0001 owner-approved persistence trial. One record only.
 // A pending record is written before TX; never infer successful provisioning after a crash.
const AUTH_TRIAL_FILE=fileURLToPath(new URL('../../intelbras_mfr_authorization_trial.json',import.meta.url));
function validAuthorizationTrialRecord(row) {
    return !!row && typeof row==='object' && Object.keys(row).length===7 &&
        row.version===1 && row.model==='LC0001' && typeof row.ieeeAddr==='string' &&
        normalizedIeee(row.ieeeAddr)===row.ieeeAddr &&
        typeof row.code==='string' && /^[0-9]{8}$/.test(row.code) &&
        Number.isInteger(row.start) && Number.isInteger(row.end) &&
        row.start>=1577836800 && row.end<=4102444800 && row.end-row.start===1800 &&
        ['pending','confirmed'].includes(row.status);
}
class PrivateAuthorizationRecordStore {
    constructor(path,validate,maxBytes=2048) {this.path=path;this.validate=validate;this.maxBytes=maxBytes;}
    read() {
        let fd;
        try {
            fd=fs.openSync(this.path,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
            const st=fs.fstatSync(fd);
            if(!st.isFile()||st.size>this.maxBytes||(st.mode&0o077)!==0)throw Error();
            const row=JSON.parse(fs.readFileSync(fd,'utf8'));
            if(!this.validate(row))throw Error();
            return row;
        } catch(error) {
            if(error?.code==='ENOENT')return null;
            throw Error('authorization storage invalid or inaccessible; no transmission');
        } finally {if(fd!==undefined)fs.closeSync(fd);}
    }
    clear() {
        // Used only by explicit, target-validated reconciliation. Validate
        // before unlinking and persist the directory update.
        this.read();
        try{fs.unlinkSync(this.path);}catch(e){if(e?.code!=='ENOENT')throw Error('private storage clear failed');}
        if(process.platform!=='win32'){
            const dir=fs.openSync(dirname(this.path),'r');
            try{fs.fsyncSync(dir);}finally{fs.closeSync(dir);}
        }
    }
    write(row) {
        if(!this.validate(row)||Buffer.byteLength(JSON.stringify(row),'utf8')>this.maxBytes)throw Error('invalid private storage record');
        const temp=this.path+'.'+randomBytes(8).toString('hex')+'.tmp';
        let fd;
        try {
            fd=fs.openSync(temp,'wx',0o600);
            fs.writeFileSync(fd,JSON.stringify(row),'utf8');
            fs.fsyncSync(fd);fs.closeSync(fd);fd=undefined;
            fs.renameSync(temp,this.path);
            if(process.platform!=='win32'){
                const dir=fs.openSync(dirname(this.path),'r');
                try{fs.fsyncSync(dir);}finally{fs.closeSync(dir);}
            }
        } catch (_) {throw Error('authorization storage write failed');}
        finally {
            if(fd!==undefined)try{fs.closeSync(fd);}catch(_){}
            try{fs.unlinkSync(temp);}catch(_){}
        }
    }
}
class AuthorizationTrialStore extends PrivateAuthorizationRecordStore {
    constructor(path=AUTH_TRIAL_FILE){super(path,validAuthorizationTrialRecord);}
}

const REMOTE_AUTHORIZATION_FILE=fileURLToPath(new URL('../../intelbras_mfr_remote_authorization.json',import.meta.url));
function validRemoteAuthorizationRecord(row){
    return !!row&&Object.keys(row).sort().join(',')==='code,controlOperationId,end,ieeeAddr,model,operationId,start,status,updatedAt,version'&&
        row.version===2&&row.model==='LC0001'&&typeof row.ieeeAddr==='string'&&normalizedIeee(row.ieeeAddr)===row.ieeeAddr&&
        typeof row.code==='string'&&/^[0-9]{8}$/.test(row.code)&&
        Number.isInteger(row.start)&&Number.isInteger(row.end)&&row.start>=1577836800&&row.end<=4102444800&&[1800,365*24*60*60].includes(row.end-row.start)&&
        typeof row.operationId==='string'&&/^[a-f0-9]{32}$/.test(row.operationId)&&
        Number.isInteger(row.updatedAt)&&row.updatedAt>=1577836800&&row.updatedAt<=4102444800&&
        (row.controlOperationId===null||(typeof row.controlOperationId==='string'&&/^[a-f0-9]{32}$/.test(row.controlOperationId)))&&
        ['pending','confirmed','control_pending','review_required'].includes(row.status)&&
        (row.status!=='control_pending'||row.controlOperationId!==null);
}
class RemoteAuthorizationStore extends PrivateAuthorizationRecordStore {
    constructor(path=REMOTE_AUTHORIZATION_FILE){super(path,validRemoteAuthorizationRecord);}
}
export {AuthorizationTrialStore, AUTH_TRIAL_FILE,RemoteAuthorizationStore,REMOTE_AUTHORIZATION_FILE};

const MANAGED_CREDENTIAL_FILE=fileURLToPath(new URL('../../intelbras_mfr_credential_evidence.json',import.meta.url));
function validManagedCredential(row){
    const fields='action,generation,group_id,ieee_addr,kind,operation_id,slot,started_at,state,version';
    if(row&&Object.hasOwn(row,'cancel_id')&&(row.action!=='enroll'||typeof row.cancel_id!=='string'||!/^[a-f0-9]{32}$/.test(row.cancel_id)||row.cancel_id===row.operation_id))return false;
    if(!row||![fields,fields.replace(',version',',vault,version'),
        'action,generation,group_id,ieee_addr,kind,operation_id,pending_pin,profile,slot,started_at,state,vault,version'].includes(Object.keys(row).filter(k=>!['cancel_id','inactive_receipt','previous_operation_id'].includes(k)).sort().join(','))||
        row.version!==1||typeof row.ieee_addr!=='string'||normalizedIeee(row.ieee_addr)!==row.ieee_addr||
        !Number.isSafeInteger(row.generation)||row.generation<0||typeof row.operation_id!=='string'||!/^[a-f0-9]{32}$/.test(row.operation_id)||
        !Number.isSafeInteger(row.started_at)||row.started_at<1577836800000||
        !['pending','confirmed','acknowledged','reviewed_no_effect','reviewed_inactive'].includes(row.state))return false;
    if(row.state==='reviewed_inactive'&&!['temporal_create','temporal_edit','temporal_delete'].includes(row.action))return false;
    const validPin=(kind,pin)=>typeof pin==='string'&&(kind==='dynamic'?/^[0-9]{8}$/:/^[0-9]{6}$/).test(pin);
    const vault=row.vault??[];
    if(!Array.isArray(vault)||vault.length>256||!vault.every(v=>v&&['kind,pin,profile,slot','creation_id,kind,pin,profile,slot'].includes(Object.keys(v).sort().join(','))&&
        (!Object.hasOwn(v,'creation_id')||(typeof v.creation_id==='string'&&/^[a-f0-9]{32}$/.test(v.creation_id)))&&
        validTemporalProfile(v.kind,v.profile)&&validTemporalSlot(v.kind,v.slot)&&validPin(v.kind,v.pin))||
        new Set(vault.map(v=>temporalKey(v.kind,v.profile))).size!==vault.length||
        new Set(vault.filter(v=>v.kind==='temporary').map(v=>v.profile.category+':'+v.slot)).size!==vault.filter(v=>v.kind==='temporary').length)return false;
    if(Object.hasOwn(row,'inactive_receipt')){
        const v=row.inactive_receipt;
        if(!v||Object.keys(v).sort().join(',')!=='creation_id,generation,kind,profile,review_id,slot'||
            !['acknowledged','reviewed_no_effect','reviewed_inactive'].includes(row.state)||
            v.generation!==row.generation||![v.creation_id,v.review_id].every(x=>typeof x==='string'&&/^[a-f0-9]{32}$/.test(x))||
            !validTemporalProfile(v.kind,v.profile)||!validTemporalSlot(v.kind,v.slot)||
            vault.some(x=>x.creation_id===v.creation_id))return false;
    }
    if(['temporal_create','temporal_edit','temporal_delete'].includes(row.action)){
        if(row.group_id!==null||!Array.isArray(row.vault)||!validTemporalProfile(row.kind,row.profile)||
            (row.action==='temporal_edit'&&(row.kind!=='temporary'||row.profile.category!==32))||
            (row.action==='temporal_delete'&&row.kind!=='temporary'))return false;
        const pendingCreate=row.action==='temporal_create'&&row.state==='pending';
        if(pendingCreate?!validPin(row.kind,row.pending_pin):row.pending_pin!==null)return false;
        return row.action==='temporal_create'&&['pending','reviewed_no_effect','reviewed_inactive'].includes(row.state)?
            row.slot===null:validTemporalSlot(row.kind,row.slot);
    }
    if(row.action==='review_absent')
        return row.state==='reviewed_no_effect'&&row.group_id===null&&row.kind===null&&row.slot===null&&
            !Object.hasOwn(row,'profile')&&!Object.hasOwn(row,'pending_pin')&&!Object.hasOwn(row,'cancel_id')&&
            (row.previous_operation_id===null||(typeof row.previous_operation_id==='string'&&
                /^[a-f0-9]{32}$/.test(row.previous_operation_id)&&row.previous_operation_id!==row.operation_id));
    if(Object.hasOwn(row,'previous_operation_id'))return false;
    if('profile' in row||'pending_pin' in row||!Number.isInteger(row.group_id)||row.group_id<1||row.group_id>998)return false;
    if(row.action==='group_delete')return row.kind==='group'&&row.slot===999;
    if(!['enroll','delete'].includes(row.action)||!['pin','bio','rfid'].includes(row.kind))return false;
    if(row.action==='enroll'&&['pending','reviewed_no_effect'].includes(row.state))return row.slot===null;
    return Number.isInteger(row.slot)&&row.slot>=1&&row.slot<=998;
}
export class ManagedCredentialStore extends PrivateAuthorizationRecordStore{
    constructor(path=MANAGED_CREDENTIAL_FILE){super(path,validManagedCredential,131072);}
}

const CREDENTIAL_TRIAL_FILE=fileURLToPath(new URL('../../intelbras_mfr_credential_trial.json',import.meta.url));
function validTrialCredential(row){
    return row&&typeof row==='object'&&Object.keys(row).sort().join(',')==='group,ieeeAddr,kind,slot'&&
        typeof row.ieeeAddr==='string'&&normalizedIeee(row.ieeeAddr)===row.ieeeAddr&&
        [1,2,3].includes(row.kind)&&[row.group,row.slot].every(v=>Number.isInteger(v)&&v>=1&&v<999);
}
class CredentialTrialStore {
    constructor(path=CREDENTIAL_TRIAL_FILE){this.path=path;}
    read(){
        let fd;
        try{
            fd=fs.openSync(this.path,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
            const st=fs.fstatSync(fd);
            if(!st.isFile()||st.size>65536||(st.mode&0o077)!==0)throw Error();
            const rows=JSON.parse(fs.readFileSync(fd,'utf8'));
            if(!Array.isArray(rows)||rows.length>256||!rows.every(validTrialCredential)||
                new Set(rows.map(r=>JSON.stringify([r.ieeeAddr,r.group,r.kind,r.slot]))).size!==rows.length)throw Error();
            return rows;
        }catch(e){
            if(e?.code==='ENOENT')return [];
            throw Error('credential trial storage unavailable; stop and review');
        }finally{if(fd!==undefined)fs.closeSync(fd);}
    }
    write(rows){
        if(rows.length>256||!rows.every(validTrialCredential))throw Error('invalid credential trial storage');
        const temp=this.path+'.'+randomBytes(8).toString('hex')+'.tmp';
        let fd;
        try{
            fd=fs.openSync(temp,'wx',0o600);fs.writeFileSync(fd,JSON.stringify(rows),'utf8');fs.fsyncSync(fd);
            fs.closeSync(fd);fd=undefined;fs.renameSync(temp,this.path);
            if(process.platform!=='win32'){const d=fs.openSync(dirname(this.path),'r');try{fs.fsyncSync(d);}finally{fs.closeSync(d);}}
        }catch(_){throw Error('credential trial storage write failed');}
        finally{if(fd!==undefined)try{fs.closeSync(fd);}catch(_){}try{fs.unlinkSync(temp);}catch(_){}}
    }
    update(row,add){
        if(!validTrialCredential(row))throw Error('invalid trial credential metadata');
        const rows=this.read().filter(r=>!(r.ieeeAddr===row.ieeeAddr&&r.group===row.group&&r.kind===row.kind&&r.slot===row.slot));
        if(add)rows.push(row);
        this.write(rows);
    }
}
export {CredentialTrialStore,CREDENTIAL_TRIAL_FILE};

const TEMP_TRIAL_FILE=fileURLToPath(new URL('../../intelbras_mfr_temporary_trial.json',import.meta.url));
function validTemporaryTrialRow(row){
    return row&&Object.keys(row).sort().join(',')==='category,days,end,from,ieeeAddr,pin,reference,slot,start,status,to'&&
        typeof row.ieeeAddr==='string'&&normalizedIeee(row.ieeeAddr)===row.ieeeAddr&&validMfr7000TemporaryProfile(row)&&
        ['pending_create','pending_edit','pending_delete','confirmed'].includes(row.status)&&
        (row.status==='pending_create'?row.slot===0:Number.isInteger(row.slot)&&row.slot>=1&&row.slot<999);
}
class TemporaryTrialStore {
    constructor(path=TEMP_TRIAL_FILE){this.path=path;}
    read(){
        let fd;
        try{
            fd=fs.openSync(this.path,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
            const st=fs.fstatSync(fd);
            if(!st.isFile()||st.size>2048||(st.mode&0o077)!==0)throw Error();
            const row=JSON.parse(fs.readFileSync(fd,'utf8'));
            if(row!==null&&!validTemporaryTrialRow(row))throw Error();
            return row;
        }catch(e){if(e?.code==='ENOENT')return null;throw Error('temporary trial storage invalid or inaccessible');}
        finally{if(fd!==undefined)fs.closeSync(fd);}
    }
    write(row){
        if(row!==null&&!validTemporaryTrialRow(row))throw Error('invalid temporary trial record');
        const temp=this.path+'.'+randomBytes(8).toString('hex')+'.tmp';
        let fd;
        try{
            fd=fs.openSync(temp,'wx',0o600);fs.writeFileSync(fd,JSON.stringify(row),'utf8');fs.fsyncSync(fd);
            fs.closeSync(fd);fd=undefined;fs.renameSync(temp,this.path);
            if(process.platform!=='win32'){const d=fs.openSync(dirname(this.path),'r');try{fs.fsyncSync(d);}finally{fs.closeSync(d);}}
        }catch(_){throw Error('temporary trial storage write failed');}
        finally{if(fd!==undefined)try{fs.closeSync(fd);}catch(_){}try{fs.unlinkSync(temp);}catch(_){}}
    }
}
export {TemporaryTrialStore,TEMP_TRIAL_FILE};

const DYNAMIC_TRIAL_FILE=fileURLToPath(new URL('../../intelbras_mfr_dynamic_trial.json',import.meta.url));
function validDynamicTrialRecord(row){
    return !!row&&Object.keys(row).sort().join(',')==='end,ieeeAddr,pin,start,status'&&
        typeof row.ieeeAddr==='string'&&normalizedIeee(row.ieeeAddr)===row.ieeeAddr&&
        typeof row.pin==='string'&&/^[0-9]{8}$/.test(row.pin)&&Number.isInteger(row.start)&&Number.isInteger(row.end)&&
        row.start>=1577836800&&row.end<=4102444800&&row.end-row.start===300&&['pending','confirmed'].includes(row.status);
}
class DynamicTrialStore {
    constructor(path=DYNAMIC_TRIAL_FILE){this.path=path;}
    read(){
        let fd;
        try{
            fd=fs.openSync(this.path,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
            const st=fs.fstatSync(fd);
            if(!st.isFile()||st.size>2048||(st.mode&0o077)!==0)throw Error();
            const row=JSON.parse(fs.readFileSync(fd,'utf8'));
            if(row!==null&&!validDynamicTrialRecord(row))throw Error();
            return row;
        }catch(e){if(e?.code==='ENOENT')return null;throw Error('dynamic trial storage invalid or inaccessible');}
        finally{if(fd!==undefined)fs.closeSync(fd);}
    }
    write(row){
        if(row!==null&&!validDynamicTrialRecord(row))throw Error('invalid dynamic trial record');
        const temp=this.path+'.'+randomBytes(8).toString('hex')+'.tmp';
        let fd;
        try{
            fd=fs.openSync(temp,'wx',0o600);fs.writeFileSync(fd,JSON.stringify(row),'utf8');fs.fsyncSync(fd);
            fs.closeSync(fd);fd=undefined;fs.renameSync(temp,this.path);
            if(process.platform!=='win32'){const d=fs.openSync(dirname(this.path),'r');try{fs.fsyncSync(d);}finally{fs.closeSync(d);}}
        }catch(_){throw Error('dynamic trial storage write failed');}
        finally{if(fd!==undefined)try{fs.closeSync(fd);}catch(_){}try{fs.unlinkSync(temp);}catch(_){}}
    }
}
export {DynamicTrialStore,DYNAMIC_TRIAL_FILE};

const RESET_FENCE_FILE=fileURLToPath(new URL('../../intelbras_mfr_reset_fence.json',import.meta.url));
function validResetFence(row){
    return !!row&&Object.keys(row).sort().join(',')==='applied_at,ieee_addr,new_generation,old_generation,phase,reset_id,version'&&
        row.version===1&&typeof row.ieee_addr==='string'&&normalizedIeee(row.ieee_addr)===row.ieee_addr&&
        typeof row.reset_id==='string'&&/^[a-f0-9]{32}$/.test(row.reset_id)&&
        Number.isSafeInteger(row.old_generation)&&row.old_generation>=0&&
        Number.isSafeInteger(row.new_generation)&&row.new_generation===row.old_generation+1&&
        (row.phase==='pending'?row.applied_at===null:row.phase==='applied'&&Number.isSafeInteger(row.applied_at)&&row.applied_at>=1577836800000);
}
export class ResetFenceStore extends PrivateAuthorizationRecordStore{
    constructor(path=RESET_FENCE_FILE){super(path,validResetFence);}
}
