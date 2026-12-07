import {CLUSTER, MAX_PAYLOAD, fail} from './common.mjs';
import {encodeMfr7000DynamicTrial, MFR7000_DYNAMIC_SECONDS, encodeMfr7000TemporaryTrial, validMfr7000TemporaryProfile, encodeMfr7000CredentialTrial, encodeMfr7000Volume, encodeMfr7000RemoteTrial, encodeMfr7000ClockTrial, encodeMfr7000AuthorizationTrial, encodeMfr7000AuthorizedControl, MFR7000_AUTH_TRIAL_SECONDS} from './codec.mjs';

const DIRECT = 0;
const PROFILE_ZDO = 0x0000;
const PROFILE_HA = 0x0104;
const APS_RETRY = 0x0040;
const APS_ROUTE_DISCOVERY = 0x0100;
const APS_FRAGMENT = 0x8000;
const APPLICATION_ZDO_FLAGS = 0x2a;
const HANDLES_UNSUPPORTED_ZDO = 0x02;
const STATUS_OK = 0;
const STATUS_MAC_INDIRECT_TIMEOUT = 0x0041;
const TAG_MAX_AGE_MS = 60000;
const validNwk = n => Number.isInteger(n) && n > 0 && n <= 0xfff7;
const validPayload = data => Buffer.isBuffer(data) && data.length >= 17 &&
    data.length <= MAX_PAYLOAD && (data.length - 1) % 16 === 0;
const statusText = status => Number.isInteger(status) ? `0x${status.toString(16).padStart(4, '0')}` : 'unknown';

/** Experimental Ember transport. The existing EZSP callbacks expose complete
 * APS payloads; no second serial connection or runtime adapter patches.
 */
export class EmberTransport {
    constructor(adapter, logger, {isLive, acceptsSource, modelForSource=()=>null, onRx, onConfirm}) {
        if (adapter?.constructor?.name !== 'EmberAdapter' ||
            typeof adapter.queue?.execute !== 'function' || typeof adapter.checkInterpanLock !== 'function' ||
            typeof adapter.ezsp?.on !== 'function' || typeof adapter.ezsp?.removeListener !== 'function' ||
            typeof adapter.ezsp?.nextSendSequence !== 'function' || typeof adapter.ezsp?.ezspSendUnicast !== 'function') {
            fail('requires EmberAdapter with EZSP queue, callbacks and send sequence (herdsman 11.2.0)');
        }
        this.adapter = adapter;
        this.ezsp = adapter.ezsp;
        this.name = 'Ember (experimental)';
        this.logger = logger;
        this.isLive = isLive;
        this.acceptsSource = acceptsSource;
        this.modelForSource = modelForSource;
        this.onRx = onRx;
        this.onConfirm = onConfirm;
        this.running = false;
        this.transaction = 0;
        this.pending = new Map();
        this.trialTag=0x7f;
        this.zdoListener = (frame, sender, data) => this.receive(frame, sender, data, true);
        this.apsListener = (type, frame, _lqi, sender, data) => {
            if (type === 0 || type === 1) this.receive(frame, sender, data, false);
        };
        this.sentListener = (...args) => this.messageSent(...args);
    }

    async start() {
        if (this.running) return;
        this.running = true;
        this.ezsp.on('zdoResponse', this.zdoListener);
        this.ezsp.on('incomingMessage', this.apsListener);
        this.ezsp.on('messageSent', this.sentListener);
        this.logger.info?.('[MFR] Experimental Ember backend; hardware validation required');
        // Read only. Changing this global NCP flag after network startup is not
        // generally supported and affects unrelated ZDO request processing.
        try {
            if (typeof this.ezsp.ezspGetConfigurationValue !== 'function') throw new Error('unavailable');
            const [status, value] = await this.execute(async () => {
                this.checkReady();
                return this.ezsp.ezspGetConfigurationValue(APPLICATION_ZDO_FLAGS);
            });
            if (!this.running) return;
            if (status === STATUS_OK && Number.isInteger(value)) {
                this.logger.info?.(`[MFR] Ember APPLICATION_ZDO_FLAGS=${statusText(value)} (read only)`);
                if (!(value & HANDLES_UNSUPPORTED_ZDO)) this.logger.warn?.('[MFR] Ember NCP may filter unsupported EP0 ZDO traffic; RX is not guaranteed');
            } else this.logger.warn?.('[MFR] Ember APPLICATION_ZDO_FLAGS read refused');
        } catch {
            if (this.running) this.logger.warn?.('[MFR] Ember APPLICATION_ZDO_FLAGS unavailable; receive support remains unverified');
        }
    }

    async stop() {
        this.running = false;
        this.ezsp.removeListener('zdoResponse', this.zdoListener);
        this.ezsp.removeListener('incomingMessage', this.apsListener);
        this.ezsp.removeListener('messageSent', this.sentListener);
        this.pending.clear();
    }

    execute(task) { return this.adapter.queue.execute(task); }
    checkReady() { this.adapter.checkInterpanLock(); }
    // The application transaction is independent of the wrapping EZSP tag.
    nextTransactionId() { return ++this.transaction; }

    receive(frame, sender, data, zdo) {
        if (!this.running || !this.isLive() || !validNwk(sender) ||
            frame?.clusterId !== CLUSTER || frame.sourceEndpoint !== 0 ||
            frame.destinationEndpoint !== (zdo ? 0 : 1) ||
            frame.profileId !== (zdo ? PROFILE_ZDO : PROFILE_HA) ||
            (frame.options & APS_FRAGMENT) || !this.acceptsSource(sender)) return;
        const trial=this.modelForSource(sender)==='LC0001';
        if(trial ? (!zdo || !Buffer.isBuffer(data) || data.length<4 || data.length>MAX_PAYLOAD) : !validPayload(data))return;
        try {
            if (zdo) {
                // EZSP includes the sequence byte in messageContents already.
                this.onRx({source:'EMBER_ZDO_RAW', sourceNwk:sender, aps:Buffer.from(data),
                    responseSequence:data[0], metadata:{zdo_sequence:data[0], ...(trial?{zdo_plaintext_bytes:data.length-1}:{zdo_ciphertext_bytes:data.length-1})}});
            } else {
                // Preserve the non-ZDO passive path, without synthesizing an ACK.
                this.onRx({source:'EMBER_APS_RAW', sourceNwk:sender, aps:Buffer.from(data)});
            }
        } catch {
            this.logger.warn?.('[MFR] Ember receive processing failed');
        }
    }

    async sendFrame({destination, sourceEndpoint, transactionId, data, requestAck = false}) {
        if(this.modelForSource(destination)==='LC0001')fail('MFR 7000 generic transport is receive-only');
        return this.#submit({destination,sourceEndpoint,transactionId,data,requestAck,trial:false});
    }

    async sendMfr7000Volume({destination,transactionId,ieeeAddr,volume,mode}) {
        if(this.modelForSource(destination)!=='LC0001')fail('MFR 7000 volume trial requires selected LC0001');
        const data=encodeMfr7000Volume({ieeeAddr,volume,mode});
        return this.#submit({destination,sourceEndpoint:0,transactionId,data,requestAck:true,trial:true});
    }

    async sendMfr7000RemoteTrial({destination,transactionId,ieeeAddr,value}) {
        if(this.modelForSource(destination)!=='LC0001')fail('MFR 7000 remote trial requires selected LC0001');
        const data=encodeMfr7000RemoteTrial({ieeeAddr,value});
        return this.#submit({destination,sourceEndpoint:0,transactionId,data,requestAck:true,trial:'remote'});
    }

    async sendMfr7000ClockTrial({destination,transactionId,ieeeAddr,timeZone}) {
        if(this.modelForSource(destination)!=='LC0001')fail('MFR 7000 clock trial requires selected LC0001');
        const data=encodeMfr7000ClockTrial({ieeeAddr,timeZone});
        return this.#submit({destination,sourceEndpoint:0,transactionId,data,requestAck:true,trial:'clock'});
    }

    async sendMfr7000AuthorizationTrial({destination,transactionId,ieeeAddr,record,value}) {
        if(this.modelForSource(destination)!=='LC0001')fail('MFR 7000 authorization trial requires selected LC0001');
        const now=Math.floor(Date.now()/1000);
        if(!record||record.start>now||record.end<=now)fail('authorization trial record unavailable or expired');
        const register=value===null;
        const data=register ? encodeMfr7000AuthorizationTrial({ieeeAddr,...record}) :
            encodeMfr7000AuthorizedControl({ieeeAddr,code:record.code,value});
        return this.#submit({destination,sourceEndpoint:0,transactionId,data,requestAck:true,trial:register?'auth_register':'auth_control'});
    }

    async sendMfr7000CredentialTrial({destination,transactionId,ieeeAddr,action,kind,group,slot}) {
        if(this.modelForSource(destination)!=='LC0001')fail('MFR 7000 credential trial requires selected LC0001');
        const data=encodeMfr7000CredentialTrial({ieeeAddr,action,kind,group,slot});
        return this.#submit({destination,sourceEndpoint:0,transactionId,data,requestAck:true,trial:'credential'});
    }

    async sendMfr7000TemporaryTrial({destination,transactionId,ieeeAddr,action,profile,group}) {
        if(this.modelForSource(destination)!=='LC0001')fail('MFR 7000 temporary trial requires selected LC0001');
        const data=encodeMfr7000TemporaryTrial({ieeeAddr,action,profile,group});
        return this.#submit({destination,sourceEndpoint:0,transactionId,data,requestAck:true,trial:'temporary'});
    }

    async sendMfr7000DynamicTrial({destination,transactionId,ieeeAddr,record}) {
        if(this.modelForSource(destination)!=='LC0001')fail('MFR 7000 dynamic trial requires selected LC0001');
        const now=Math.floor(Date.now()/1000);
        if(!record||record.start>now||record.end<=now||record.end-now>MFR7000_DYNAMIC_SECONDS)
            fail('dynamic PIN trial record outside its validity');
        const data=encodeMfr7000DynamicTrial({ieeeAddr,...record});
        return this.#submit({destination,sourceEndpoint:0,transactionId,data,requestAck:true,trial:'dynamic'});
    }

    async #submit({destination,sourceEndpoint,transactionId,data,requestAck,trial}) {
        if (!this.running || !this.isLive() || !validNwk(destination) || !this.acceptsSource(destination) ||
            !Number.isSafeInteger(transactionId) ||
            !(trial ? (sourceEndpoint===0 && requestAck && Buffer.isBuffer(data) &&
                (trial==='remote' ? (data.length===21 && data.subarray(1,8).equals(Buffer.from('0400113100000d','hex')) &&
                    [0,1].includes(data[8]) && data.subarray(9).equals(Buffer.from('000100000000000000000001','hex'))) :
                    trial==='auth_register' ? (data.length===29 && data.subarray(1,11).equals(Buffer.from('04001930000015010001','hex')) &&
                    data.readUInt32BE(15)-data.readUInt32BE(11)===MFR7000_AUTH_TRIAL_SECONDS &&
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
                    (trial===true && data.length===9 && data.subarray(1,8).equals(Buffer.from('04000513040001','hex')) && data[8]<=3))) :
                ((sourceEndpoint === 0 && !requestAck && validPayload(data)) ||
                 (sourceEndpoint === 1 && requestAck && Buffer.isBuffer(data) && data.length === 5 &&
                  data[0] === 0x18 && data[2] === 0x0b && data[3] === 0 && data[4] === 0)))) {
            fail('invalid Ember frame or inactive target');
        }
        this.checkReady();
        const now = Date.now();
        for (const [tag, old] of this.pending) if (now-old.at > TAG_MAX_AGE_MS) this.pending.delete(tag);
        // Share herdsman's allocator. Never reuse our own outstanding tag.
        // ZDO has a separate native allocator; callbacks also match the full
        // APS tuple, target and stack-assigned sequence, not just the tag.
        // herdsman 11.2.0 reserves 0..127 for native EZSP and ZDO tags.
        // Allocate only from the application range for this isolated volume trial.
        const tag = trial ? (this.trialTag=0x80|((this.trialTag+1)&0x7f)) : this.ezsp.nextSendSequence();
        if (!Number.isInteger(tag) || tag < 0 || tag > 0xffff || this.pending.has(tag)) {
            return {accepted:false, evidence:null, detail:'EZSP message tag unavailable'};
        }
        const frame = {profileId:sourceEndpoint === 0 ? PROFILE_ZDO : PROFILE_HA,
            clusterId:CLUSTER, sourceEndpoint, destinationEndpoint:0,
            options:APS_ROUTE_DISCOVERY | (requestAck ? APS_RETRY : 0), groupId:0, sequence:0};
        const job = {at:now, destination, sourceEndpoint, transactionId, frame, ready:false, early:[]};
        this.pending.set(tag, job);
        let status, sequence;
        try {
            [status, sequence] = await this.ezsp.ezspSendUnicast(DIRECT, destination, frame, tag, data);
        } catch (error) {
            // Outcome may be uncertain; do not retry and keep the tag reserved.
            job.rejected = true;
            throw error;
        }
        if (status !== STATUS_OK) {
            job.rejected = true;
            return {accepted:false, evidence:null, detail:`EZSP sendUnicast status=${statusText(status)}`};
        }
        job.sequence = sequence;
        job.ready = true;
        for (const candidate of job.early) this.finish(job, candidate);
        job.early.length = 0;
        return {accepted:true, evidence:'ezsp_send_unicast_ok', detail:'EZSP sendUnicast status=0x0000'};
    }

    messageSent(status, type, destination, frame, tag) {
        if (!this.running || !this.isLive() || type !== DIRECT) return;
        const job = this.pending.get(tag);
        if (!job || job.rejected || job.finished || Date.now()-job.at > TAG_MAX_AGE_MS ||
            destination !== job.destination || !this.acceptsSource(destination) ||
            frame?.clusterId !== CLUSTER || frame.profileId !== job.frame.profileId ||
            frame.sourceEndpoint !== job.sourceEndpoint || frame.destinationEndpoint !== 0) return;
        const candidate = {status, sequence:frame.sequence};
        if (!job.ready) {
            if (job.early.length < 4) job.early.push(candidate);
        } else this.finish(job, candidate);
    }

    finish(job, {status, sequence}) {
        if (!this.running || !this.isLive() || job.finished || job.rejected ||
            !Number.isInteger(job.sequence) || sequence !== job.sequence) return;
        job.finished = true;
        // Keep the tag reserved briefly to reject late/duplicate callbacks.
        // OK on an EP0 command without APS retry is not an application receipt.
        try {
            this.onConfirm({sourceEndpoint:job.sourceEndpoint, transactionId:job.transactionId,
                outcome:status === STATUS_OK ? 'confirmed' : status === STATUS_MAC_INDIRECT_TIMEOUT ? 'expired' : 'failed',
                detail:`EZSP messageSent status=${statusText(status)}`});
        } catch {
            this.logger.warn?.('[MFR] Ember delivery callback processing failed');
        }
    }
}
