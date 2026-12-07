// MFR 3000 V operational service. Other CBC models retain their existing
// unverified compatibility route until their own behavior is established.
// The wire codec does not own authorization, correlations or recovery.
import {deviceModelId,normalizedIeee,isMfrDevice,CLUSTER,MAX_PAYLOAD,fail,userId,hexByte,TEMPORARY_TX_LIMIT} from './common.mjs';
import {asId,createUserClear,policyBody,validatedClockZone,hostClockZone,zoneClock} from './codec.mjs';
import {modelProfile} from './models.mjs';
import {ConfirmationOutbox,RECOVERY_FILE,RECOVERY_FIELDS,recoveryFresh} from './persistence.mjs';
const AUTO_ZCL_DEFAULT_RESPONSE = true;
// Bound the number of outstanding default responses.
const MAX_INFLIGHT_DEFAULT_RESPONSES = 1;
const MAX_QUEUED_DEFAULT_RESPONSES = 24;
// Bound the wait for transport confirmation.
const DEFAULT_RESPONSE_CONFIRM_TIMEOUT_MS = 4000;
// Discard stale queued responses rather than transmitting indefinitely.
const DEFAULT_RESPONSE_MAX_QUEUE_AGE_MS = 6500;
const RECENT_ACK_OUTCOME_TTL_MS = 8000;
const AUTO_CLOCK_MIN_DELAY_MS = 1000; // Delay before the correlated clock follow-up.
const AUTO_CLOCK_WAIT_MS = 8000; // bounded wait for the two ZCL transport confirmations
// Only an actually repeated RX may trigger ONE more TX after a failed confirmation.
const MAX_DUPLICATE_TRIGGERED_RETRY = 1;
const TEMPORARY_RESPONSE_WINDOW_MS = 120000;
const TEMPORARY_CONFIRMATION_RETRY_MS = [5000, 15000, 30000];
const TEMPORARY_CONFIRMATION_MAX_AGE_MS = 35000;
const TEMPORARY_OPCODES = Object.freeze({temporaryCreate:0x18, temporaryDelete:0x19, temporaryEdit:0x1a});

function recentTemporaryTx(records, now) {
    return records.filter(tx => now >= tx.at && now-tx.at <= TEMPORARY_RESPONSE_WINDOW_MS);
}

function matchTemporaryResponse(records, decoded, ieeeAddr, sourceNwk, now) {
    const result=decoded?.temporaryResult;
    if (!result || decoded.format!==0x05 || decoded.aux!==0 || result.status!==1 ||
        !Number.isInteger(result.credential_id) || result.credential_id<1 || result.credential_id>65535)
        return null;
    const matches=recentTemporaryTx(records, now).filter(tx => !tx.seen &&
        tx.ieeeAddr===ieeeAddr && tx.short===sourceNwk &&
        TEMPORARY_OPCODES[tx.operation]===decoded.type &&
        tx.referenceId===result.reference_id &&
        (tx.operation==='temporaryCreate' || tx.credentialId===result.credential_id));
    // A response without a unique local target must remain a passive observation.
    return matches.length===1 ? matches[0] : null;
}


export class MFR3000VOperations {
    constructor(ports){
        this.ports=Object.freeze({...ports});
        this.confirmationOutbox=new ConfirmationOutbox(RECOVERY_FILE,ports.logger);
        this.recoveryInFlight=new Set();
        this.armedUntil=0;
        this.explicitTxInFlight=0;
        this.basicInFlight=false;
        this.clockTimeZone=null;
        this.clockLastSentAt=null;
        this.autoClockPending=null;
        this.autoClockJob=null;
        this.autoClockTimer=null;
        this.localAccessRevision=0;
        this.lastTx=null;
        this.remoteAttempt=null;
        this.lastEnrollmentTx=null;
        this.temporaryTx=[];
        this.temporaryConfirmations=new Map();
        this.defaultRspQueue = []; // FIFO of distinct ZDO sequence numbers
        this.defaultRspPendingByKey = new Map(); // includes queued + in-flight
        this.defaultRspInflight = 0;
        this.defaultRspConfirms = new Map(); // transport transaction ID -> job
        this.defaultRspAccepted = 0;
        this.defaultRspErrors = 0;
        this.defaultRspStats = {scheduled:0, apsOk:0, expired:0, failed:0,
            coalesced:0, stale:0, timeouts:0, retriedFromRx:0,
            repeatedAfterOk:0, repeatedAfterExpired:0, repeatedAfterOther:0,
            maxQueueWaitMs:0, maxConfirmMs:0};
        this.recentDefaultRspOutcomes = new Map(); // sequence key -> last outcome/time, bounded and TTL
    }

    start(){this.confirmationOutbox.load();}

    reset(){
        this.armedUntil=0;
        this.clockTimeZone=null;
        this.clockLastSentAt=null;
        this.lastTx=null;
        this.remoteAttempt=null;
        this.lastEnrollmentTx=null;
        this.temporaryTx=[];
        this.clearTemporaryConfirmations();
        this.cancelAutoClock();
        this.localAccessRevision=0;
        for(const job of this.defaultRspPendingByKey.values()){job.completed=true;clearTimeout(job.timeout);}
        this.defaultRspConfirms.clear();
        this.defaultRspQueue.length=0;
        this.defaultRspPendingByKey.clear();
        this.recentDefaultRspOutcomes.clear();
        this.defaultRspInflight=0;
    }

    poll(){this.recoverConfirmations();}

    acceptsRx(_source,_responseSequence){return true;}
    beforeRx(sourceNwk,responseSequence){this.scheduleMcaDefaultResponse(sourceNwk,responseSequence);}

    async arm({ieeeAddr}={}){
        this.armedUntil=0;
        if(this.basicInFlight)fail('native control in progress');
        if(!this.ports.isLive()||!this.ports.targetIeee()||normalizedIeee(ieeeAddr)!==this.ports.targetIeee())
            fail('arm requires the active compatible lock');
        if(modelProfile(this.ports.modelId())?.operations!=='mfr3000v')fail('MFR 7000 phase 1 is receive-only');
        this.armLocal();return {armed:true};
    }

    async disarm(){this.armedUntil=0;return {armed:false};}

    onConfirm(confirmation){
        const {sourceEndpoint,transactionId,outcome,detail}=confirmation;
        if(!this.ports.isLive())return;
        // Confirm for our ZCL Default Response on EP1. This is transport
        // only and never proof that the lock processed a business action.
        if (sourceEndpoint === 1 && this.defaultRspConfirms.has(transactionId)) {
            const job = this.defaultRspConfirms.get(transactionId);
            // Delivery can arrive before local acceptance; finalize after acceptance.
            if (!job.acceptanceReady) job.earlyConfirm = confirmation;
            else this.finishDefaultResponse(job, confirmation, 'delivery');
        } else if (this.lastTx && transactionId === this.lastTx.transactionId && sourceEndpoint === 0) {
            if (['temporaryCreate','temporaryEdit','temporaryDelete'].includes(this.lastTx.operation))
                this.ports.logger.info?.(`[MFR] Temporary operation transport ${outcome} (${detail}) (not physical confirmation)`);
            else this.ports.logger.debug?.(`[MFR] Asynchronous delivery ${outcome} (${detail}) (transport only)`);
        }
    }

    modelIdFor(ieeeAddr) {
        const activeIeee = this.ports.targetIeee();
        const device = activeIeee && this.ports.controller().getDeviceByIeeeAddr(activeIeee);
        if (!activeIeee || normalizedIeee(ieeeAddr) !== activeIeee ||
            !isMfrDevice(device) || deviceModelId(device) !== this.ports.modelId()) {
            this.armedUntil = 0;
            fail('IEEE does not match active compatible lock');
        }
        if (this.ports.modelId() === 'LC0001') {
            this.armedUntil=0;
            fail('MFR 7000 phase 1 is receive-only');
        }
        return this.ports.modelId();
    }

    clearTemporaryConfirmations() {
        for (const timers of this.temporaryConfirmations.values()) {
            for (const timer of timers) clearTimeout(timer);
        }
        this.temporaryConfirmations.clear();
    }

    onConfirmationAck(data) {
        const base=this.ports.confirmationBase();
        if (!this.ports.isLive() || !base || data?.topic!==`${base}/intelbras_mfr/confirmation_ack` ||
            typeof data.message!=='string' || data.message.length>1024) return;
        try {
            const event=JSON.parse(data.message);
            if (!event || Object.keys(event).length!==RECOVERY_FIELDS.length) return;
            this.confirmationOutbox.acknowledge(event,base,this.ports.targetIeee(),this.ports.modelId());
        } catch (_) { /* Ignore invalid acknowledgements. */ }
    }

    recoverConfirmations() {
        if (!this.ports.isLive() || !this.confirmationOutbox.usable) return;
        const base=this.ports.confirmationBase();
        if (!base) return;
        const ieee=this.ports.targetIeee(), model=this.ports.modelId();
        if (model==='LC0001') return;
        this.confirmationOutbox.prune(base,ieee,model);
        if (!ieee || !this.confirmationOutbox.usable || !this.ports.mqtt?.isConnected?.()) return;
        for (const [key,row] of this.confirmationOutbox.rows) {
            if (row.event.ieee_addr!==ieee || row.model!==model || row.base!==base ||
                !recoveryFresh(row.event) || Date.now()-Date.parse(row.event.observed_at)<TEMPORARY_CONFIRMATION_MAX_AGE_MS ||
                this.recoveryInFlight.has(key)) continue;
            this.recoveryInFlight.add(key);
            try {
                Promise.resolve(this.ports.mqtt.publish('intelbras_mfr/registry_confirmed',
                    JSON.stringify({...row.event,recovered_evidence:true}),
                    {clientOptions:{retain:false,qos:1}})).catch(() =>
                        this.ports.logger.warn?.('[MFR] Temporary confirmation publication failed'))
                    .finally(() => this.recoveryInFlight.delete(key));
            } catch (_) {
                this.recoveryInFlight.delete(key);
                this.ports.logger.warn?.('[MFR] Temporary confirmation publication failed');
            }
        }
    }

    publishTemporaryConfirmation(event, creationMode=null) {
        // Retry evidence delivery, preserving its timestamp and identity; never resend RF commands.
        const key = event.operation_id;
        const ieee = event.ieee_addr;
        const model = this.ports.modelId();
        const observed = Date.parse(event.observed_at);
        const payload = JSON.stringify(event);
        const valid = () => this.ports.isLive() && this.ports.targetIeee() === ieee &&
            this.ports.modelId() === model && Number.isFinite(observed) &&
            Date.now() - observed >= 0 && Date.now() - observed <= TEMPORARY_CONFIRMATION_MAX_AGE_MS;
        const publish = () => {
            if (!valid()) return;
            try {
                Promise.resolve(this.ports.mqtt.publish('intelbras_mfr/registry_confirmed', payload,
                    {clientOptions:{retain:false,qos:1}})).catch(() =>
                    this.ports.logger.warn?.('[MFR] Temporary confirmation publication failed'));
            } catch (_) {
                this.ports.logger.warn?.('[MFR] Temporary confirmation publication failed');
            }
        };
        if (!valid() || this.temporaryConfirmations.has(key)) return;
        this.confirmationOutbox.add(event,model,this.ports.confirmationBase(),creationMode);
        publish();
        if (this.temporaryConfirmations.size >= TEMPORARY_TX_LIMIT) return;
        const timers = TEMPORARY_CONFIRMATION_RETRY_MS.map((delay, index) => setTimeout(() => {
            if (this.temporaryConfirmations.get(key) !== timers) return;
            publish();
            if (index === TEMPORARY_CONFIRMATION_RETRY_MS.length - 1 &&
                this.temporaryConfirmations.get(key) === timers) this.temporaryConfirmations.delete(key);
        }, delay));
        this.temporaryConfirmations.set(key, timers);
    }

    async sendCoded(operation, ieeeAddr, networkAddress, id, operationId=null, profile=null) {
        userId(id);
        if (!this.ports.codec() || typeof this.ports.codec()[operation] !== 'function') fail(`codec unavailable for ${operation}`);
        if (['createUser','enrollBio','enrollPin'].includes(operation) &&
            (typeof operationId !== 'string' || !/^[a-f0-9]{32}$/.test(operationId)))
            fail('create/enrollment requires Registry operation ID');
        if (profile !== null && (operation !== 'createUser' || !/^[a-f0-9]{32}$/.test(operationId || '')))
            fail('CD profile requires Registry operation ID');
        const expected = operation === 'createUser' ? createUserClear(id,profile).subarray(7).toString('hex') : null;
        const modelId = this.modelIdFor(ieeeAddr);
        const data = await this.ports.codec()[operation]({userId: id, ieeeAddr, modelId, ...(profile !== null ? {profile} : {})});
        if (this.modelIdFor(ieeeAddr) !== modelId) {
            this.armedUntil = 0;
            fail('target changed while encoding; no frame sent');
        }
        if (!Buffer.isBuffer(data)) fail('codec must return complete APS Buffer');
        if (operationId !== null && (typeof operationId !== 'string' || !/^[a-f0-9]{32}$/.test(operationId)))
            fail('invalid Registry operation ID');
        return this.sendRaw({ieeeAddr, networkAddress, data, operation, userId: id, operationId, profile, profileBodyHex:expected});
    }
    async sendTemporaryV49(operation,ieeeAddr,networkAddress,operationId,profile,timeZone=null) {
        if (!/^[a-f0-9]{32}$/.test(operationId || '')) fail('temporary requires Registry operation ID');
        if (!profile || typeof profile!=='object' || Array.isArray(profile)) fail('temporary profile absent');
        const deleting=operation==='temporaryDelete';
        if (!['temporaryCreate','temporaryDelete','temporaryEdit'].includes(operation)) fail('invalid temporary operation');
        const p=deleting ? {reference_id:asId(profile.reference_id),credential_id:asId(profile.credential_id)}
                         : {...profile,reference_id:asId(profile.reference_id)};
        if (operation==='temporaryEdit' && (!Number.isInteger(p.credential_id) || p.credential_id<1 || p.mode!=='scheduled'))
            fail('invalid temporary edit target');
        // Omit the automatic clock follow-up without an explicit installation timezone.
        const autoClockZone = operation==='temporaryCreate' && timeZone != null
            ? validatedClockZone(timeZone) : null;
        const data=this.ports.codec()[operation]({ieeeAddr,modelId:this.modelIdFor(ieeeAddr),profile:p});
        return this.sendRaw({ieeeAddr,networkAddress,data,operation,operationId,
            // Do NOT store profile: it contains plaintext PIN for creation.
            temporaryReferenceId:p.reference_id,autoClockZone,
            temporaryCreationMode:operation==='temporaryCreate'?p.mode:null,
            credentialId:(deleting||operation==='temporaryEdit')?p.credential_id:null});
    }
    async executeOperation(request,{ieeeAddr,networkAddress}){
        if(request.operation==='volume.set')return this.sendVolume(ieeeAddr,networkAddress,request.parameters.level,request);
        if(request.operation==='clock.sync')return this.sendClockSync(ieeeAddr,networkAddress,request.parameters.time_zone,request);
        fail('unsupported MFR 3000 V operation');
    }

    async sendClockSync(ieeeAddr,networkAddress,timeZone,request=null) {
        // Explicit installation timezone from HA is required for an RTC write.
        const zone=validatedClockZone(timeZone);
        const clock=zoneClock(Date.now(),zone);
        const data=this.ports.codec().syncClock({ieeeAddr,modelId:this.modelIdFor(ieeeAddr),clock});
        const result=await this.sendRaw({ieeeAddr,networkAddress,data,operation:'clockSync',request});
        if (result.transportAccepted) {
            this.clockLastSentAt=Date.now();
            this.clockTimeZone=zone;
            this.ports.logger.debug?.(`[MFR] clockSync TX24 submitted using timezone ${zone}; no RTC application ACK`);
        }
        return result; // Local acceptance is NOT an RTC acknowledgement.
    }
    /* Clock adjustment is a bounded follow-up to a confirmed authorized temporary credential creation, not a periodic timer. No automatic retry or application-level acknowledgement. */
    cancelAutoClock() {
        this.autoClockPending=null;
        this.autoClockJob=null;
        clearTimeout(this.autoClockTimer);
        this.autoClockTimer=null;
    }

    autoClockCurrent(job) {
        if (!this.ports.isLive() || this.ports.targetIeee()!==job.ieeeAddr || this.autoClockJob!==job ||
            this.lastTx?.operation!=='temporaryCreate' || this.lastTx?.operationId!==job.operationId) return false;
        return this.ports.controller()?.getDeviceByIeeeAddr?.(job.ieeeAddr)?.networkAddress===job.short;
    }

    autoClockAcksReady(job) {
        // Do not use local acceptance, stale outcomes, or ACKs for a different frame.
        // Each original RX must have a successful delivery confirmation since its arrival.
        return job.acks.every(({seq,at})=>{
            const key=`${job.short}:${seq}`;
            const outcome=this.recentDefaultRspOutcomes.get(key);
            return !this.defaultRspPendingByKey.has(key) && outcome?.outcome==='confirmed' && outcome.at>=at;
        });
    }

    scheduleAutoClock(job) {
        this.autoClockJob=job;
        const check=()=>{
            this.autoClockTimer=null;
            if (!this.autoClockCurrent(job)) {
                if (this.autoClockJob===job) this.cancelAutoClock();
                return;
            }
            const now=Date.now();
            if (now>=job.deadline) {
                this.cancelAutoClock();
                this.ports.logger.warn?.('[MFR] automatic TX24 skipped: RX18/D6 ZCL confirmations not ready within deadline; no retry');
                return;
            }
            if (now-job.at>=AUTO_CLOCK_MIN_DELAY_MS && this.autoClockAcksReady(job)) {
                void this.sendAutoClockAfterTemporaryCreate(job).catch(()=>{
                    this.ports.logger.warn?.('[MFR] automatic TX24 failed; no retry');
                }).finally(()=>{if(this.autoClockJob===job)this.cancelAutoClock();});
                return;
            }
            this.autoClockTimer=setTimeout(check,100);
            this.autoClockTimer.unref?.();
        };
        check();
    }

    async sendAutoClockAfterTemporaryCreate(pending) {
        if (!this.autoClockCurrent(pending)) return;
        let submitted=false;
        const accepted=await this.ports.transactions.execute({ieeeAddr:pending.ieeeAddr,networkAddress:pending.short,
            deadline:pending.deadline,scope:'cbc-clock'},async lease=>{
            if (!this.autoClockCurrent(pending) || Date.now()>=pending.deadline ||
                !this.autoClockAcksReady(pending)) return false;
            this.ports.transport().checkReady();
            const transactionId=this.ports.transport().nextTransactionId();
            // Construct the timestamp here, not before waiting on the adapter queue.
            const sentAt=Date.now();
            const clock=zoneClock(sentAt,pending.timeZone);
            const data=this.ports.codec().syncClock({ieeeAddr:pending.ieeeAddr,modelId:this.modelIdFor(pending.ieeeAddr),clock});
            submitted=true;
            this.ports.logger.debug?.(`[MFR] automatic TX24 submitting after RX18 + D6 + ZCL confirmations; rx18_to_tx_ms=${sentAt-pending.at}; d6_to_tx_ms=${sentAt-pending.d6At}; timezone=${pending.timeZone}`);
            const receipt=await this.ports.transactions.submit(lease,{sourceEndpoint:0,transactionId,operation:'clockFollowup'},
                ()=>this.ports.transport().sendFrame({destination:pending.short, sourceEndpoint:0, transactionId, data}));
            return receipt.accepted;
        });
        if (accepted && this.autoClockCurrent(pending)) {
            this.clockLastSentAt=Date.now();
            this.clockTimeZone=pending.timeZone;
            this.ports.logger.debug?.('[MFR] automatic TX24 transport accepted; RTC application state unconfirmed');
        } else if (!accepted) {
            this.ports.logger.warn?.(`[MFR] automatic TX24 ${submitted?'not accepted':'skipped before submission'}; no retry`);
        }
    }

    async sendUserPolicy(ieeeAddr, networkAddress, id, profile, operationId) {
        id=asId(id);
        if (typeof operationId !== 'string' || !/^[a-f0-9]{32}$/.test(operationId))
            fail('CE requires Registry transaction UUID');
        const expected=policyBody(id,profile).toString('hex');
        const data=this.ports.codec().editUserPolicy({ieeeAddr,modelId:this.modelIdFor(ieeeAddr),userId:id,profile});
        return this.sendRaw({ieeeAddr,networkAddress,data,operation:'editUserPolicy',
            userId:id,operationId,profile,profileBodyHex:expected});
    }
    async sendEnrollmentCancel(ieeeAddr, networkAddress, userId, kind) {
        userId=asId(userId);
        if (!['bio','pin'].includes(kind)) fail('enrollment cancel: invalid kind');
        // No arbitrary FE: only follow a recent 0x36/00 TX for same user/method
        // on this live extension, avoiding an unrelated physical session.
        const tx=this.lastEnrollmentTx;
        const expected=kind === 'bio' ? 'enrollBio' : 'enrollPin';
        if (!tx || tx.operation !== expected || tx.userId !== userId ||
            Date.now()-tx.at > 120000 || Date.now()<tx.at ||
            this.lastTx !== tx || tx.enrollReplySeen) {
            // The arm was already published separately. Do not leave it alive
            // after denying a cancel request.
            this.armedUntil=0;
            fail('enrollment cancel refused: no matching active local 0x36 start');
        }
        const data=this.ports.codec().cancelEnrollment({ieeeAddr,modelId:this.modelIdFor(ieeeAddr),userId,kind});
        return this.sendRaw({ieeeAddr,networkAddress,data,operation:'cancelEnrollment',
            userId,credentialKind:kind});
    }
    async sendCredentialDelete(ieeeAddr, networkAddress, userId, credentialId, kind) {
        userId=asId(userId);
        credentialId=asId(credentialId);
        if (!['bio','pin'].includes(kind)) fail('unsupported credential kind');
        if (!this.ports.codec()?.deleteCredential) fail('credential deletion codec unavailable');
        const data=this.ports.codec().deleteCredential({ieeeAddr,modelId:this.modelIdFor(ieeeAddr),userId,credentialId,kind});
        return this.sendRaw({ieeeAddr,networkAddress,data,operation:'deleteCredential',
            userId, credentialId, credentialKind:kind});
    }
    async sendVolume(ieeeAddr, networkAddress, volume,request=null) {
        if (!Number.isInteger(volume) || volume < 0 || volume > 5) fail('volume must be 0..5');
        if (!this.ports.codec()?.setVolume) fail('volume codec unavailable');
        const data = this.ports.codec().setVolume({ieeeAddr, modelId:this.modelIdFor(ieeeAddr), volume});
        return this.sendRaw({ieeeAddr, networkAddress, data, operation:'setVolume', volume,request});
    }
    async sendRemoteControl(ieeeAddr, networkAddress, value, remoteOperationId=null) {
        if (value !== 0 && value !== 1) fail('unsupported remote control value');
        if (remoteOperationId !== null && (value !== 1 || typeof remoteOperationId !== 'string' ||
                !/^[a-f0-9]{32}$/.test(remoteOperationId))) fail('invalid remote correlation');
        // Unverified MQTT delivery is never eligible for identity attribution.
        if (!this.ports.mqttGuardReady() || this.ports.mqttContext.getStore()?.blocked !== false)
            remoteOperationId=null;
        if (!this.ports.codec()?.remoteControl) fail('remote control codec unavailable');
        const data=this.ports.codec().remoteControl({ieeeAddr,modelId:this.modelIdFor(ieeeAddr),value});
        return this.sendRaw({ieeeAddr,networkAddress,data,
            operation:value === 1 ? 'unlockRemote' : 'lockRemote', controlValue:value, remoteOperationId});
    }
    basicControlsEnabled(ieeeAddr) {
        return this.ports.modelId() !== 'LC0001' && !!ieeeAddr && this.ports.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr_basic_controls === true;
    }

    checkBasicTarget(ieeeAddr, networkAddress) {
        if (!this.ports.isLive() || !this.ports.targetIeee() || normalizedIeee(ieeeAddr) !== this.ports.targetIeee() ||
            !this.basicControlsEnabled(this.ports.targetIeee()) ||
            this.ports.controller().getDeviceByIeeeAddr(this.ports.targetIeee())?.networkAddress !== networkAddress)
            fail('native control requires an enabled, uniquely matched lock');
        if (this.explicitTxInFlight || this.basicInFlight || Date.now() < this.armedUntil)
            fail('another explicit operation is in progress');
        // Avoid displacing correlation for an ongoing administrative operation.
        const tx = this.lastTx;
        if (tx && Date.now()-tx.at <= 120000 &&
            !['lockRemote','unlockRemote','setVolume'].includes(tx.operation))
            fail('recent administrative operation; wait before using native controls');
    }

    async sendBasic({ieeeAddr, networkAddress, key, value} = {}) {
        if (!this.ports.mqttGuardReady()) fail('native controls require the MQTT packet guard');
        if (this.ports.mqttContext.getStore()?.blocked) fail('retained, duplicate or unknown MQTT delivery refused');
        this.checkBasicTarget(ieeeAddr, networkAddress);
        const deadline=Date.now()+30000;
        let operation, data, volume=null, controlValue=null;
        const modelId=this.modelIdFor(ieeeAddr);
        if (key === 'state' && ['LOCK','UNLOCK'].includes(value)) {
            controlValue=value === 'UNLOCK' ? 1 : 0;
            operation=controlValue ? 'unlockRemote' : 'lockRemote';
            data=this.ports.codec().remoteControl({ieeeAddr,modelId,value:controlValue});
        } else if (key === 'mfr_volume_reported' && Number.isInteger(value) && value >= 0 && value <= 5) {
            volume=value; operation='setVolume';
            data=this.ports.codec().setVolume({ieeeAddr,modelId,volume});
        } else fail('invalid native control request');
        this.basicInFlight=true;
        try {
            return await this.sendRaw({ieeeAddr,networkAddress,data,operation,volume,controlValue,
                basicAuthorizationDeadline:deadline});
        } finally { this.basicInFlight=false; }
    }

    armLocal(ms = 30000) {
        if (!Number.isInteger(ms) || ms <= 0 || ms > 30000) fail('arm interval 1..30000 ms');
        if (!this.ports.targetIeee()) fail('no unique compatible lock; cannot arm');
        this.armedUntil = Date.now() + ms;
    }

    /** Resolves on local transport acceptance, not proof of lock operation.
     * Device responses are correlated separately; delivery confirmation is not
     * required for explicit commands.
     */
    async sendRaw(args) {
        if (this.basicInFlight && args.basicAuthorizationDeadline === undefined) {
            this.armedUntil=0;
            fail('native control in progress');
        }
        this.explicitTxInFlight++;
        try { return await this.sendRawOnce(args); }
        finally { this.explicitTxInFlight--; }
    }

    async sendRawOnce({ieeeAddr, networkAddress, data, operation, userId: id = null, credentialId = null, credentialKind = null, volume = null, controlValue = null, operationId = null, profile = null, profileBodyHex = null, temporaryReferenceId = null, autoClockZone = null, temporaryCreationMode = null, basicAuthorizationDeadline = undefined, remoteOperationId = null,request=null}) {
        if (!this.ports.isLive()) fail('extension is not active');
        if (!this.ports.targetIeee() || normalizedIeee(ieeeAddr) !== this.ports.targetIeee()) {
            this.armedUntil = 0; // Invalid targets must consume one-shot authorization.
            fail('IEEE does not match active compatible lock');
        }
        if (!Buffer.isBuffer(data) || data.length < 2 || data.length > MAX_PAYLOAD) fail('APS data length invalid');
        const basic = basicAuthorizationDeadline !== undefined;
        const authorizationDeadline = Math.min(basic ? basicAuthorizationDeadline : this.armedUntil,request?.expires_at??Infinity);
        if (!basic) this.armedUntil = 0; // Consume BEFORE async work. Never auto-retry.
        if (Date.now() >= authorizationDeadline) fail('not armed; authorize each TX first');
        if (basic && (!this.basicInFlight || !this.basicControlsEnabled(ieeeAddr)))
            fail('native controls disabled');
        // A new independent action cancels any unfinished RX18 -> D6 window or scheduled job.
        this.cancelAutoClock();
        if (this.lastTx) this.lastTx.autoClockZone=null; // older RX18 cannot rearm during a new TX
        const device = this.ports.controller().getDeviceByIeeeAddr(this.ports.targetIeee());
        if (!device) fail('device missing from herdsman DB');
        const currentShort = device.networkAddress;
        if (!Number.isInteger(currentShort) || currentShort < 1 || currentShort > 0xfff7) fail('invalid NWK short');
        if (networkAddress !== undefined && networkAddress !== currentShort) fail('stale NWK short; retry request');
        const sentAt = Date.now();
        const authorizedIeee = normalizedIeee(ieeeAddr);
        if (Object.hasOwn(TEMPORARY_OPCODES,operation)) {
            this.temporaryTx=recentTemporaryTx(this.temporaryTx,sentAt);
            if (this.temporaryTx.length>=TEMPORARY_TX_LIMIT ||
                this.temporaryTx.some(tx=>tx.operationId===operationId || (!tx.seen &&
                    tx.ieeeAddr===authorizedIeee && tx.operation===operation && tx.referenceId===temporaryReferenceId)))
                fail('temporary response context already pending or full; no frame sent');
        }
        const authorizedModelId = this.modelIdFor(authorizedIeee);
        let remoteAttempt=null;
        const result = await this.ports.transactions.execute({ieeeAddr:authorizedIeee,networkAddress:currentShort,
            deadline:authorizationDeadline,scope:'cbc-explicit',requestId:request?.operation_id??null},async lease=>{
            // The adapter may queue this work. Recheck identity and address
            // immediately before sending; a stale short address is unsafe.
            if (Date.now() >= authorizationDeadline) fail('authorization expired while awaiting transport; no frame sent');
            if (basic && (!this.basicControlsEnabled(authorizedIeee) || !this.ports.mqttGuardReady()))
                fail('native controls disabled or MQTT packet guard unavailable while awaiting transport');
            if (!this.ports.isLive() || this.ports.targetIeee() !== authorizedIeee ||
                this.ports.modelId() !== authorizedModelId ||
                this.ports.controller().getDeviceByIeeeAddr(authorizedIeee)?.networkAddress !== currentShort)
                fail('target changed while awaiting transport; no frame sent');
            this.ports.transport().checkReady();
            // The adapter request verifies local transport acceptance, not physical success.
            const transactionId = this.ports.transport().nextTransactionId();
            if (operation==='lockRemote' || operation==='unlockRemote') {
                const at=Date.now(), previous=this.remoteAttempt;
                const ambiguousUntil=Math.max(previous?.ambiguousUntil||0,
                    previous&&!previous.finished ? previous.at+20000 : 0);
                if (previous&&!previous.finished) previous.token=null;
                remoteAttempt={at,ambiguousUntil,finished:false,localRevision:this.localAccessRevision,
                    token:at>=ambiguousUntil&&this.explicitTxInFlight===1 ? remoteOperationId : null};
                this.remoteAttempt=remoteAttempt;
            }
            const receipt = await this.ports.transactions.submit(lease,{sourceEndpoint:0,transactionId,operation},
                ()=>this.ports.transport().sendFrame({destination:currentShort, sourceEndpoint:0, transactionId, data}));
            if (!receipt.accepted) fail(`local transport refused request: ${receipt.detail}`);
            return {transactionId, evidence:receipt.evidence};
        });
        if (!this.ports.isLive() || this.ports.targetIeee() !== authorizedIeee ||
            this.ports.modelId() !== authorizedModelId ||
            this.ports.controller().getDeviceByIeeeAddr(authorizedIeee)?.networkAddress !== currentShort)
            fail('target changed after local transport acceptance; outcome uncertain, do not retry');
        this.lastTx = {at: sentAt, short: currentShort, operation, userId: id, credentialId, credentialKind, volume, controlValue, operationId, profile, profileBodyHex, temporaryReferenceId, autoClockZone,
            transactionId: result.transactionId, controlReplySeen:false, controlReplyAccepted:false,
            remoteOpenAttributed:false, localAccessRevisionAtSend:this.localAccessRevision, remoteAttempt};
        if (operation === 'enrollBio' || operation === 'enrollPin') this.lastEnrollmentTx=this.lastTx;
        // Publish transport acceptance separately from application confirmation; never include a PIN.
        if (operationId && Object.hasOwn(TEMPORARY_OPCODES,operation)) {
            this.temporaryTx=recentTemporaryTx(this.temporaryTx,Date.now());
            // Store only correlation metadata, not the request, PIN or ciphertext.
            if (this.temporaryTx.length<TEMPORARY_TX_LIMIT) {
                this.temporaryTx.push({at:sentAt,ieeeAddr:authorizedIeee,short:currentShort,
                    operation,operationId,referenceId:temporaryReferenceId,credentialId,
                    creationMode:operation==='temporaryCreate'?temporaryCreationMode:null,seen:false});
            } else {
                this.ports.logger.warn?.('[MFR] Temporary response context full; outcome requires review');
            }
            try {
                this.ports.mqtt?.publish?.('intelbras_mfr/tx_status', JSON.stringify({
                    event:'transport_accepted',
                    operation:operation === 'temporaryCreate' ? 'temporary_create' : (operation === 'temporaryEdit' ? 'temporary_edit' : 'temporary_delete'),
                    operation_id:operationId, ieee_addr:ieeeAddr.toLowerCase(),
                    observed_at:new Date().toISOString(),
                    transport:result.evidence,
                }), {clientOptions:{retain:false}});
            } catch (error) {
                // The transport ALREADY accepted this message; never turn a
                // telemetry publish failure into an apparent TX failure.
                this.ports.logger.warn?.('[MFR] Could not publish non-secret TX status (already accepted locally)');
            }
        }
        this.ports.logger.debug?.(`[MFR] TX accepted locally operation=${operation}, no delivery confirmation required; awaiting lock's response`);
        return {transportAccepted: true, applicationConfirmed: false};
    }

    /* Forward structurally valid enrollment observations without transmitting or changing the Registry. */
    publishEnrollmentStatus(decoded, observedAt, responseSequence, sourceNwk) {
        // Avoid duplicate observations from multiple adapter callbacks.
        if (!Number.isInteger(responseSequence) || decoded?.format !== 0x05 ||
            decoded?.type !== 0x36 || decoded?.aux !== 0 || decoded?.bodyLength !== 9) return;
        const method = decoded.kind === 3 ? 'bio' : decoded.kind === 1 ? 'pin' : null;
        if (!method || ![0x00, 0xfc, 0xfd, 0xfe, 0xff].includes(decoded.statusByte) ||
            !Number.isInteger(decoded.userId) || decoded.userId < 1 || decoded.userId > 65535 ||
            !Number.isInteger(decoded.credentialId) || decoded.credentialId < 0 || decoded.credentialId > 65535 ||
            !Number.isInteger(decoded.enrollmentProgress) || decoded.enrollmentProgress < 0 || decoded.enrollmentProgress > 5 ||
            !Number.isInteger(decoded.detailByte) || decoded.detailByte < 0 || decoded.detailByte > 255) return;
        const tx=this.lastEnrollmentTx;
        const matched=tx && tx.operationId && (tx.operation === (method === 'bio' ? 'enrollBio' : 'enrollPin')) &&
            tx.userId === decoded.userId && tx.short === sourceNwk && Date.now()>=tx.at && Date.now()-tx.at<=120000 &&
            (this.lastTx === tx || this.lastTx?.operation === 'cancelEnrollment');
        const payload = {
            event:'enrollment', ieee_addr:this.ports.targetIeee(), observed_at:observedAt, method,
            ...(matched ? {operation_id:tx.operationId} : {}),
            user_id:decoded.userId, credential_id:decoded.credentialId,
            state:decoded.statusByte.toString(16).padStart(2,'0').toUpperCase(),
            progress:decoded.enrollmentProgress, detail:decoded.detailByte,
        };
        this.ports.mqtt?.publish?.('intelbras_mfr/enroll_status', JSON.stringify(payload),
            {clientOptions:{retain:false}});
    }

    /* Resolve the same one-shot attribution for either explicit DP29 access or
     * the inferred RX31 + DP08 path. Never change actuator state here. */
    takeRemoteAccessToken(tx) {
        const attempt=tx.remoteAttempt;
        const token=attempt&&this.remoteAttempt===attempt&&this.explicitTxInFlight===0&&
            !attempt.finished&&attempt.localRevision===this.localAccessRevision ? attempt.token : null;
        if (attempt) { attempt.finished=true; attempt.token=null; }
        return token;
    }

    onLockState(evt,observedAt){
        let inferred=null;
                // 0x31/00 alone is only DEVICE acceptance. A remote access is
                // inferred only when the same command is followed by an 0x08
                // state report. Never infer remote access from unsolicited state
                // reports, lock commands, failed 0x31 replies or a physical
                // access observed after the remote TX.
                const tx=this.lastTx;
                const elapsed=tx ? Date.now()-tx.at : Infinity;
                if (evt.lock_source === 'dp08' && evt.lock_state === 'unlocked' &&
                    tx?.operation === 'unlockRemote' &&
                    tx.controlReplySeen && tx.controlReplyAccepted && !tx.remoteOpenAttributed &&
                    elapsed >= 0 && elapsed <= 20000 &&
                    tx.localAccessRevisionAtSend === this.localAccessRevision) {
                    tx.remoteOpenAttributed=true;
                    tx.remoteOpenAttributedAt=Date.now();
                    const token=this.takeRemoteAccessToken(tx);
                    inferred={
                        ieee_addr:this.ports.targetIeee(), observed_at:observedAt, event:'access', method:'remote',
                        ...(token ? {remote_operation_id:token} : {}),
                    };
                    this.ports.logger.debug?.('[MFR] Remote access attributed after 0x31 acceptance + 0x08 unlocked; no local access intervened');
                }
                if (evt.lock_source==='dp08' && evt.lock_state==='locked' &&
                    tx?.operation==='lockRemote' && tx.controlReplySeen && tx.controlReplyAccepted &&
                    elapsed>=0 && elapsed<=20000 && tx.remoteAttempt) tx.remoteAttempt.finished=true;
        return inferred;
    }

    onAccess(evt){
        let remoteOperationId=null;
                // Count explicit access reports once; absorb a bounded late report only when it matches the recent inferred access.
                if (evt.method === 'remote') {
                    const tx=this.lastTx;
                    const elapsed=tx ? Date.now()-tx.at : Infinity;
                    const sinceAttribution=tx ? Date.now()-tx.remoteOpenAttributedAt : Infinity;
                    if (tx?.operation === 'unlockRemote' && tx.controlReplySeen &&
                        tx.controlReplyAccepted && tx.remoteOpenAttributed && !tx.remoteDp29Seen &&
                        elapsed >= 0 && elapsed <= 20000 &&
                        sinceAttribution >= 0 && sinceAttribution <= 2000 &&
                        tx.localAccessRevisionAtSend === this.localAccessRevision) {
                        tx.remoteDp29Seen=true;
                        this.localAccessRevision++;
                        return {suppress:true};
                    }
                    // Some firmware reports explicit remote access before DP08.
                    // This access event is physical evidence in its own right;
                    // do not wait for or synthesize an actuator position.
                    if (tx?.operation === 'unlockRemote' && tx.controlReplySeen &&
                        tx.controlReplyAccepted && !tx.remoteOpenAttributed && !tx.remoteDp29Seen &&
                        elapsed >= 0 && elapsed <= 20000 &&
                        tx.localAccessRevisionAtSend === this.localAccessRevision) {
                        tx.remoteDp29Seen=true;
                        const token=this.takeRemoteAccessToken(tx);
                        if (token) remoteOperationId=token;
                    }
                }
                this.localAccessRevision++;
        return {suppress:false,remoteOperationId};
    }

    /* Coalesce repeated incoming messages while their default response is pending. Explicit commands and access events are unaffected. */
    scheduleMcaDefaultResponse(sourceNwk, sequence) {
        if (!AUTO_ZCL_DEFAULT_RESPONSE || !this.ports.isLive() || !this.ports.acceptsSource(sourceNwk) || this.ports.modelId()==='LC0001') return;
        const key = `${sourceNwk}:${sequence}`;
        const existing = this.defaultRspPendingByKey.get(key);
        if (existing) {
            // Physical lock repeated a frame while our response was still pending.
            // Don't enqueue another indirect MAC transmission until we know result.
            existing.duplicateSeen = true;
            this.defaultRspStats.coalesced++;
            return;
        }
        // An already-finished confirmation may have been followed by an actual
        // lock retransmission. Measure it, but still respond: ZCL delivery is
        // distinct from the APS delivery status, and no app-level ACK proof exists.
        const previous = this.recentDefaultRspOutcomes.get(key);
        if (previous && Date.now() - previous.at <= RECENT_ACK_OUTCOME_TTL_MS) {
            if (previous.outcome === 'confirmed') this.defaultRspStats.repeatedAfterOk++;
            else if (previous.outcome === 'expired') this.defaultRspStats.repeatedAfterExpired++;
            else this.defaultRspStats.repeatedAfterOther++;
        }
        if (this.recentDefaultRspOutcomes.size > 256) {
            for (const [k, old] of this.recentDefaultRspOutcomes) {
                if (Date.now() - old.at > RECENT_ACK_OUTCOME_TTL_MS || this.recentDefaultRspOutcomes.size > 256) {
                    this.recentDefaultRspOutcomes.delete(k);
                }
            }
        }
        if (this.defaultRspQueue.length >= MAX_QUEUED_DEFAULT_RESPONSES) {
            this.ports.logger.warn?.('[MFR] ZCL ACK queue saturated: waiting for lock retransmission');
            return;
        }
        const job = {sourceNwk, seq: sequence, key, firstRxAt: Date.now(),
            duplicateSeen:false, retry:0, completed:false, acceptanceReady:false,
            transactionId:null, timeout:null, earlyConfirm:undefined};
        this.defaultRspPendingByKey.set(key, job);
        this.defaultRspQueue.push(job);
        this.defaultRspStats.scheduled++;
        this.pumpDefaultResponses();
    }

    pumpDefaultResponses() {
        if (!this.ports.isLive()) return;
        while (this.defaultRspInflight < MAX_INFLIGHT_DEFAULT_RESPONSES && this.defaultRspQueue.length) {
            const job = this.defaultRspQueue.shift();
            if (Date.now() - job.firstRxAt > DEFAULT_RESPONSE_MAX_QUEUE_AGE_MS) {
                this.defaultRspPendingByKey.delete(job.key);
                this.defaultRspStats.stale++;
                this.ports.logger.warn?.(`[MFR] Stale ZCL ACK dropped seq=${job.seq}; lock may retransmit`);
                continue;
            }
            const dev = this.ports.controller()?.getDeviceByIeeeAddr?.(this.ports.targetIeee());
            if (!dev || dev.networkAddress !== job.sourceNwk) {
                this.defaultRspPendingByKey.delete(job.key);
                continue;
            }
            this.defaultRspInflight++;
            this.defaultRspStats.maxQueueWaitMs = Math.max(this.defaultRspStats.maxQueueWaitMs, Date.now() - job.firstRxAt);
            void this.sendDefaultResponseJob(job).catch((err) => {
                this.ports.logger.warn?.(`[MFR] ZCL ACK internal error: ${err.message}`);
                this.finishDefaultResponse(job, null, 'internalError');
            });
        }
    }

    async sendDefaultResponseJob(job) {
        const data = Buffer.from([0x18, job.seq, 0x0b, 0x00, 0x00]);
        try {
            await this.ports.transactions.execute({ieeeAddr:this.ports.targetIeee(),networkAddress:job.sourceNwk,
                deadline:job.firstRxAt+DEFAULT_RESPONSE_MAX_QUEUE_AGE_MS,scope:'cbc-default-response'},async lease=>{
                if (!this.ports.isLive() || job.completed) throw new Error('extension stopped');
                this.ports.transport().checkReady();
                const dev = this.ports.controller()?.getDeviceByIeeeAddr?.(this.ports.targetIeee());
                if (!dev || dev.networkAddress !== job.sourceNwk || deviceModelId(dev)==='LC0001') throw new Error('device NWK changed or receive-only model');
                const transactionId = this.ports.transport().nextTransactionId();
                job.transactionId = transactionId;
                // Register before sending; delivery confirmation might arrive early.
                this.defaultRspConfirms.set(transactionId, job);
                const receipt = await this.ports.transactions.submit(lease,{sourceEndpoint:1,transactionId,operation:'defaultResponse'},
                    ()=>this.ports.transport().sendFrame({destination:job.sourceNwk, sourceEndpoint:1, transactionId, data, requestAck:true}));
                if (!receipt.accepted) {
                    throw new Error(receipt.detail);
                }
                job.acceptanceReady = true;
                job.acceptedAt = Date.now();
                this.defaultRspAccepted++;
                this.ports.logger.debug?.(`[MFR] ZCL Default Response accepted locally EP1->EP0 profile=0x0104 cluster=0x0fa0 seq=${job.seq} transactionId=${transactionId} active=${this.defaultRspInflight}/${MAX_INFLIGHT_DEFAULT_RESPONSES}`);
                if (job.earlyConfirm !== undefined) {
                    this.finishDefaultResponse(job, job.earlyConfirm, 'delivery');
                } else {
                    job.timeout = setTimeout(() => this.finishDefaultResponse(job, null, 'timeout'), DEFAULT_RESPONSE_CONFIRM_TIMEOUT_MS);
                    job.timeout.unref?.();
                }
            });
        } catch (err) {
            this.defaultRspErrors++;
            this.ports.logger.warn?.(`[MFR] ZCL Default Response submission failed seq=${job.seq}: ${err.message}`);
            this.finishDefaultResponse(job, null, 'submissionError');
        }
    }

    finishDefaultResponse(job, confirmation, origin) {
        if (job.completed) return;
        job.completed = true;
        clearTimeout(job.timeout);
        if (job.transactionId !== null) this.defaultRspConfirms.delete(job.transactionId);
        this.defaultRspPendingByKey.delete(job.key);
        this.defaultRspInflight = Math.max(0, this.defaultRspInflight - 1);
        if (origin === 'delivery') {
            this.recentDefaultRspOutcomes.set(job.key, {outcome:confirmation.outcome, at:Date.now()});
            if (job.acceptedAt != null) this.defaultRspStats.maxConfirmMs = Math.max(
                this.defaultRspStats.maxConfirmMs, Date.now() - job.acceptedAt);
            if (confirmation.outcome === 'confirmed') this.defaultRspStats.apsOk++;
            else if (confirmation.outcome === 'expired') this.defaultRspStats.expired++;
            else this.defaultRspStats.failed++;
            this.ports.logger.debug?.(`[MFR] ZCL Default Response delivery ${confirmation.outcome} (${confirmation.detail}) seq=${job.seq} (APS transport only)`);
        } else if (origin === 'timeout') {
            this.defaultRspStats.timeouts++;
            this.ports.logger.warn?.(`[MFR] ZCL ACK confirmation timeout seq=${job.seq}; no assertion of delivery`);
        } else this.defaultRspStats.failed++;

        // The ONLY retransmission permitted here requires a duplicate lock RX
        // while this ACK was pending and an explicit failed confirmation.
        // This is an ACK-only retry; never retry a user/credential command.
        const shouldRetry = this.ports.isLive() && origin === 'delivery' && confirmation.outcome !== 'confirmed' &&
            job.duplicateSeen && job.retry < MAX_DUPLICATE_TRIGGERED_RETRY &&
            Date.now() - job.firstRxAt < DEFAULT_RESPONSE_MAX_QUEUE_AGE_MS;
        if (shouldRetry) {
            const retry = {...job, retry: job.retry+1, completed:false, acceptanceReady:false,
                duplicateSeen:false, transactionId:null, earlyConfirm:undefined, timeout:null};
            this.defaultRspPendingByKey.set(retry.key, retry);
            this.defaultRspQueue.unshift(retry);
            this.defaultRspStats.retriedFromRx++;
        }
        this.pumpDefaultResponses();
        if (!this.defaultRspInflight && !this.defaultRspQueue.length && this.ports.isLive()) {
            const st = this.defaultRspStats;
            this.ports.logger.debug?.(`[MFR] ZCL ACK batch: sent=${this.defaultRspAccepted} ok=${st.apsOk} expired=${st.expired} otherFail=${st.failed} coalesced=${st.coalesced} stale=${st.stale} timeout=${st.timeouts} rxTriggeredRetry=${st.retriedFromRx} repeatedAfterOk=${st.repeatedAfterOk} repeatedAfterExpired=${st.repeatedAfterExpired} repeatedAfterOther=${st.repeatedAfterOther} maxQueueWaitMs=${st.maxQueueWaitMs} maxConfirmMs=${st.maxConfirmMs}`);
        }
    }

    onRx(source, sourceNwk, aps, extra = {}, responseSequence = null) {
        const activeIeee=this.ports.targetIeee();
        const activeDevice=activeIeee&&this.ports.controller()?.getDeviceByIeeeAddr?.(activeIeee);
        if(!isMfrDevice(activeDevice)||deviceModelId(activeDevice)!==this.ports.modelId()||
            modelProfile(this.ports.modelId())?.operations!=='mfr3000v'||sourceNwk!==activeDevice.networkAddress)return;
        let decoded=null, reason='codec_missing';
        try {
            if (typeof this.ports.codec()?.decodeInboundDiagnostic === 'function') {
                const r=this.ports.codec().decodeInboundDiagnostic({ieeeAddr: activeIeee, modelId:deviceModelId(activeDevice), data: aps});
                decoded=r.decoded; reason=r.reason;
            } else if (typeof this.ports.codec()?.decodeInbound === 'function') {
                decoded=this.ports.codec().decodeInbound({ieeeAddr: activeIeee, modelId:deviceModelId(activeDevice), data: aps});
                reason=decoded ? 'ok' : 'legacy_decoder_rejected';
            }
        } catch {
            reason='decoder_exception'; // no data/secret in diagnostic
        }
        // Correlate a final device-level response with an actual recent TX.
        // Unlike local acceptance, 0x36/FF proves that the lock reported enrollment success.
        // Does not infer the physical sensor outcome for other operations.
        const now=Date.now();
        const recentTx=!!this.lastTx && this.lastTx.short === sourceNwk &&
            now >= this.lastTx.at && now-this.lastTx.at <= 120000;
        let confirmedOperation=null;
        let confirmedOperationId=null;
        let controlResult=null;
        if (decoded && recentTx) {
            // The original hub's 0x31 response returns body[0]==0 on its
            // success branch. This is DEVICE-LEVEL acceptance, not proof of
            // physical movement. Actuator state still comes from the 0x08 DP.
            if (decoded.type === 0x31 && decoded.aux === 0 && decoded.bodyLength > 0 &&
                ['lockRemote','unlockRemote'].includes(this.lastTx.operation) &&
                now-this.lastTx.at <= 20000 && !this.lastTx.controlReplySeen) {
                this.lastTx.controlReplySeen=true;
                this.lastTx.controlReplyAccepted=decoded.statusByte === 0;
                if (!this.lastTx.controlReplyAccepted && this.lastTx.remoteAttempt) {
                    this.lastTx.remoteAttempt.finished=true;
                    this.lastTx.remoteAttempt.token=null;
                }
                controlResult={requested:this.lastTx.controlValue === 1 ? 'unlock' : 'lock',
                    status_byte:hexByte(decoded.statusByte),
                    device_accepted:decoded.statusByte === 0,
                    actuator_state_confirmed:false};
                if (decoded.statusByte === 0) confirmedOperation=this.lastTx.operation;
            }
            // Preserve a real FF that races with a requested FE. A cancel TX must
            // not hide a credential the lock actually finished creating.
            const enrollmentTx = ['enrollBio','enrollPin'].includes(this.lastTx.operation) ?
                this.lastTx : (this.lastTx.operation === 'cancelEnrollment' ? this.lastEnrollmentTx : null);
            // A terminal FF alone is insufficient: use the same success shape as HA.
            if (decoded.format === 0x05 && decoded.type === 0x36 && decoded.aux === 0 &&
                decoded.bodyLength === 9 && decoded.statusByte === 0xff && decoded.detailByte === 0 &&
                Number.isInteger(decoded.credentialId) && decoded.credentialId >= 1 && decoded.credentialId <= 65535 &&
                ((decoded.kind === 3 && decoded.enrollmentProgress === 5) ||
                 (decoded.kind === 1 && decoded.enrollmentProgress === 1)) &&
                enrollmentTx && !enrollmentTx.enrollReplySeen &&
                decoded.userId === enrollmentTx.userId && enrollmentTx.short === sourceNwk &&
                now >= enrollmentTx.at && now-enrollmentTx.at <= 120000 &&
                ((decoded.kind === 3 && enrollmentTx.operation === 'enrollBio') ||
                 (decoded.kind === 1 && enrollmentTx.operation === 'enrollPin'))) {
                enrollmentTx.enrollReplySeen=true;
                confirmedOperation=enrollmentTx.operation;
                confirmedOperationId=enrollmentTx.operationId ?? null;
            } else if (decoded.format === 0x05 && decoded.type === 0x36 && decoded.aux === 0 &&
                       decoded.statusByte === 0xfe && decoded.userId === this.lastTx.userId &&
                       this.lastTx.operation === 'cancelEnrollment' &&
                       (decoded.kind === 3 ? 'bio' : decoded.kind === 1 ? 'pin' : null) === this.lastTx.credentialKind &&
                       now-this.lastTx.at <= 45000 && !this.lastTx.cancelReplySeen) {
                this.lastTx.cancelReplySeen=true;
                confirmedOperation='cancelEnrollment'; // session ended; no credential success
            } else if (decoded.format === 0x05 && decoded.type === 0x37 && decoded.aux === 0 &&
                       decoded.bodyLength === 9 && decoded.statusByte === 0xff &&
                       decoded.userId === this.lastTx.userId &&
                       decoded.credentialId === this.lastTx.credentialId &&
                       (decoded.kind === 3 ? 'bio' : decoded.kind === 1 ? 'pin' : null) === this.lastTx.credentialKind &&
                       this.lastTx.operation === 'deleteCredential' &&
                       now-this.lastTx.at <= 45000 && !this.lastTx.credentialDeleteReplySeen) {
                this.lastTx.credentialDeleteReplySeen=true;
                confirmedOperation='deleteCredential';
            } else if (decoded.format === 0x05 && decoded.type === 0xcf && decoded.aux === 0 &&
                       decoded.bodyLength === 3 && decoded.statusByte === 0 &&
                       decoded.userId === this.lastTx.userId && this.lastTx.operation === 'deleteUser' &&
                       now-this.lastTx.at <= 45000 && !this.lastTx.deleteReplySeen) {
                this.lastTx.deleteReplySeen=true;
                confirmedOperation='deleteUser';
            } else if (decoded.format === 0x05 && decoded.type === 0xcd && decoded.aux === 0 &&
                       decoded.bodyLength === 17 && decoded.statusByte === 0 &&
                       decoded.userId === this.lastTx.userId && this.lastTx.operation === 'createUser' &&
                       decoded.userCreateEcho === this.lastTx.profileBodyHex &&
                       !this.lastTx.userCreateReplySeen) {
                this.lastTx.userCreateReplySeen=true;
                confirmedOperation='createUser';
                confirmedOperationId=this.lastTx.operationId ?? null;
            } else if (decoded.format === 0x05 && decoded.type === 0xce && decoded.aux === 0 &&
                       decoded.bodyLength === 17 && decoded.statusByte === 0 &&
                       decoded.userId === this.lastTx.userId &&
                       decoded.userPolicyEcho === this.lastTx.profileBodyHex &&
                       this.lastTx.operation === 'editUserPolicy' &&
                       this.lastTx.short === sourceNwk && now >= this.lastTx.at &&
                       now-this.lastTx.at <= 45000 && !this.lastTx.policyReplySeen) {
                this.lastTx.policyReplySeen=true;
                confirmedOperation='editUserPolicy';
                confirmedOperationId=this.lastTx.operationId;
            } else if (decoded.type === 0xd3 && this.lastTx.operation === 'setVolume' &&
                       decoded.volumeReported === this.lastTx.volume) {
                confirmedOperation='setVolume';
            }
        }
        this.temporaryTx=recentTemporaryTx(this.temporaryTx,now);
        const temporaryMatch=matchTemporaryResponse(this.temporaryTx,decoded,activeIeee,sourceNwk,now);
        if (temporaryMatch) {
            temporaryMatch.seen=true;
            confirmedOperation=temporaryMatch.operation;
            confirmedOperationId=temporaryMatch.operationId;
        }
        // A recent correlated successful creation can schedule a clock follow-up; uncorrelated or failed responses cannot.
        if (confirmedOperation==='temporaryCreate' &&
            this.lastTx?.autoClockZone && confirmedOperationId &&
            this.lastTx.operationId===confirmedOperationId && now-this.lastTx.at<=45000 &&
            Number.isInteger(responseSequence)) {
            this.autoClockPending={ieeeAddr:this.ports.targetIeee(),short:sourceNwk,
                operationId:confirmedOperationId,referenceId:decoded.temporaryResult.reference_id,
                timeZone:this.lastTx.autoClockZone,at:now,
                rx18Seq:responseSequence};
        }
        // D6 is a notification, not an application ACK; its reference is NOT
        // the canonical credential id. Require same lock and narrow RX window.
        const clockJob=this.autoClockPending;
        if (clockJob && now-clockJob.at>30000) this.autoClockPending=null;
        if (clockJob && this.autoClockPending===clockJob &&
            now>=clockJob.at && now-clockJob.at<=30000 &&
            clockJob.ieeeAddr===this.ports.targetIeee() && clockJob.short===sourceNwk &&
            this.lastTx?.operation==='temporaryCreate' &&
            this.lastTx.operationId===clockJob.operationId &&
            Number.isInteger(responseSequence) && responseSequence!==clockJob.rx18Seq &&
            decoded?.format===0x23 && decoded.events?.some(ev=>
                ev.event==='registry_change' && ev.kind_code===3 && ev.change_code===0)) {
            this.autoClockPending=null; // consume before asynchronous I/O, once only
            this.scheduleAutoClock({...clockJob,d6At:now,deadline:now+AUTO_CLOCK_WAIT_MS,
                acks:[{seq:clockJob.rx18Seq,at:clockJob.at},{seq:responseSequence,at:now}]});
        }
        let deleteNonSuccess=null;
        if (decoded && recentTx && decoded.format === 0x05 && decoded.type === 0x37 &&
            decoded.aux === 0 && decoded.bodyLength === 9 &&
            Number.isInteger(decoded.statusByte) && decoded.statusByte !== 0xff &&
            this.lastTx.operation === 'deleteCredential' && !this.lastTx.deleteNonSuccessSeen &&
            decoded.userId === this.lastTx.userId && decoded.credentialId === this.lastTx.credentialId &&
            (decoded.kind === 3 ? 'bio' : decoded.kind === 1 ? 'pin' : null) === this.lastTx.credentialKind &&
            now-this.lastTx.at <= 45000) {
            this.lastTx.deleteNonSuccessSeen=true;
            deleteNonSuccess={event:'credential_delete_non_success',ieee_addr:this.ports.targetIeee(),
                observed_at:new Date(now).toISOString(),user_id:decoded.userId,
                credential_id:decoded.credentialId,kind:this.lastTx.credentialKind,
                state:decoded.statusByte.toString(16).padStart(2,'0').toUpperCase(),application_confirmed:false};
        }
        const applicationConfirmed=confirmedOperation !== null;
        const meta={
            ieee_addr:this.ports.targetIeee(), source_nwk:sourceNwk, cluster_id:CLUSTER, source,
            received_at:new Date(now).toISOString(),
            aps_bytes:aps.length,
            // Compatibility alias, reflects decode success, NOT CBC authentication.
            authenticated_decoded:!!decoded,
            cbc_parsed:!!decoded,
            decode_reason:reason,
            application_confirmed:applicationConfirmed,
            ...(applicationConfirmed ? {confirmed_operation:confirmedOperation} : {}),
            ...(controlResult ? {control_result:controlResult} : {}),
            ...(decoded ? {
                format:hexByte(decoded.format),
                ...(decoded.type === null ? {} : {type:hexByte(decoded.type)}),
                ...(decoded.aux === null ? {} : {aux:hexByte(decoded.aux)}),
                body_bytes:decoded.bodyLength,
                ...(decoded.statusByte === null ? {} : {state_byte:hexByte(decoded.statusByte)}),
                ...(decoded.kind === null ? {} : {kind:decoded.kind}),
                ...(decoded.step === null ? {} : {reading_index:decoded.step}),
                ...(decoded.detailByte === null ? {} : {detail_byte:hexByte(decoded.detailByte)}),
                ...(decoded.userId === null ? {} : {user_id:decoded.userId}),
                ...(decoded.credentialId === null ? {} : {credential_id_rx36:decoded.credentialId, ...(decoded.type === 0x37 ? {credential_id_rx37:decoded.credentialId} : {})}),
                ...(decoded.volumeReported === null ? {} : {volume_reported:decoded.volumeReported}),
                ...(decoded.batteryReported == null ? {} : {battery_reported:decoded.batteryReported}),
                ...(decoded.alert09Code == null ? {} : {alert09_code:hexByte(decoded.alert09Code)}),
                ...(decoded.temporaryResult ? {temporary_result:decoded.temporaryResult} : {}),
                ...(decoded.type === 0x36 && (decoded.kind === 3 || decoded.kind === 1) ? {
                    enrollment_status: decoded.statusByte === 0x00 ? 'started' :
                        decoded.statusByte === 0xfc ? 'reading' :
                        decoded.statusByte === 0xff ? 'succeeded' :
                        decoded.statusByte === 0xfd ? 'failed_or_expired' : 'other',
                } : {}),
                ...(decoded.events?.length ? {events:decoded.events} : {}),
                ...(decoded.tlvTypes?.length ? {tlv_types: decoded.tlvTypes.map(hexByte)} : {}),
            } : {}),
            ...extra,
        };
        this.ports.logger.debug?.(`[MFR] RX ${source} src=0x${sourceNwk.toString(16).padStart(4,'0')} apsBytes=${aps.length} ${decoded ? `format=${hexByte(decoded.format)} type=${decoded.type===null?'TLV':hexByte(decoded.type)} state=${decoded.statusByte===null?'n/a':hexByte(decoded.statusByte)}` : `decode failed: ${reason}`}`);
        this.ports.publishRx(meta);
        // Unknown alarm values must not trigger alerts, change state or send commands.
        if (decoded?.alert09Code != null &&
            !decoded.events?.some(ev=>ev.event==='security_alert' || ev.event==='tamper_alarm' || ev.lock_source==='alarm09')) {
            this.ports.logger.debug?.(`[MFR] RX09 unclassified code=${hexByte(decoded.alert09Code)} aux=${hexByte(decoded.aux)} at=${meta.received_at}; no alarm classification`);
        }
        // Clock drift is supporting evidence, not confirmation of a clock write.
        if (decoded?.format === 0x23 && Number.isInteger(decoded.clockLocalSeconds)) {
            const zone=this.clockTimeZone ?? hostClockZone();
            const reference=zoneClock(now,zone);
            const drift=decoded.clockLocalSeconds-reference.local;
            const recentSync=Number.isFinite(this.clockLastSentAt) &&
                now>=this.clockLastSentAt && now-this.clockLastSentAt<=180000;
            this.ports.mqtt?.publish?.('intelbras_mfr/clock_observation', JSON.stringify({
                ieee_addr:this.ports.targetIeee(),observed_at:meta.received_at,
                clock_local_epoch:decoded.clockLocalSeconds,
                expected_local_epoch:reference.local,
                time_zone:reference.timeZone,time_zone_source:this.clockTimeZone?'last_clock_sync':'z2m_host_default',timezone_offset_seconds:reference.offset,
                drift_seconds:drift,within_15_seconds:Math.abs(drift)<=15,
                recent_sync_request:recentSync,
            }),{clientOptions:{retain:false}});
        }
        // Passive temporary credential observations are not application confirmations and must not include PINs.
        if (decoded?.temporaryResult) {
            this.ports.logger.info?.(`[MFR] Temporary result type=${decoded.type} status=${decoded.temporaryResult.status} correlated=${!!confirmedOperationId}`);
            this.ports.mqtt?.publish?.('intelbras_mfr/temporary_result',JSON.stringify({
                event:'temporary_pin_result_observed',ieee_addr:this.ports.targetIeee(),observed_at:meta.received_at,
                ...decoded.temporaryResult,correlated_to_local_tx:false,
                application_confirmed:false,
            }),{clientOptions:{retain:false}});
        }
        this.publishEnrollmentStatus(decoded, meta.received_at, responseSequence, sourceNwk);
        this.ports.publishHaEvents(decoded, meta.received_at);
        if (deleteNonSuccess) {
            this.ports.mqtt?.publish?.('intelbras_mfr/credential_delete_non_success',
                JSON.stringify(deleteNonSuccess),{clientOptions:{retain:false}});
        }
        if (['temporaryCreate','temporaryDelete','temporaryEdit'].includes(confirmedOperation) &&
            confirmedOperationId && decoded?.temporaryResult) {
            this.publishTemporaryConfirmation({
                event:confirmedOperation==='temporaryCreate'?'temporary_created':(confirmedOperation==='temporaryEdit'?'temporary_edited':'temporary_deleted'),
                ieee_addr:this.ports.targetIeee(),observed_at:meta.received_at,application_confirmed:true,
                operation_id:confirmedOperationId,
                reference_id:decoded.temporaryResult.reference_id,
                credential_id:decoded.temporaryResult.credential_id,
            }, temporaryMatch?.creationMode);
        }
        if (confirmedOperation === 'editUserPolicy') {
            // Atomic Registry commit only on CE/00 and byte-for-byte echo.
            this.ports.mqtt?.publish?.('intelbras_mfr/registry_confirmed',JSON.stringify({
                event:'user_policy_updated',ieee_addr:this.ports.targetIeee(),
                observed_at:meta.received_at,application_confirmed:true,
                operation_id:confirmedOperationId,user_id:decoded.userId,
                profile:this.lastTx.profile,
            }),{clientOptions:{retain:false}});
        }
        if (decoded?.format === 0x05 && decoded.type === 0xce &&
            this.lastTx?.operation === 'editUserPolicy' &&
            decoded.userId === this.lastTx.userId && !this.lastTx.policyReplySeen &&
            now-this.lastTx.at <= 45000) {
            this.ports.mqtt?.publish?.('intelbras_mfr/user_policy_diagnostic',JSON.stringify({
                event:'policy_response_not_confirmed',user_id:decoded.userId,
                status:decoded.statusByte, echo_matches:decoded.userPolicyEcho===this.lastTx.profileBodyHex,
                observed_at:meta.received_at,
            }),{clientOptions:{retain:false}});
        }
        // Publish profile removal confirmation separately from credential confirmation.
        if (confirmedOperation === 'deleteCredential') {
            this.ports.mqtt?.publish?.('intelbras_mfr/credential_delete_confirmed', JSON.stringify({
                event:'credential_deleted',ieee_addr:this.ports.targetIeee(),observed_at:meta.received_at,
                user_id:decoded.userId,credential_id:decoded.credentialId,
                kind:decoded.kind === 3 ? 'bio' : 'pin',application_confirmed:true,
            }),{clientOptions:{retain:false}});
        }
        if (confirmedOperation === 'deleteUser') {
            this.ports.mqtt?.publish?.('intelbras_mfr/user_delete_confirmed', JSON.stringify({
                event:'user_deleted', ieee_addr:this.ports.targetIeee(), user_id:decoded.userId,
                observed_at:meta.received_at, application_confirmed:true,
            }),{clientOptions:{retain:false}});
        }
        if (controlResult) {
            this.ports.mqtt?.publish?.('intelbras_mfr/control_result', JSON.stringify({
                ieee_addr:this.ports.targetIeee(), observed_at:meta.received_at, ...controlResult,
            }),{clientOptions:{retain:false}});
        }
        // Optional HA registry integration: only a recent, correlated application reply
        // triggers a confirmed event. Never manufacture credential IDs from D6 refs.
        if (applicationConfirmed && (confirmedOperation === 'createUser' ||
                                      confirmedOperation === 'enrollBio' || confirmedOperation === 'enrollPin')) {
            const ev=confirmedOperation === 'createUser' ?
                {event:'user_created', user_id:decoded.userId,
                 ...(this.lastTx.profile ? {profile:this.lastTx.profile} : {})} :
                {event:'credential_created',user_id:decoded.userId,
                 kind:confirmedOperation === 'enrollBio' ? 'bio' : 'pin',
                 credential_id:decoded.credentialId};
            if (ev.event === 'user_created' || (Number.isInteger(ev.credential_id) && ev.credential_id > 0)) {
                this.ports.mqtt?.publish?.('intelbras_mfr/registry_confirmed', JSON.stringify({
                    ...ev,ieee_addr:this.ports.targetIeee(),observed_at:meta.received_at,application_confirmed:true,
                    ...(confirmedOperationId ? {operation_id:confirmedOperationId} : {}),
                }),{clientOptions:{retain:false}});
            }
        }
    }
}
