/* Proprietary lock protocol with a selectable transport backend. Explicit operations require one-shot authorization; automatic responses are limited to validated incoming messages. State reports are passive, never optimistic. Transport backends may use private adapter APIs; verify compatibility with the installed zigbee-herdsman version. */
import {createHash,randomInt} from 'node:crypto';
import {AsyncLocalStorage} from 'node:async_hooks';
import {MFR_MODELS, deviceModelId, normalizedIeee, isMfrDevice, CLUSTER, MAX_PAYLOAD, fail, userId, hexByte, TEMPORARY_TX_LIMIT} from './common.mjs';
import {codec, encodeMfr1001VolumeProbe, encodeMfr1001ClockProbe, encodeMfr1001Compatibility, asId, createUserClear, policyBody, validatedClockZone, hostClockZone, zoneClock} from './codec.mjs';
import {resolveTransport} from './transport.mjs';
import {ConfirmationOutbox, AccessOutbox, RECOVERY_FILE, ACCESS_FILE, RECOVERY_FIELDS, recoveryFresh, accessFresh} from './persistence.mjs';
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
const RECOVERY_POLL_MS = 5000;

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

/* Application logic uses normalized transport receipts and confirmations. */
export default class IntelbrasMFRAPS {
    constructor(zigbee, mqtt, state, publishEntityState, eventBus, enableDisableExtension, restartCallback, addExtension, settings, logger) {
        this.zigbee = zigbee;
        this.mqtt = mqtt;
        // Standard Z2M extension API: publishEntityState(entity, payload).
        // It publishes read-only fields under zigbee2mqtt/<friendly_name>.
        this.publishEntityState = publishEntityState;
        this.nativePublishTail = Promise.resolve();
        this.nativeMissingEntityWarned = false;
        this.eventBus = eventBus;
        this.settings = settings;
        this.confirmationOutbox = new ConfirmationOutbox(RECOVERY_FILE, logger || console);
        this.accessOutbox = new AccessOutbox(ACCESS_FILE, logger || console);
        this.accessRecoveryInFlight = new Set();
        this.recoveryTimer = null;
        this.recoveryInFlight = new Set();
        this.logger = logger || console;
        this.transport = null;
        this.armedUntil = 0;
        this.basicMqttContext = new AsyncLocalStorage();
        this.basicMqttClient = null;
        this.explicitTxInFlight = 0;
        this.basicInFlight = false;
        this.clockTimeZone = null; // last verified sync zone; passive observations may use host fallback
        this.autoClockPending = null; // in-memory RX18 -> D6 follow-up, never persisted
        this.autoClockJob = null;
        this.autoClockTimer = null;
        // Incremented for each NEW explicit access event (including DP29): prevents
        // attributing another opening to a recently accepted remote command.
        this.localAccessRevision = 0;
        this.codec = null;
        this.live = false;
        this.bridge = null;
        this.lastTx = null;
        this.remoteAttempt = null;
        this.lastEnrollmentTx = null;
        this.temporaryTx = [];
        this.temporaryConfirmations = new Map();
        this.seenRx = new Map(); // recent ciphertext identities for ZDO retransmission deduplication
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
        // Observed RX only. Never infer physical door position from lock actuator state.
        // In-memory snapshot starts unknown after restart; never publish a guessed state.
        this.haReadModel = {lock_state:null, last_access_method:null,
            last_access_ref_be32:null, last_access_credential_id:null};
        this.selectedLockIeee = null;
        this.selectedLockModelId = null;
        this.warnedAmbiguous = false;
        this.mfr1001ProbeAt = null;
        this.mfr1001ClockArm = null;
        this.mfr1001ClockPending = null;
        this.mfr1001ClockAttempt = null;
        this.mfr1001Compat = null;
        this.mfr1001ClockObserved = null;
    }

    /** One compatible lock, automatically identified from the herdsman DB.
     * More than one match is deliberately unsupported in this single-device
     * extension: the HA Registry may select an IEEE, but that selection is NOT
     * passed into this raw transport. Never guess which device sent an RX.
     */
    get targetIeee() {
        if (!this.controller) return null;
        const list = typeof this.controller.getDevices === 'function' ? this.controller.getDevices() : null;
        let selected = null, selectedModelId = null;
        if (Array.isArray(list)) {
            const matches = list.filter(isMfrDevice);
            if (matches.length === 1) {
                selected = normalizedIeee(matches[0].ieeeAddr);
                selectedModelId = deviceModelId(matches[0]);
            }
            if (matches.length > 1 && !this.warnedAmbiguous) {
                this.logger.warn?.('[MFR] Multiple compatible REXENSE devices: raw EP0 disabled until only one remains');
                this.warnedAmbiguous = true;
            }
        } // If the adapter cannot enumerate devices, deliberately fail closed.
        if (selected !== this.selectedLockIeee || selectedModelId !== this.selectedLockModelId) {
            // A different device MUST NOT inherit arm, operation correlation,
            // ACK queue, biometric events or cached actuator observations.
            this.armedUntil = 0;
            this.clockTimeZone = null;
            this.clockLastSentAt = null;
            this.mfr1001ProbeAt = null;
            this.mfr1001ClockArm = null;
            this.mfr1001ClockPending = null;
            this.mfr1001ClockAttempt = null;
            this.mfr1001Compat = null;
            this.mfr1001ClockObserved = null;
            this.lastTx = null;
            this.remoteAttempt = null;
            this.lastEnrollmentTx = null;
            this.temporaryTx = [];
            this.clearTemporaryConfirmations();
            this.cancelAutoClock();
            this.localAccessRevision = 0;
            this.seenRx.clear();
            for (const job of this.defaultRspConfirms.values()) clearTimeout(job.timeout);
            this.defaultRspConfirms.clear();
            this.defaultRspQueue.length = 0;
            this.defaultRspPendingByKey.clear();
            this.recentDefaultRspOutcomes.clear();
            this.defaultRspInflight = 0;
            this.haReadModel = {lock_state:null, last_access_method:null,
                last_access_ref_be32:null, last_access_credential_id:null};
            this.selectedLockIeee = selected;
            this.selectedLockModelId = selectedModelId;
        }
        return selected;
    }

    modelIdFor(ieeeAddr) {
        const activeIeee = this.targetIeee;
        const device = activeIeee && this.controller.getDeviceByIeeeAddr(activeIeee);
        if (!activeIeee || normalizedIeee(ieeeAddr) !== activeIeee ||
            !isMfrDevice(device) || deviceModelId(device) !== this.selectedLockModelId) {
            this.armedUntil = 0;
            fail('IEEE does not match active compatible lock');
        }
        return this.selectedLockModelId;
    }

    async start() {
        const {controller, transport} = resolveTransport(this.zigbee, this.logger, {
            isLive: () => this.live,
            acceptsSource: sourceNwk => this.acceptsSource(sourceNwk),
            onRx: frame => this.onTransportRx(frame),
            onConfirm: confirmation => this.onTransportConfirm(confirmation),
        });
        this.controller = controller;
        this.transport = transport;
        this.attachCodec(codec);
        if (typeof this.codec.decodeInboundDiagnostic !== 'function') {
            fail('decoder unavailable in bundled codec');
        }

        this.bridge = Object.freeze({
            arm: async ({ieeeAddr} = {}) => {
                this.armedUntil=0;
                if (this.basicInFlight) fail('native control in progress');
                if (!this.live || !this.targetIeee || normalizedIeee(ieeeAddr) !== this.targetIeee)
                    fail('arm requires the active compatible lock');
                if(this.selectedLockModelId==='gfj5esbz')fail('MFR 1001 legacy writers disabled');
                this.armLocal(); return {armed: true};
            },
            disarm: async () => { this.armedUntil=0; return {armed:false}; },
            sendBasic: async request => this.sendBasic(request),
            mfr1001VolumeProbe: async request => this.mfr1001VolumeProbe(request),
            mfr1001SetVolume: async request => this.mfr1001VolumeProbe(request,true),
            mfr1001ClockProbe: async request => this.mfr1001ClockProbe(request),
            mfr1001Compatibility: async request => this.mfr1001Compatibility(request),
            createUser: async ({ieeeAddr, networkAddress, userId: id, operationId=null, profile=null}) => this.sendCoded('createUser', ieeeAddr, networkAddress, id, operationId, profile),
            editUserPolicy: async ({ieeeAddr, networkAddress, userId, profile, operationId}) =>
                this.sendUserPolicy(ieeeAddr,networkAddress,userId,profile,operationId),
            syncClock: async ({ieeeAddr, networkAddress, timeZone}) => this.sendClockSync(ieeeAddr,networkAddress,timeZone),
            temporaryCreateV49: async ({ieeeAddr,networkAddress,operationId,profile,timeZone}) =>
                this.sendTemporaryV49('temporaryCreate',ieeeAddr,networkAddress,operationId,profile,timeZone),
            temporaryDeleteV49: async ({ieeeAddr,networkAddress,operationId,profile}) =>
                this.sendTemporaryV49('temporaryDelete',ieeeAddr,networkAddress,operationId,profile),
            temporaryEditV509: async ({ieeeAddr,networkAddress,operationId,profile}) =>
                this.sendTemporaryV49('temporaryEdit',ieeeAddr,networkAddress,operationId,profile),
            deleteUser: async ({ieeeAddr, networkAddress, userId: id}) => this.sendCoded('deleteUser', ieeeAddr, networkAddress, id),
            deleteCredential: async ({ieeeAddr, networkAddress, userId, credentialId, kind}) => this.sendCredentialDelete(ieeeAddr, networkAddress, userId, credentialId, kind),
            enrollBio: async ({ieeeAddr, networkAddress, userId: id, operationId=null}) => this.sendCoded('enrollBio', ieeeAddr, networkAddress, id, operationId),
            enrollPin: async ({ieeeAddr, networkAddress, userId: id, operationId=null}) => this.sendCoded('enrollPin', ieeeAddr, networkAddress, id, operationId),
            cancelEnrollment: async ({ieeeAddr, networkAddress, userId, kind}) => this.sendEnrollmentCancel(ieeeAddr,networkAddress,userId,kind),
            setVolume: async ({ieeeAddr, networkAddress, volume}) => this.sendVolume(ieeeAddr, networkAddress, volume),
            remoteUnlock: async ({ieeeAddr, networkAddress, remoteOperationId=null}) => this.sendRemoteControl(ieeeAddr, networkAddress, 1, remoteOperationId),
            remoteLock: async ({ieeeAddr, networkAddress}) => this.sendRemoteControl(ieeeAddr, networkAddress, 0),
        });
        await this.transport.start();
        this.startBasicMqttGuard();
        globalThis.__INTELBRAS_MFR_APS_BRIDGE__ = this.bridge;
        this.live = true;
        this.confirmationOutbox.load();
        this.accessOutbox.load();
        this.eventBus?.onMQTTMessage?.(this, data => {
            this.onConfirmationAck(data);
            this.onAccessAck(data);
        });
        this.recoveryTimer = setInterval(() => {
            this.recoverConfirmations();
            this.recoverAccesses();
        }, RECOVERY_POLL_MS);

        this.logger.info?.(`[MFR] ${this.transport.name} lock transport ready`);
        if (this.basicMqttGuardReady()) this.logger.info?.('[MFR] Native Z2M controls available (MQTT packet guard active; opt-in required)');
    }

    async stop() {
        this.live = false;
        this.mfr1001ClockArm=null;
        this.mfr1001ClockPending=null;
        this.mfr1001ClockAttempt=null;
        this.mfr1001Compat=null;
        this.mfr1001ClockObserved=null;
        clearInterval(this.recoveryTimer);
        this.recoveryTimer = null;
        this.clearTemporaryConfirmations();
        this.cancelAutoClock();
        this.armedUntil = 0;
        this.stopBasicMqttGuard();
        if (this.transport) await this.transport.stop();
        this.lastTx = null;
        this.remoteAttempt = null;
        this.lastEnrollmentTx = null;
        this.temporaryTx = [];
        this.autoClockPending = null;
        this.seenRx.clear();
        for (const job of this.defaultRspConfirms.values()) clearTimeout(job.timeout);
        this.defaultRspConfirms.clear();
        this.defaultRspQueue.length = 0;
        this.defaultRspPendingByKey.clear();
        this.recentDefaultRspOutcomes.clear();
        this.defaultRspInflight = 0;
        if (globalThis.__INTELBRAS_MFR_APS_BRIDGE__ === this.bridge) delete globalThis.__INTELBRAS_MFR_APS_BRIDGE__;
        this.eventBus?.removeListeners?.(this);
    }

    clearTemporaryConfirmations() {
        for (const timers of this.temporaryConfirmations.values()) {
            for (const timer of timers) clearTimeout(timer);
        }
        this.temporaryConfirmations.clear();
    }

    confirmationBase() {
        const base=this.settings?.get?.()?.mqtt?.base_topic;
        return typeof base==='string' && /^[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/.test(base) ? base : null;
    }

    onConfirmationAck(data) {
        const base=this.confirmationBase();
        if (!this.live || !base || data?.topic!==`${base}/intelbras_mfr/confirmation_ack` ||
            typeof data.message!=='string' || data.message.length>1024) return;
        try {
            const event=JSON.parse(data.message);
            if (!event || Object.keys(event).length!==RECOVERY_FIELDS.length) return;
            this.confirmationOutbox.acknowledge(event,base,this.targetIeee,this.selectedLockModelId);
        } catch (_) { /* Ignore invalid acknowledgements. */ }
    }

    onAccessAck(data) {
        const base=this.confirmationBase();
        if (!this.live || !base || data?.topic!==`${base}/intelbras_mfr/access_ack` ||
            typeof data.message!=='string' || data.message.length>1024) return;
        try {
            const envelope=JSON.parse(data.message);
            this.accessOutbox.acknowledge(envelope,base,this.targetIeee,this.selectedLockModelId);
        } catch (_) { /* Ignore invalid acknowledgements. */ }
    }

    recoverAccesses() {
        if (!this.live || !this.accessOutbox.usable) return;
        this.accessOutbox.prune();
        const base=this.confirmationBase(), ieee=this.targetIeee, model=this.selectedLockModelId;
        if (!base || !ieee || !this.mqtt?.isConnected?.()) return;
        const rows=[...this.accessOutbox.rows.entries()].sort((a,b) =>
            Date.parse(a[1].event.observed_at)-Date.parse(b[1].event.observed_at));
        let count=0;
        for (const [key,row] of rows) {
            if (row.base!==base || row.model!==model || row.event.ieee_addr!==ieee ||
                !accessFresh(row.event) || Date.now()-Date.parse(row.event.observed_at)<10000) continue;
            if (count++>=16) break;
            if (this.accessRecoveryInFlight.has(key)) continue;
            this.accessRecoveryInFlight.add(key);
            try {
                Promise.resolve(this.mqtt.publish('intelbras_mfr/access_recovery',
                    JSON.stringify({model_id:row.model,event:row.event}),
                    {clientOptions:{retain:false,qos:1}})).catch(() =>
                        this.logger.warn?.('[MFR] Access recovery publication failed'))
                    .finally(() => this.accessRecoveryInFlight.delete(key));
            } catch (_) { this.accessRecoveryInFlight.delete(key); }
        }
    }

    publishAccess(event) {
        this.accessOutbox.add(event,this.selectedLockModelId,this.confirmationBase());
        // Keep the existing live event contract, even when local storage fails.
        try {
            Promise.resolve(this.mqtt?.publish?.('intelbras_mfr/events', JSON.stringify(event),
                {clientOptions:{retain:false}})).catch(() => this.logger.warn?.('[MFR] Live access publication failed'));
        } catch (_) { this.logger.warn?.('[MFR] Live access publication failed'); }
    }

    recoverConfirmations() {
        if (!this.live || !this.confirmationOutbox.usable) return;
        const base=this.confirmationBase();
        if (!base) return;
        const ieee=this.targetIeee, model=this.selectedLockModelId;
        this.confirmationOutbox.prune(base,ieee,model);
        if (!ieee || !this.confirmationOutbox.usable || !this.mqtt?.isConnected?.()) return;
        for (const [key,row] of this.confirmationOutbox.rows) {
            if (row.event.ieee_addr!==ieee || row.model!==model || row.base!==base ||
                !recoveryFresh(row.event) || Date.now()-Date.parse(row.event.observed_at)<TEMPORARY_CONFIRMATION_MAX_AGE_MS ||
                this.recoveryInFlight.has(key)) continue;
            this.recoveryInFlight.add(key);
            try {
                Promise.resolve(this.mqtt.publish('intelbras_mfr/registry_confirmed',
                    JSON.stringify({...row.event,recovered_evidence:true}),
                    {clientOptions:{retain:false,qos:1}})).catch(() =>
                        this.logger.warn?.('[MFR] Temporary confirmation publication failed'))
                    .finally(() => this.recoveryInFlight.delete(key));
            } catch (_) {
                this.recoveryInFlight.delete(key);
                this.logger.warn?.('[MFR] Temporary confirmation publication failed');
            }
        }
    }

    publishTemporaryConfirmation(event, creationMode=null) {
        // Retry evidence delivery, preserving its timestamp and identity; never resend RF commands.
        const key = event.operation_id;
        const ieee = event.ieee_addr;
        const model = this.selectedLockModelId;
        const observed = Date.parse(event.observed_at);
        const payload = JSON.stringify(event);
        const valid = () => this.live && this.targetIeee === ieee &&
            this.selectedLockModelId === model && Number.isFinite(observed) &&
            Date.now() - observed >= 0 && Date.now() - observed <= TEMPORARY_CONFIRMATION_MAX_AGE_MS;
        const publish = () => {
            if (!valid()) return;
            try {
                Promise.resolve(this.mqtt.publish('intelbras_mfr/registry_confirmed', payload,
                    {clientOptions:{retain:false,qos:1}})).catch(() =>
                    this.logger.warn?.('[MFR] Temporary confirmation publication failed'));
            } catch (_) {
                this.logger.warn?.('[MFR] Temporary confirmation publication failed');
            }
        };
        if (!valid() || this.temporaryConfirmations.has(key)) return;
        this.confirmationOutbox.add(event,model,this.confirmationBase(),creationMode);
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

    attachCodec(codec) {
        if (!codec || !['createUser', 'enrollBio'].every(x => typeof codec[x] === 'function')) {
            fail('codec must implement createUser and enrollBio');
        }
        this.codec = codec;
    }
    async sendCoded(operation, ieeeAddr, networkAddress, id, operationId=null, profile=null) {
        userId(id);
        if (!this.codec || typeof this.codec[operation] !== 'function') fail(`codec unavailable for ${operation}`);
        if (['createUser','enrollBio','enrollPin'].includes(operation) &&
            (typeof operationId !== 'string' || !/^[a-f0-9]{32}$/.test(operationId)))
            fail('create/enrollment requires Registry operation ID');
        if (profile !== null && (operation !== 'createUser' || !/^[a-f0-9]{32}$/.test(operationId || '')))
            fail('CD profile requires Registry operation ID');
        const expected = operation === 'createUser' ? createUserClear(id,profile).subarray(7).toString('hex') : null;
        const modelId = this.modelIdFor(ieeeAddr);
        const data = await this.codec[operation]({userId: id, ieeeAddr, modelId, ...(profile !== null ? {profile} : {})});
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
        const data=this.codec[operation]({ieeeAddr,modelId:this.modelIdFor(ieeeAddr),profile:p});
        return this.sendRaw({ieeeAddr,networkAddress,data,operation,operationId,
            // Do NOT store profile: it contains plaintext PIN for creation.
            temporaryReferenceId:p.reference_id,autoClockZone,
            temporaryCreationMode:operation==='temporaryCreate'?p.mode:null,
            credentialId:(deleting||operation==='temporaryEdit')?p.credential_id:null});
    }
    async sendClockSync(ieeeAddr,networkAddress,timeZone) {
        // Explicit installation timezone from HA is required for an RTC write.
        const zone=validatedClockZone(timeZone);
        const clock=zoneClock(Date.now(),zone);
        const data=this.codec.syncClock({ieeeAddr,modelId:this.modelIdFor(ieeeAddr),clock});
        const result=await this.sendRaw({ieeeAddr,networkAddress,data,operation:'clockSync'});
        if (result.transportAccepted) {
            this.clockLastSentAt=Date.now();
            this.clockTimeZone=zone;
            this.logger.debug?.(`[MFR] clockSync TX24 submitted using timezone ${zone}; no RTC application ACK`);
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
        if (!this.live || this.targetIeee!==job.ieeeAddr || this.autoClockJob!==job ||
            this.lastTx?.operation!=='temporaryCreate' || this.lastTx?.operationId!==job.operationId) return false;
        return this.controller?.getDeviceByIeeeAddr?.(job.ieeeAddr)?.networkAddress===job.short;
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
                this.logger.warn?.('[MFR] automatic TX24 skipped: RX18/D6 ZCL confirmations not ready within deadline; no retry');
                return;
            }
            if (now-job.at>=AUTO_CLOCK_MIN_DELAY_MS && this.autoClockAcksReady(job)) {
                void this.sendAutoClockAfterTemporaryCreate(job).catch(()=>{
                    this.logger.warn?.('[MFR] automatic TX24 failed; no retry');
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
        const accepted=await this.transport.execute(async () => {
            if (!this.autoClockCurrent(pending) || Date.now()>=pending.deadline ||
                !this.autoClockAcksReady(pending)) return false;
            this.transport.checkReady();
            const transactionId=this.transport.nextTransactionId();
            // Construct the timestamp here, not before waiting on the adapter queue.
            const sentAt=Date.now();
            const clock=zoneClock(sentAt,pending.timeZone);
            const data=this.codec.syncClock({ieeeAddr:pending.ieeeAddr,modelId:this.modelIdFor(pending.ieeeAddr),clock});
            submitted=true;
            this.logger.debug?.(`[MFR] automatic TX24 submitting after RX18 + D6 + ZCL confirmations; rx18_to_tx_ms=${sentAt-pending.at}; d6_to_tx_ms=${sentAt-pending.d6At}; timezone=${pending.timeZone}`);
            const receipt=await this.transport.sendFrame({destination:pending.short, sourceEndpoint:0, transactionId, data});
            return receipt.accepted;
        });
        if (accepted && this.autoClockCurrent(pending)) {
            this.clockLastSentAt=Date.now();
            this.clockTimeZone=pending.timeZone;
            this.logger.debug?.('[MFR] automatic TX24 transport accepted; RTC application state unconfirmed');
        } else if (!accepted) {
            this.logger.warn?.(`[MFR] automatic TX24 ${submitted?'not accepted':'skipped before submission'}; no retry`);
        }
    }

    async sendUserPolicy(ieeeAddr, networkAddress, id, profile, operationId) {
        id=asId(id);
        if (typeof operationId !== 'string' || !/^[a-f0-9]{32}$/.test(operationId))
            fail('CE requires Registry transaction UUID');
        const expected=policyBody(id,profile).toString('hex');
        const data=this.codec.editUserPolicy({ieeeAddr,modelId:this.modelIdFor(ieeeAddr),userId:id,profile});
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
        const data=this.codec.cancelEnrollment({ieeeAddr,modelId:this.modelIdFor(ieeeAddr),userId,kind});
        return this.sendRaw({ieeeAddr,networkAddress,data,operation:'cancelEnrollment',
            userId,credentialKind:kind});
    }
    async sendCredentialDelete(ieeeAddr, networkAddress, userId, credentialId, kind) {
        userId=asId(userId);
        credentialId=asId(credentialId);
        if (!['bio','pin'].includes(kind)) fail('unsupported credential kind');
        if (!this.codec?.deleteCredential) fail('credential deletion codec unavailable');
        const data=this.codec.deleteCredential({ieeeAddr,modelId:this.modelIdFor(ieeeAddr),userId,credentialId,kind});
        return this.sendRaw({ieeeAddr,networkAddress,data,operation:'deleteCredential',
            userId, credentialId, credentialKind:kind});
    }
    async sendVolume(ieeeAddr, networkAddress, volume) {
        if (!Number.isInteger(volume) || volume < 0 || volume > 5) fail('volume must be 0..5');
        if (!this.codec?.setVolume) fail('volume codec unavailable');
        const data = this.codec.setVolume({ieeeAddr, modelId:this.modelIdFor(ieeeAddr), volume});
        return this.sendRaw({ieeeAddr, networkAddress, data, operation:'setVolume', volume});
    }
    async sendRemoteControl(ieeeAddr, networkAddress, value, remoteOperationId=null) {
        if (value !== 0 && value !== 1) fail('unsupported remote control value');
        if (remoteOperationId !== null && (value !== 1 || typeof remoteOperationId !== 'string' ||
                !/^[a-f0-9]{32}$/.test(remoteOperationId))) fail('invalid remote correlation');
        // Unverified MQTT delivery is never eligible for identity attribution.
        if (!this.basicMqttGuardReady() || this.basicMqttContext.getStore()?.blocked !== false)
            remoteOperationId=null;
        if (!this.codec?.remoteControl) fail('remote control codec unavailable');
        const data=this.codec.remoteControl({ieeeAddr,modelId:this.modelIdFor(ieeeAddr),value});
        return this.sendRaw({ieeeAddr,networkAddress,data,
            operation:value === 1 ? 'unlockRemote' : 'lockRemote', controlValue:value, remoteOperationId});
    }
    // Z2M 2.14.3 drops PUBLISH flags before emitting mqttMessage. Observe
    // the existing client, without replacing its handlers. Async context keeps
    // the original flags through awaited converter calls (including multi-key
    // payloads); frontend requests call mqtt.onMessage directly, not this client.
    startBasicMqttGuard() {
        const client=this.mqtt?.client;
        if (typeof client?.prependListener !== 'function' || typeof client?.on !== 'function' ||
            typeof client?.removeListener !== 'function' || typeof client?.listeners !== 'function' ||
            typeof this.mqtt?.onMessage !== 'function' || !client.listeners('message').includes(this.mqtt.onMessage)) {
            this.logger.warn?.('[MFR] Native controls unavailable: MQTT packet guard unsupported');
            return;
        }
        this.basicMqttEnter=(_topic,_payload,packet) => {
            const previous=this.basicMqttContext.getStore();
            this.basicMqttContext.enterWith({previous, blocked:packet?.cmd !== 'publish' ||
                packet.retain !== false || packet.dup !== false});
        };
        this.basicMqttExit=() => {
            this.basicMqttContext.enterWith(this.basicMqttContext.getStore()?.previous);
        };
        this.basicMqttClient=client;
        client.prependListener('message',this.basicMqttEnter);
        client.on('message',this.basicMqttExit);
    }

    stopBasicMqttGuard() {
        const client=this.basicMqttClient;
        if (client) {
            client.removeListener('message',this.basicMqttEnter);
            client.removeListener('message',this.basicMqttExit);
        }
        this.basicMqttClient=null;
        this.basicMqttContext.disable();
    }

    basicMqttGuardReady() {
        const client=this.basicMqttClient;
        if (!client || client !== this.mqtt?.client) return false;
        const listeners=client.listeners('message');
        const handler=listeners.indexOf(this.mqtt.onMessage);
        const end=listeners.indexOf(this.basicMqttExit);
        return listeners[0] === this.basicMqttEnter && handler > 0 && end > handler;
    }

    basicControlsEnabled(ieeeAddr) {
        return !!ieeeAddr && this.selectedLockModelId!=='gfj5esbz' && this.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr_basic_controls === true;
    }

    checkBasicTarget(ieeeAddr, networkAddress) {
        if (!this.live || !this.targetIeee || normalizedIeee(ieeeAddr) !== this.targetIeee ||
            !this.basicControlsEnabled(this.targetIeee) ||
            this.controller.getDeviceByIeeeAddr(this.targetIeee)?.networkAddress !== networkAddress)
            fail('native control requires an enabled, uniquely matched lock');
        if (this.explicitTxInFlight || this.basicInFlight || Date.now() < this.armedUntil)
            fail('another explicit operation is in progress');
        // Avoid displacing correlation for an ongoing administrative operation.
        const tx = this.lastTx;
        if (tx && Date.now()-tx.at <= 120000 &&
            !['lockRemote','unlockRemote','setVolume'].includes(tx.operation))
            fail('recent administrative operation; wait before using native controls');
    }

    mfr1001Target(ieee,networkAddress,option) {
        return this.live&&!!ieee&&this.targetIeee===ieee&&
            this.selectedLockModelId==='gfj5esbz'&&
            this.controller?.getDeviceByIeeeAddr(ieee)?.networkAddress===networkAddress&&
            Number.isInteger(networkAddress)&&networkAddress>0&&networkAddress<=0xfff7&&
            this.zigbee?.resolveEntity?.(ieee)?.options?.[option]===true;
    }

    mfr1001FreshMqtt() {
        return this.basicMqttGuardReady()&&this.basicMqttContext.getStore()?.blocked===false;
    }

    mfr1001Busy(now=Date.now()) {
        return this.explicitTxInFlight||this.basicInFlight||now<this.armedUntil||!!this.mfr1001Compat?.enroll||
            (this.mfr1001ProbeAt!==null&&(now<this.mfr1001ProbeAt||now-this.mfr1001ProbeAt<45000));
    }

    async mfr1001VolumeProbe({ieeeAddr,networkAddress,volume}={},native=false){
        const ieee=normalizedIeee(ieeeAddr), now=Date.now();
        const option=native?'mfr1001_volume_control':'mfr1001_volume_probe';
        // Match the established native volume guard: direct frontend calls or
        // verified fresh broker deliveries; the diagnostic probe stays MQTT-only.
        const eligible=()=>this.mfr1001Target(ieee,networkAddress,option)&&
            (native?(this.basicMqttGuardReady()&&!this.basicMqttContext.getStore()?.blocked):this.mfr1001FreshMqtt());
        if(!eligible()||!Number.isInteger(volume)||volume<0||volume>3)
            fail('MFR 1001 volume requires explicit opt-in, fresh MQTT'+(native?' or direct frontend':'')+' and integer 0..3');
        if(this.mfr1001Busy(now))
            fail('MFR 1001 probe busy; wait 45 seconds and inspect the result');
        this.mfr1001ProbeAt=now;
        this.explicitTxInFlight++;
        try{
            return await this.transport.execute(async()=>{
                if(!eligible()||Date.now()-now>=15000)fail('MFR 1001 probe target or permission changed; no frame sent');
                this.transport.checkReady();
                const transactionId=this.transport.nextTransactionId();
                const data=encodeMfr1001VolumeProbe({ieeeAddr:ieee,volume});
                this.logger.info?.('[MFR1001-DIAG] volume probe submitting level='+volume+' txId='+transactionId);
                const receipt=await this.transport.sendFrame({destination:networkAddress,sourceEndpoint:0,
                    transactionId,data,requestAck:true,diagnostic:true});
                if(!receipt.accepted)fail('MFR 1001 probe not locally accepted; do not retry automatically');
                if(!eligible())fail('MFR 1001 probe outcome uncertain; do not retry automatically');
                this.logger.info?.('[MFR1001-DIAG] volume probe transport accepted; physical result unverified');
                return {transportAccepted:true,applicationConfirmed:false};
            });
        }finally{this.explicitTxInFlight--;}
    }

    // Explicit manual sync or one owner-armed response to the next exact
    // clock-request candidate. No periodic timer, retry, credential writes,
    // or optimistic RTC update. The arm expires even without incoming traffic.
    async mfr1001ClockProbe({ieeeAddr,networkAddress,mode,timeZone}={}) {
        const ieee=normalizedIeee(ieeeAddr),now=Date.now();
        const target=()=>this.mfr1001Target(ieee,networkAddress,'mfr1001_clock_probe_enabled');
        if(!target()||!this.mfr1001FreshMqtt())fail('MFR 1001 clock probe requires explicit opt-in and fresh MQTT');
        if(mode==='cancel'){
            this.mfr1001ClockArm=null;
            this.mfr1001ClockPending=null;
            return {cancelled:true};
        }
        if(!['manual','next_request'].includes(mode))fail('invalid clock probe mode');
        const zone=validatedClockZone(timeZone);
        if(this.mfr1001Busy(now))fail('MFR 1001 probe busy; wait 45 seconds and inspect the result');
        this.mfr1001ClockArm=null;
        const job={ieee,networkAddress,zone,mode,at:now};
        if(mode==='next_request'){
            this.mfr1001ClockArm=job;
            this.logger.info?.('[MFR1001-DIAG] clock request armed for 10 minutes; no frame sent');
            return {armed:true};
        }
        return this.mfr1001SubmitClock(job,()=>target()&&this.mfr1001FreshMqtt());
    }

    async mfr1001SubmitClock(job,eligible) {
        const now=Date.now();
        if(!eligible()||this.mfr1001Busy(now))fail('MFR 1001 clock probe unavailable or busy');
        this.mfr1001ProbeAt=now;
        this.mfr1001ClockPending=job;
        this.explicitTxInFlight++;
        try {
            return await this.transport.execute(async()=>{
                if(this.mfr1001ClockPending!==job||!eligible()||Date.now()<now||Date.now()-now>=15000)
                    fail('MFR 1001 clock probe target or permission changed; no frame sent');
                this.transport.checkReady();
                const transactionId=this.transport.nextTransactionId();
                const data=encodeMfr1001ClockProbe({ieeeAddr:job.ieee,timeZone:job.zone});
                this.mfr1001ClockPending=null; // now submitted; cancellation cannot recall it
                const attempt={...job,at:Date.now(),transactionId,accepted:false};
                this.mfr1001ClockAttempt=attempt;
                this.logger.info?.('[MFR1001-DIAG] clock probe submitting mode='+job.mode+' txId='+transactionId+' zone='+job.zone);
                const receipt=await this.transport.sendFrame({destination:job.networkAddress,sourceEndpoint:0,
                    transactionId,data,requestAck:true,diagnostic:true});
                if(!receipt.accepted)fail('MFR 1001 clock probe not locally accepted; no automatic retry');
                if(this.mfr1001ClockAttempt===attempt)attempt.accepted=true;
                this.logger.info?.('[MFR1001-DIAG] clock probe transport accepted; RTC unverified');
                return {transportAccepted:true,applicationConfirmed:false};
            });
        }finally {
            if(this.mfr1001ClockPending===job)this.mfr1001ClockPending=null;
            this.explicitTxInFlight--;
        }
    }

    mfr1001ObserveClockRequest(ieee,networkAddress,now) {
        const job=this.mfr1001ClockArm;
        if(!job)return;
        const eligible=()=>this.mfr1001ClockArm===job&&job.ieee===ieee&&job.networkAddress===networkAddress&&
            Date.now()>=job.at&&Date.now()-job.at<600000&&
            this.mfr1001Target(ieee,networkAddress,'mfr1001_clock_probe_enabled');
        if(!eligible()){
            this.mfr1001ClockArm=null;
            this.logger.info?.('[MFR1001-DIAG] clock request arm expired or disabled');
            return;
        }
        if(this.mfr1001Busy(now))return;
        // Consume before scheduling: duplicate frames cannot start another job.
        this.mfr1001ClockArm=null;
        const stillEligible=()=>Date.now()>=job.at&&Date.now()-job.at<600000&&
            this.mfr1001Target(ieee,networkAddress,'mfr1001_clock_probe_enabled');
        void this.mfr1001SubmitClock(job,stillEligible).catch(()=>{
            this.logger.warn?.('[MFR1001-DIAG] requested clock probe failed or uncertain; no retry');
        });
    }

    mfr1001ObserveTelemetry(decoded,diagnostic,ieee,sourceNwk,now) {
        if(diagnostic?.family_candidate?.clock_request_candidate===true)
            this.mfr1001ObserveClockRequest(ieee,sourceNwk,now);
        const last=this.mfr1001ClockAttempt;
        const attempt=last?.accepted&&last.ieee===ieee&&last.networkAddress===sourceNwk&&now>=last.at?last:null;
        if(Number.isInteger(decoded?.clockUtcSeconds)){
            try{
                const reference=zoneClock(now,attempt?.zone??hostClockZone());
                const drift=decoded.clockUtcSeconds-reference.adjusted;
                this.mfr1001ClockObserved={ieee,networkAddress:sourceNwk,at:now,drift};
                const age=attempt?now-attempt.at:null;
                const recent=age!==null&&age<=180000;
                this.logger.info?.('[MFR1001-DIAG] clock observation '+JSON.stringify({
                    delta_utc_seconds:drift,delta_local_seconds:decoded.clockUtcSeconds-reference.local,
                    zone:reference.timeZone,recent_probe:recent,
                    ...(age!==null?{probe_age_ms:age,probe_mode:attempt.mode}:{})
                }));
                // Preserve the existing HA schema by projecting the UTC value
                // onto the same offset as the reference, without changing drift.
                this.mqtt?.publish?.('intelbras_mfr/clock_observation',JSON.stringify({
                    ieee_addr:ieee,observed_at:new Date(now).toISOString(),
                    clock_local_epoch:decoded.clockUtcSeconds+reference.offset,
                    expected_local_epoch:reference.local,
                    time_zone:reference.timeZone,time_zone_source:attempt?'last_clock_sync':'z2m_host_default',
                    timezone_offset_seconds:reference.offset,drift_seconds:drift,
                    within_15_seconds:Math.abs(drift)<=15,recent_sync_request:recent
                }),{clientOptions:{retain:false}});
            }catch{
                this.mfr1001ClockObserved=null;
                this.logger.warn?.('[MFR1001-DIAG] clock observation unavailable (invalid host clock or timezone)');
            }
        }else if(decoded?.format===0x23){
            this.mfr1001ClockObserved=null;
            this.logger.info?.('[MFR1001-DIAG] clock observation unavailable (zero or invalid epoch)');
        }
        if(diagnostic?.frame_shape)
            this.logger.info?.('[MFR1001-DIAG] frame shape '+JSON.stringify(diagnostic.frame_shape));
        if(diagnostic?.tlv_shape)
            this.logger.info?.('[MFR1001-DIAG] TLV shape '+JSON.stringify(diagnostic.tlv_shape));
        for(const event of decoded?.events??[]){
            if(event.event==='access')
                this.logger.info?.('[MFR1001-DIAG] access observation method='+event.method+
                    (event.method==='pin'?' reference_zero='+(event.access_ref_be32===0):''));
        }
        if(decoded?.format===5&&decoded.type===9&&decoded.aux===4&&decoded.alert09Code===1)
            this.logger.info?.('[MFR1001-DIAG] incorrect PIN candidate (not a lockout confirmation)');
    }

    // Owner-present compatibility session. All state is volatile and scoped
    // to the uniquely selected paired model; no automatic administrative TX.
    mfr1001TrialReport(action,event,extra={}){
        this.logger.info?.('[MFR1001-DIAG] compatibility '+JSON.stringify({action,event,...extra}));
    }

    async mfr1001Compatibility({ieeeAddr,networkAddress,request}={}){
        const ieee=normalizedIeee(ieeeAddr),now=Date.now();
        const target=()=>this.mfr1001Target(ieee,networkAddress,'mfr1001_compatibility_trial')&&this.mfr1001FreshMqtt();
        if(!target())fail('MFR1001 compatibility requires opt-in and fresh MQTT');
        if(!request||typeof request!=='object'||Array.isArray(request))fail('invalid compatibility request');
        const {action,confirm,group,category,reference,pin}=request;
        const fields={
            BEGIN:['action','confirm'],END:['action','confirm'],
            REGISTER_REMOTE:['action','confirm'],LOCK:['action'],UNLOCK:['action'],
            START_PIN:['action','group','confirm'],CANCEL_PIN:['action'],
            DELETE_PIN:['action','confirm'],
            CREATE_TEMP:['action','category','reference','pin','confirm'],
            EDIT_TEMP:['action','confirm'],DELETE_TEMP:['action','confirm'],
            CLEAR_TEMP:['action','confirm'],
        };
        if(!Object.hasOwn(fields,action)||Object.keys(request).some(k=>!fields[action].includes(k)))
            fail('invalid compatibility action or fields');
        if(this.explicitTxInFlight||this.basicInFlight||now<this.armedUntil)
            fail('another operation in flight');
        if(action==='BEGIN'){
            if(confirm!=='OWNER_PRESENT_TEST_ONLY'||this.mfr1001Compat)
                fail('begin requires owner confirmation and no previous session');
            this.mfr1001ClockArm=null;this.mfr1001ClockPending=null;
            this.mfr1001Compat={ieee,networkAddress,at:now,expires:now+45*60000,
                job:null,remote:null,enroll:null,credential:null,temp:null};
            this.mfr1001TrialReport(action,'session_open_no_tx');
            return {localAccepted:true};
        }
        const s=this.mfr1001Compat;
        if(!s||s.ieee!==ieee||s.networkAddress!==networkAddress)fail('begin a matching owner-present trial first');
        if(action==='END'){
            if(confirm!=='OWNER_VERIFIED_TEST_CLEANUP')fail('physically verify cleanup before ending');
            this.mfr1001Compat=null;
            this.mfr1001TrialReport(action,'session_closed_no_tx');
            return {localAccepted:true};
        }
        if(now<s.at||now>=s.expires||s.deliveryUncertain)fail('trial expired or delivery uncertain; verify cleanup locally and end');
        if(action==='CLEAR_TEMP'){
            if(!s.temp||confirm!=='OWNER_VERIFIED_TEST_PIN_INACTIVE')
                fail('verify only the disposable temporary PIN is inactive before clearing');
            // Local bookkeeping only. Never remove a credential on the radio.
            s.temp=null;
            if(['CREATE_TEMP','EDIT_TEMP','DELETE_TEMP'].includes(s.job?.action))s.job.done=true;
            this.mfr1001TrialReport(action,'local_record_cleared_no_tx');
            return {localAccepted:true};
        }
        const cancel=action==='CANCEL_PIN';
        if(s.enroll&&!cancel)fail('finish or cancel active test enrollment first');
        if(!cancel&&this.mfr1001Busy(now))fail('wait 45 seconds between probes');
        if(cancel&&(!s.enroll||s.enroll.closeSent||s.job?.action!=='START_PIN'||!s.job.accepted||now-s.job.at>=120000))
            fail('cancel requires matching started enrollment; no retry');
        if(s.job&&!s.job.done&&!cancel)fail('previous outcome uncertain; physically verify cleanup and end');
        const clock=this.mfr1001ClockObserved;
        const clockOK=clock&&clock.ieee===ieee&&clock.networkAddress===networkAddress&&
            now>=clock.at&&now-clock.at<=600000&&Math.abs(clock.drift)<=60;
        const seconds=Math.floor(now/1000);
        let args={ieeeAddr:ieee,action};
        if(action==='REGISTER_REMOTE'){
            if(confirm!=='OWNER_VERIFIED_REMOTE_TEST_ALLOWED'||s.remote||!clockOK||
                (this.mfr1001RemoteTrialUntil??0)>seconds)
                fail('remote registration requires verified test permission, valid RTC and unused trial');
            // The registration can replace an existing remote authorization:
            // test owner must explicitly verify it is safe, never try a default code.
            args.record={code:String(randomInt(10000000,100000000)),start:seconds,end:seconds+1800};
        }else if(action==='LOCK'||action==='UNLOCK'){
            if(!s.remote?.replyOk||!clockOK||seconds<s.remote.start||seconds>=s.remote.end||
                s.remote.controlUncertain)fail('requires locally registered, unexpired authorization and valid RTC');
            args.record=s.remote;
        }else if(action==='START_PIN'){
            if(s.enroll||s.credential||confirm!=='OWNER_VERIFIED_UNUSED_TEST_GROUP'||
                !Number.isInteger(group)||group<1||group>=999)
                fail('start requires an owner-verified unused test group');
            args.group=group;
        }else if(cancel){
            args.group=s.enroll.group;
        }else if(action==='DELETE_PIN'){
            if(!s.credential||s.credential.deleteAttempted||confirm!=='OWNER_VERIFIED_DISPOSABLE_PIN')
                fail('delete restricted to newly observed and owner-verified test PIN');
            args.group=s.credential.group;args.slot=s.credential.slot;
        }else if(action==='CREATE_TEMP'){
            if(s.temp||!clockOK||confirm!=='OWNER_VERIFIED_UNUSED_TEST_REFERENCE'||
                ![0,32].includes(category)||!Number.isInteger(reference)||reference<1||reference>255||
                typeof pin!=='string'||!/^\d{6}$/.test(pin))
                fail('create requires valid RTC, unused test reference and disposable six-digit PIN');
            // No real PINs. Use established 7000 validity shapes; scheduled
            // tests have a short window, and the one-time format is fixed.
            const start=category===0?seconds:seconds+60;
            args.profile={category,reference,pin,start,end:start+(category===0?86400:900),
                days:category===0?0:127,from:0,to:category===0?0:1439,slot:0};
        }else if(action==='EDIT_TEMP'||action==='DELETE_TEMP'){
            if(!s.temp||s.temp.status!=='observed'||confirm!=='OWNER_VERIFIED_DISPOSABLE_TEMP_PIN')
                fail('requires a successfully observed disposable temporary PIN');
            args.profile={...s.temp.profile};
            if(action==='EDIT_TEMP'){
                if(!clockOK||args.profile.category!==32||seconds>=args.profile.end)
                    fail('edit requires an active scheduled test PIN and valid RTC');
                // Only shorten the disposable period; never prolong its lifetime.
                const end=args.profile.end-120;
                if(end<=seconds||end-args.profile.start<600)fail('not enough remaining validity to edit safely');
                args.profile.end=end;
            }
        }
        this.mfr1001ProbeAt=now;
        this.explicitTxInFlight++;
        try{
            return await this.transport.execute(async()=>{
                const at=Date.now();
                if(!target()||this.mfr1001Compat!==s||at<now||at-now>=15000||at>=s.expires)
                    fail('compatibility permission, target or deadline changed; no frame sent');
                this.transport.checkReady();
                // No user-provided opaque data or keys reach the wire.
                const data=encodeMfr1001Compatibility(args);
                const transactionId=this.transport.nextTransactionId();
                const job={action,at,transactionId,accepted:false,done:false,early:[],deliveryFailed:false};
                s.job=job;
                if(action==='REGISTER_REMOTE'){
                    s.remote={...args.record,replyOk:false,controlUncertain:false};
                    this.mfr1001RemoteTrialUntil=args.record.end;
                }else if(action==='LOCK'||action==='UNLOCK'){
                    s.remote.controlUncertain=true;
                }else if(action==='START_PIN'){
                    s.enroll={group:args.group,slot:null,closeSent:false};
                }else if(cancel){
                    s.enroll.closeSent=true;
                }else if(action==='DELETE_PIN'){
                    job.group=args.group;job.slot=args.slot;
                    // A submitted delete is never retried automatically or manually.
                    s.credential.deleteAttempted=true;
                }else if(['CREATE_TEMP','EDIT_TEMP','DELETE_TEMP'].includes(action)){
                    s.temp={profile:args.profile,status:'pending'};
                }
                this.mfr1001TrialReport(action,'submitting',{txId:transactionId});
                try{
                    const receipt=await this.transport.sendFrame({destination:networkAddress,sourceEndpoint:0,
                        transactionId,data,requestAck:true,diagnostic:true});
                    if(!receipt.accepted)fail('not locally accepted');
                    if(!target()||this.mfr1001Compat!==s)fail('target or permission changed after submission');
                    job.accepted=true;
                    this.mfr1001TrialReport(action,'transport_accepted',{txId:transactionId});
                    const early=job.early.splice(0);
                    for(const event of early)this.mfr1001TrialApply(s,job,event);
                    return {transportAccepted:true,applicationConfirmed:false};
                }catch(_){
                    this.mfr1001TrialReport(action,'submission_uncertain_no_retry',{txId:transactionId});
                    fail('compatibility submission uncertain; review physically, no retry');
                }
            });
        }finally{this.explicitTxInFlight--;}
    }

    mfr1001ObserveTrial(events,ieee,sourceNwk,now){
        const s=this.mfr1001Compat,job=s?.job;
        if(!job||job.done||s.ieee!==ieee||s.networkAddress!==sourceNwk||now<s.at||now>=s.expires||
            !this.mfr1001Target(ieee,sourceNwk,'mfr1001_compatibility_trial')||
            now<job.at||now-job.at>(['START_PIN','CANCEL_PIN'].includes(job.action)?120000:45000))return;
        for(const event of events??[]){
            if(job.done)break;
            if(!job.accepted){if(job.early.length<24)job.early.push(event);continue;}
            this.mfr1001TrialApply(s,job,event);
        }
    }

    mfr1001TrialApply(s,job,ev){
        if(job.done||job.deliveryFailed||!job.accepted||this.mfr1001Compat!==s||s.job!==job)return;
        const action=job.action;
        if(action==='REGISTER_REMOTE'&&ev.event==='remote_reply_observation'&&ev.opcode===0x30){
            job.done=true;s.remote.replyOk=ev.status===0;
            this.mfr1001TrialReport(action,s.remote.replyOk?'registration_reply_observed':'registration_not_accepted',{status:ev.status});
        }else if(['LOCK','UNLOCK'].includes(action)&&ev.event==='remote_reply_observation'&&ev.opcode===0x31){
            job.done=true;
            // A refusal is not a successful action; no fallback/retry.
            s.remote.controlUncertain=!ev.known_success_shape;
            this.mfr1001TrialReport(action,'remote_reply_observed',{status:ev.status,known_success_shape:ev.known_success_shape});
        }else if(['START_PIN','CANCEL_PIN'].includes(action)&&ev.event==='enrollment_observation'&&
            ev.kind===1&&s.enroll&&ev.group_ref===s.enroll.group){
            const e=s.enroll;
            this.mfr1001TrialReport(action,'enrollment_observed',{stage:ev.stage,progress:ev.progress,detail:ev.detail});
            if(ev.stage===0&&ev.detail===0&&ev.slot_ref>=1&&ev.slot_ref<999&&!e.closeSent){
                if(e.slot===null)e.slot=ev.slot_ref;
                else if(e.slot!==ev.slot_ref)e.ambiguous=true;
            }
            if(ev.stage===0xff&&ev.detail===0&&e.slot===ev.slot_ref&&!e.ambiguous){
                s.credential={group:e.group,slot:e.slot};s.enroll=null;job.done=true;
                this.mfr1001TrialReport(action,'test_pin_observed');
            }else if(ev.stage===0xfd||
                (ev.stage===0xfe&&ev.slot_ref===999&&ev.progress===0&&ev.detail===1)){
                s.enroll=null;job.done=true;
                this.mfr1001TrialReport(action,'enrollment_terminal',{stage:ev.stage});
            }
        }else if(action==='DELETE_PIN'&&ev.event==='deletion_observation'&&ev.kind===1&&
            ev.group_ref===job.group&&ev.slot_ref===job.slot){
            job.done=true;
            if(ev.status===255)s.credential=null;
            this.mfr1001TrialReport(action,'deletion_reply_observed',{status:ev.status});
        }else if(['CREATE_TEMP','EDIT_TEMP','DELETE_TEMP'].includes(action)&&ev.event==='temporary_pin_observation'&&s.temp&&
            ev.opcode===({CREATE_TEMP:0x18,EDIT_TEMP:0x1a,DELETE_TEMP:0x19}[action])&&
            ev.reference===s.temp.profile.category*256+s.temp.profile.reference&&
            (action==='CREATE_TEMP'||ev.slot_ref===s.temp.profile.slot)){
            job.done=true;
            const ok=ev.status===1&&ev.slot_ref>=1&&ev.slot_ref<999;
            if(ok){
                if(action==='DELETE_TEMP')s.temp=null;
                else{s.temp.profile.slot=ev.slot_ref;s.temp.status='observed';}
            }
            this.mfr1001TrialReport(action,ok?'test_temp_reply_observed':'temporary_not_confirmed',{status:ev.status});
        }
    }

    async sendBasic({ieeeAddr, networkAddress, key, value} = {}) {
        if (!this.basicMqttGuardReady()) fail('native controls require the MQTT packet guard');
        if (this.basicMqttContext.getStore()?.blocked) fail('retained, duplicate or unknown MQTT delivery refused');
        this.checkBasicTarget(ieeeAddr, networkAddress);
        const deadline=Date.now()+30000;
        let operation, data, volume=null, controlValue=null;
        const modelId=this.modelIdFor(ieeeAddr);
        if (key === 'state' && ['LOCK','UNLOCK'].includes(value)) {
            controlValue=value === 'UNLOCK' ? 1 : 0;
            operation=controlValue ? 'unlockRemote' : 'lockRemote';
            data=this.codec.remoteControl({ieeeAddr,modelId,value:controlValue});
        } else if (key === 'mfr_volume_reported' && Number.isInteger(value) && value >= 0 && value <= 5) {
            volume=value; operation='setVolume';
            data=this.codec.setVolume({ieeeAddr,modelId,volume});
        } else fail('invalid native control request');
        this.basicInFlight=true;
        try {
            return await this.sendRaw({ieeeAddr,networkAddress,data,operation,volume,controlValue,
                basicAuthorizationDeadline:deadline});
        } finally { this.basicInFlight=false; }
    }

    armLocal(ms = 30000) {
        if (!Number.isInteger(ms) || ms <= 0 || ms > 30000) fail('arm interval 1..30000 ms');
        if (!this.targetIeee) fail('no unique compatible lock; cannot arm');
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

    async sendRawOnce({ieeeAddr, networkAddress, data, operation, userId: id = null, credentialId = null, credentialKind = null, volume = null, controlValue = null, operationId = null, profile = null, profileBodyHex = null, temporaryReferenceId = null, autoClockZone = null, temporaryCreationMode = null, basicAuthorizationDeadline = undefined, remoteOperationId = null}) {
        if (!this.live) fail('extension is not active');
        if (!this.targetIeee || normalizedIeee(ieeeAddr) !== this.targetIeee) {
            this.armedUntil = 0; // Invalid targets must consume one-shot authorization.
            fail('IEEE does not match active compatible lock');
        }
        if(this.selectedLockModelId==='gfj5esbz'){this.armedUntil=0;fail('MFR 1001 legacy writers disabled');}
        if (!Buffer.isBuffer(data) || data.length < 2 || data.length > MAX_PAYLOAD) fail('APS data length invalid');
        const basic = basicAuthorizationDeadline !== undefined;
        const authorizationDeadline = basic ? basicAuthorizationDeadline : this.armedUntil;
        if (!basic) this.armedUntil = 0; // Consume BEFORE async work. Never auto-retry.
        if (Date.now() >= authorizationDeadline) fail('not armed; authorize each TX first');
        if (basic && (!this.basicInFlight || !this.basicControlsEnabled(ieeeAddr)))
            fail('native controls disabled');
        // A new independent action cancels any unfinished RX18 -> D6 window or scheduled job.
        this.cancelAutoClock();
        if (this.lastTx) this.lastTx.autoClockZone=null; // older RX18 cannot rearm during a new TX
        const device = this.controller.getDeviceByIeeeAddr(this.targetIeee);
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
        const result = await this.transport.execute(async () => {
            // The adapter may queue this work. Recheck identity and address
            // immediately before sending; a stale short address is unsafe.
            if (Date.now() >= authorizationDeadline) fail('authorization expired while awaiting transport; no frame sent');
            if (basic && (!this.basicControlsEnabled(authorizedIeee) || !this.basicMqttGuardReady()))
                fail('native controls disabled or MQTT packet guard unavailable while awaiting transport');
            if (!this.live || this.targetIeee !== authorizedIeee ||
                this.selectedLockModelId !== authorizedModelId ||
                this.controller.getDeviceByIeeeAddr(authorizedIeee)?.networkAddress !== currentShort)
                fail('target changed while awaiting transport; no frame sent');
            this.transport.checkReady();
            // The adapter request verifies local transport acceptance, not physical success.
            const transactionId = this.transport.nextTransactionId();
            if (operation==='lockRemote' || operation==='unlockRemote') {
                const at=Date.now(), previous=this.remoteAttempt;
                const ambiguousUntil=Math.max(previous?.ambiguousUntil||0,
                    previous&&!previous.finished ? previous.at+20000 : 0);
                if (previous&&!previous.finished) previous.token=null;
                remoteAttempt={at,ambiguousUntil,finished:false,localRevision:this.localAccessRevision,
                    token:at>=ambiguousUntil&&this.explicitTxInFlight===1 ? remoteOperationId : null};
                this.remoteAttempt=remoteAttempt;
            }
            const diagnostic=authorizedModelId==='gfj5esbz';
            if (diagnostic) this.logger.debug?.(`[MFR1001-DIAG] TX operation=${operation} txId=${transactionId} apsBytes=${data.length} sequence=${data[0]}`);
            const receipt = await this.transport.sendFrame({destination:currentShort, sourceEndpoint:0, transactionId, data, diagnostic});
            if (!receipt.accepted) fail(`local transport refused request: ${receipt.detail}`);
            return {transactionId, evidence:receipt.evidence};
        });
        if (!this.live || this.targetIeee !== authorizedIeee ||
            this.selectedLockModelId !== authorizedModelId ||
            this.controller.getDeviceByIeeeAddr(authorizedIeee)?.networkAddress !== currentShort)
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
                this.logger.warn?.('[MFR] Temporary response context full; outcome requires review');
            }
            try {
                this.mqtt?.publish?.('intelbras_mfr/tx_status', JSON.stringify({
                    event:'transport_accepted',
                    operation:operation === 'temporaryCreate' ? 'temporary_create' : (operation === 'temporaryEdit' ? 'temporary_edit' : 'temporary_delete'),
                    operation_id:operationId, ieee_addr:ieeeAddr.toLowerCase(),
                    observed_at:new Date().toISOString(),
                    transport:result.evidence,
                }), {clientOptions:{retain:false}});
            } catch (error) {
                // The transport ALREADY accepted this message; never turn a
                // telemetry publish failure into an apparent TX failure.
                this.logger.warn?.('[MFR] Could not publish non-secret TX status (already accepted locally)');
            }
        }
        this.logger.debug?.(`[MFR] TX accepted locally operation=${operation}, no delivery confirmation required; awaiting lock's response`);
        return {transportAccepted: true, applicationConfirmed: false};
    }

    // Publish only interpreted metadata: stable user/credential references are needed
    // for HA registry, but never raw ciphertext/plaintext/PIN/AES material.
    // MQTT must be private and protected; messages are never retained.
    publishRx(meta) {
        this.mqtt?.publish?.('intelbras_mfr/rx_meta', JSON.stringify(meta), {clientOptions: {retain: false}});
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
            event:'enrollment', ieee_addr:this.targetIeee, observed_at:observedAt, method,
            ...(matched ? {operation_id:tx.operationId} : {}),
            user_id:decoded.userId, credential_id:decoded.credentialId,
            state:decoded.statusByte.toString(16).padStart(2,'0').toUpperCase(),
            progress:decoded.enrollmentProgress, detail:decoded.detailByte,
        };
        this.mqtt?.publish?.('intelbras_mfr/enroll_status', JSON.stringify(payload),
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

    /* Publish only newly decoded access and actuator events. Never infer door position or issue radio commands here. */
    publishHaEvents(decoded, observedAt) {
        if (!decoded?.events?.length) return;
        let changed=false;
        let volumeObserved=null;
        let batteryObserved=null;
        for (const evt of decoded.events) {
            if (evt.event === 'volume_report' && Number.isInteger(evt.volume) && evt.volume >= 0 && evt.volume <= 5) {
                volumeObserved=evt.volume;
                this.mqtt?.publish?.('intelbras_mfr/volume_reported', JSON.stringify({ieee_addr:this.targetIeee,observed_at:observedAt,volume:evt.volume}), {clientOptions:{retain:false}});
                continue;
            }
            if (evt.event === 'battery_report' && Number.isInteger(evt.battery) && evt.battery >= 0 && evt.battery <= 100) {
                batteryObserved=evt.battery;
                this.mqtt?.publish?.('intelbras_mfr/battery_reported', JSON.stringify({ieee_addr:this.targetIeee,observed_at:observedAt,battery:evt.battery,source:'proprietary_0a'}), {clientOptions:{retain:false}});
                continue;
            }
            if (evt.event === 'bolt_obstruction' && evt.alert_code === 4) {
                this.mqtt?.publish?.('intelbras_mfr/bolt_obstruction', JSON.stringify({
                    ieee_addr:this.targetIeee, observed_at:observedAt, event:'bolt_obstruction', code:4,
                }), {clientOptions:{retain:false}});
                continue;
            }
            if (evt.event === 'tamper_alarm') {
                if (this.selectedLockModelId === '4UYLTLTE' && evt.alert_code === 7) {
                    this.mqtt?.publish?.('intelbras_mfr/tamper_alarm', JSON.stringify({
                        ieee_addr:this.targetIeee, observed_at:observedAt, event:'tamper_alarm', code:7,
                    }), {clientOptions:{retain:false}});
                }
                continue;
            }
            if (evt.event === 'security_alert' &&
                ['fingerprint','pin'].includes(evt.method) &&
                [0,1].includes(evt.alert_code)) {
                this.mqtt?.publish?.('intelbras_mfr/security_alert',JSON.stringify({
                    ieee_addr:this.targetIeee,observed_at:observedAt,
                    event:'security_alert',method:evt.method,
                    code:evt.alert_code,kind:'repeated_access_failures',
                    identity_known:false}),{clientOptions:{retain:false}});
                continue;
            }
            if (evt.event === 'registry_change' &&
                Number.isInteger(evt.user_id) && Number.isInteger(evt.credential_ref_d6)) {
                // Read-only D6 observation. Ref D6 is *NOT* a canonical RX36 ID.
                // Never call registry_confirmed or retire a record from this.
                this.mqtt?.publish?.('intelbras_mfr/registry_change',JSON.stringify({
                    ieee_addr:this.targetIeee,observed_at:observedAt,
                    event:'registry_change',credential_kind:evt.credential_kind,
                    kind_code:evt.kind_code,change:evt.change,
                    change_code:evt.change_code,user_id:evt.user_id,
                    credential_ref_d6:evt.credential_ref_d6,
                    canonical_credential_id:false,
                    application_confirmed:false}),{clientOptions:{retain:false}});
                continue;
            }
            if (evt.event !== 'lock_state' && evt.event !== 'access') continue;
            const published={ieee_addr:this.targetIeee, observed_at:observedAt, event:evt.event};
            if (evt.event === 'lock_state' && ['locked','unlocked','jammed'].includes(evt.lock_state)) {
                // Coalesce repeated abnormal position reports independently of alarms.
                if (evt.lock_state === 'jammed' && this.haReadModel.lock_state === 'jammed') continue;
                // The normal 2F is often emitted after 08 and has reversed
                // polarity. Do not flood MQTT with duplicate snapshots.
                if (evt.lock_source === 'state2f' &&
                    this.haReadModel.lock_state === evt.lock_state) continue;
                // Never clear a real jam solely with a possibly delayed 2F.
                // DP08 can explicitly confirm that the bolt moved again.
                if (evt.lock_source === 'state2f' &&
                    this.haReadModel.lock_state === 'jammed' &&
                    evt.lock_state !== 'jammed') continue;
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
                    this.haReadModel.last_access_method='remote';
                    this.haReadModel.last_access_ref_be32=null;
                    this.haReadModel.last_access_credential_id=null;
                    this.publishAccess({
                        ieee_addr:this.targetIeee, observed_at:observedAt, event:'access', method:'remote',
                        ...(token ? {remote_operation_id:token} : {}),
                    });
                    this.logger.debug?.('[MFR] Remote access attributed after 0x31 acceptance + 0x08 unlocked; no local access intervened');
                }
                if (evt.lock_source==='dp08' && evt.lock_state==='locked' &&
                    tx?.operation==='lockRemote' && tx.controlReplySeen && tx.controlReplyAccepted &&
                    elapsed>=0 && elapsed<=20000 && tx.remoteAttempt) tx.remoteAttempt.finished=true;
                this.haReadModel.lock_state=evt.lock_state;
                published.lock_state=evt.lock_state;
                changed=true;
            } else if (evt.event === 'access' &&
                       ['inside','fingerprint','pin','temporary_pin','administrator_pin','remote'].includes(evt.method)) {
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
                        continue;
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
                        if (token) published.remote_operation_id=token;
                    }
                }
                this.localAccessRevision++;
                this.haReadModel.last_access_method=evt.method;
                // Only the low credential reference has been verified; do not treat it as a user ID.
                this.haReadModel.last_access_ref_be32=Number.isInteger(evt.access_ref_be32) ? evt.access_ref_be32 : null;
                this.haReadModel.last_access_credential_id=Number.isInteger(evt.credential_id) ? evt.credential_id : null;
                published.method=evt.method;
                if (this.haReadModel.last_access_ref_be32 !== null) published.access_ref_be32=this.haReadModel.last_access_ref_be32;
                if (this.haReadModel.last_access_credential_id !== null) published.credential_id=this.haReadModel.last_access_credential_id;
                changed=true;
            } else continue;
            if (published.event==='access') this.publishAccess(published);
            else this.mqtt?.publish?.('intelbras_mfr/events', JSON.stringify(published), {clientOptions:{retain:false}});
        }
        if (volumeObserved !== null) {
            this.publishNativeDeviceState(observedAt, {mfr_volume_reported:volumeObserved});
        }
        if (batteryObserved !== null) {
            // Battery-only update must NOT rewrite mfr_observed_at, which describes
            // the last proprietary ACTUATOR event. The cached lock state can be
            // stale even when a new battery notification arrives.
            this.publishNativeBattery(batteryObserved);
        }
        if (!changed) return;
        const snapshot={ieee_addr:this.targetIeee, observed_at:observedAt,
            lock_state:this.haReadModel.lock_state,
            last_access_method:this.haReadModel.last_access_method,
            last_access_ref_be32:this.haReadModel.last_access_ref_be32,
            last_access_credential_id:this.haReadModel.last_access_credential_id};
        this.mqtt?.publish?.('intelbras_mfr/state', JSON.stringify(snapshot), {clientOptions:{retain:false}});
        this.publishNativeDeviceState(observedAt);
    }
    /* Publish battery changes independently of actuator state; never imply a fresh position. */
    publishNativeBattery(battery) {
        if (typeof this.publishEntityState !== 'function') return;
        const expectedIeee = this.targetIeee;
        this.nativePublishTail=this.nativePublishTail.then(async () => {
            if (!this.live || !expectedIeee || this.targetIeee !== expectedIeee) return;
            const device=this.zigbee?.resolveEntity?.(expectedIeee);
            if (!device) {
                if (!this.nativeMissingEntityWarned) {
                    this.nativeMissingEntityWarned=true;
                    this.logger.warn?.('[MFR] Native battery publication unavailable: device entity missing');
                }
                return;
            }
            await this.publishEntityState(device,{battery});
        }).catch(error => {
            this.logger.warn?.(`[MFR] Native battery publish failed: ${error?.message ?? String(error)}`);
        });
    }
    /* Use the native state publisher, preserving observation order. Cached state is last observed, not a fresh physical reading. */
    publishNativeDeviceState(observedAt, extra = {}) {
        if (typeof this.publishEntityState !== 'function') return;
        const payload={mfr_observed_at: observedAt, ...extra};
        if (this.haReadModel.lock_state !== null) payload.mfr_lock_state=this.haReadModel.lock_state;
        if (this.haReadModel.last_access_method !== null) {
            payload.mfr_last_access_method=this.haReadModel.last_access_method;
            // Null explicitly clears any previous ID when opening from inside.
            // Interpret together with method: PIN #1 and fingerprint #1 differ.
            payload.mfr_last_access_credential_id=this.haReadModel.last_access_credential_id;
        }
        // The full 32-bit opaque reference stays in rx_meta/events only.
        // Do not display it as a stable user identity.
        const expectedIeee = this.targetIeee;
        this.nativePublishTail=this.nativePublishTail.then(async () => {
            if (!this.live || !expectedIeee || this.targetIeee !== expectedIeee) return;
            const device=this.zigbee?.resolveEntity?.(expectedIeee);
            if (!device) {
                if (!this.nativeMissingEntityWarned) {
                    this.nativeMissingEntityWarned=true;
                    this.logger.warn?.('[MFR] Native device publication unavailable: Zigbee2MQTT resolveEntity did not find lock; standalone MQTT topics remain operational');
                }
                return;
            }
            if (this.selectedLockModelId!=='gfj5esbz' && device.options?.mfr_basic_controls === true && payload.mfr_lock_state != null) {
                const position=payload.mfr_lock_state;
                payload.state=position === 'locked' ? 'LOCK' : position === 'unlocked' ? 'UNLOCK' : null;
                payload.lock_state=position === 'jammed' ? 'not_fully_locked' : position;
            }
            await this.publishEntityState(device,payload);
        }).catch(error => {
            this.logger.warn?.(`[MFR] Native device state publish failed (MQTT topics still active): ${error?.message ?? String(error)}`);
        });
    }

    acceptsSource(sourceNwk) {
        const activeIeee = this.targetIeee;
        if (!activeIeee) return false;
        const current = this.controller?.getDeviceByIeeeAddr?.(activeIeee);
        return !!current && sourceNwk !== null && sourceNwk === current.networkAddress;
    }

    onTransportConfirm(confirmation) {
        const {sourceEndpoint, transactionId, outcome, detail} = confirmation;
        if (!this.live) return;
        const trial=this.mfr1001Compat,job=trial?.job;
        if(sourceEndpoint===0&&job&&transactionId===job.transactionId&&Date.now()>=job.at&&Date.now()-job.at<10000&&
            this.mfr1001Target(trial.ieee,trial.networkAddress,'mfr1001_compatibility_trial')&&!job.deliverySeen){
            job.deliverySeen=true;
            if(outcome!=='confirmed'){
                job.deliveryFailed=true;
                trial.deliveryUncertain=true;
                if(job.action==='REGISTER_REMOTE')trial.remote.replyOk=false;
                if(['LOCK','UNLOCK'].includes(job.action))trial.remote.controlUncertain=true;
                if(['CREATE_TEMP','EDIT_TEMP','DELETE_TEMP'].includes(job.action)&&trial.temp)trial.temp.status='pending';
                this.mfr1001TrialReport(job.action,'delivery_failed_review_physically');
            }else this.mfr1001TrialReport(job.action,'delivery_observed',{txId:transactionId});
        }
        // Confirm for our ZCL Default Response on EP1. This is transport
        // only and never proof that the lock processed a business action.
        if (sourceEndpoint === 1 && this.defaultRspConfirms.has(transactionId)) {
            const job = this.defaultRspConfirms.get(transactionId);
            // Delivery can arrive before local acceptance; finalize after acceptance.
            if (!job.acceptanceReady) job.earlyConfirm = confirmation;
            else this.finishDefaultResponse(job, confirmation, 'delivery');
        } else if (this.lastTx && transactionId === this.lastTx.transactionId && sourceEndpoint === 0) {
            if (['temporaryCreate','temporaryEdit','temporaryDelete'].includes(this.lastTx.operation))
                this.logger.info?.(`[MFR] Temporary operation transport ${outcome} (${detail}) (not physical confirmation)`);
            else this.logger.debug?.(`[MFR] Asynchronous delivery ${outcome} (${detail}) (transport only)`);
        }
    }

    onTransportRx({source, sourceNwk, aps, metadata:extra = {}, responseSequence = null}) {
        if (responseSequence === null) {
            this.emitDecodedRx(source, sourceNwk, aps, extra);
            return;
        }
        // IMPORTANT: A repeated RX must be ACKed again. The `seenRx` map is
        // deduplication of HA events ONLY, not of radio confirmations.
        this.scheduleMcaDefaultResponse(sourceNwk, responseSequence);
        // Some locks repeat the *identical* ZDO frame, with unchanged sequence and
        // ciphertext. Suppress duplicates only within 6 seconds, per actual bytes.
        const rxKey = createHash('sha256').update(aps).digest('hex');
        const now=Date.now();
        const last=this.seenRx.get(rxKey);
        if (last !== undefined && now-last < 6000) return;
        this.seenRx.set(rxKey, now);
        if (this.seenRx.size > 128) {
            for (const [key,at] of this.seenRx) {
                if (now-at >= 6000 || this.seenRx.size > 128) this.seenRx.delete(key);
            }
        }
        this.emitDecodedRx(source, sourceNwk, aps, extra, responseSequence);
    }

    /* Coalesce repeated incoming messages while their default response is pending. Explicit commands and access events are unaffected. */
    scheduleMcaDefaultResponse(sourceNwk, sequence) {
        if (!AUTO_ZCL_DEFAULT_RESPONSE || !this.live) return;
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
            this.logger.warn?.('[MFR] ZCL ACK queue saturated: waiting for lock retransmission');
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
        if (!this.live) return;
        while (this.defaultRspInflight < MAX_INFLIGHT_DEFAULT_RESPONSES && this.defaultRspQueue.length) {
            const job = this.defaultRspQueue.shift();
            if (Date.now() - job.firstRxAt > DEFAULT_RESPONSE_MAX_QUEUE_AGE_MS) {
                this.defaultRspPendingByKey.delete(job.key);
                this.defaultRspStats.stale++;
                this.logger.warn?.(`[MFR] Stale ZCL ACK dropped seq=${job.seq}; lock may retransmit`);
                continue;
            }
            const dev = this.controller?.getDeviceByIeeeAddr?.(this.targetIeee);
            if (!dev || dev.networkAddress !== job.sourceNwk) {
                this.defaultRspPendingByKey.delete(job.key);
                continue;
            }
            this.defaultRspInflight++;
            this.defaultRspStats.maxQueueWaitMs = Math.max(this.defaultRspStats.maxQueueWaitMs, Date.now() - job.firstRxAt);
            void this.sendDefaultResponseJob(job).catch((err) => {
                this.logger.warn?.(`[MFR] ZCL ACK internal error: ${err.message}`);
                this.finishDefaultResponse(job, null, 'internalError');
            });
        }
    }

    async sendDefaultResponseJob(job) {
        const data = Buffer.from([0x18, job.seq, 0x0b, 0x00, 0x00]);
        try {
            await this.transport.execute(async () => {
                if (!this.live || job.completed) throw new Error('extension stopped');
                this.transport.checkReady();
                const dev = this.controller?.getDeviceByIeeeAddr?.(this.targetIeee);
                if (!dev || dev.networkAddress !== job.sourceNwk) throw new Error('device NWK changed');
                const transactionId = this.transport.nextTransactionId();
                job.transactionId = transactionId;
                // Register before sending; delivery confirmation might arrive early.
                this.defaultRspConfirms.set(transactionId, job);
                const receipt = await this.transport.sendFrame({destination:job.sourceNwk, sourceEndpoint:1, transactionId, data, requestAck:true, diagnostic:deviceModelId(dev)==='gfj5esbz'});
                if (!receipt.accepted) {
                    throw new Error(receipt.detail);
                }
                job.acceptanceReady = true;
                job.acceptedAt = Date.now();
                this.defaultRspAccepted++;
                this.logger.debug?.(`[MFR] ZCL Default Response accepted locally EP1->EP0 profile=0x0104 cluster=0x0fa0 seq=${job.seq} transactionId=${transactionId} active=${this.defaultRspInflight}/${MAX_INFLIGHT_DEFAULT_RESPONSES}`);
                if (job.earlyConfirm !== undefined) {
                    this.finishDefaultResponse(job, job.earlyConfirm, 'delivery');
                } else {
                    job.timeout = setTimeout(() => this.finishDefaultResponse(job, null, 'timeout'), DEFAULT_RESPONSE_CONFIRM_TIMEOUT_MS);
                    job.timeout.unref?.();
                }
            });
        } catch (err) {
            this.defaultRspErrors++;
            this.logger.warn?.(`[MFR] ZCL Default Response submission failed seq=${job.seq}: ${err.message}`);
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
            this.logger.debug?.(`[MFR] ZCL Default Response delivery ${confirmation.outcome} (${confirmation.detail}) seq=${job.seq} (APS transport only)`);
        } else if (origin === 'timeout') {
            this.defaultRspStats.timeouts++;
            this.logger.warn?.(`[MFR] ZCL ACK confirmation timeout seq=${job.seq}; no assertion of delivery`);
        } else this.defaultRspStats.failed++;

        // The ONLY retransmission permitted here requires a duplicate lock RX
        // while this ACK was pending and an explicit failed confirmation.
        // This is an ACK-only retry; never retry a user/credential command.
        const shouldRetry = this.live && origin === 'delivery' && confirmation.outcome !== 'confirmed' &&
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
        if (!this.defaultRspInflight && !this.defaultRspQueue.length && this.live) {
            const st = this.defaultRspStats;
            this.logger.debug?.(`[MFR] ZCL ACK batch: sent=${this.defaultRspAccepted} ok=${st.apsOk} expired=${st.expired} otherFail=${st.failed} coalesced=${st.coalesced} stale=${st.stale} timeout=${st.timeouts} rxTriggeredRetry=${st.retriedFromRx} repeatedAfterOk=${st.repeatedAfterOk} repeatedAfterExpired=${st.repeatedAfterExpired} repeatedAfterOther=${st.repeatedAfterOther} maxQueueWaitMs=${st.maxQueueWaitMs} maxConfirmMs=${st.maxConfirmMs}`);
        }
    }

    emitDecodedRx(source, sourceNwk, aps, extra = {}, responseSequence = null) {
        const activeIeee = this.targetIeee;
        const activeDevice = activeIeee && this.controller?.getDeviceByIeeeAddr?.(activeIeee);
        if (!isMfrDevice(activeDevice) || deviceModelId(activeDevice) !== this.selectedLockModelId ||
            sourceNwk !== activeDevice.networkAddress) return;
        let decoded=null, reason='codec_missing', diagnostic=null,trialEvents=null;
        try {
            if (typeof this.codec?.decodeInboundDiagnostic === 'function') {
                const r=this.codec.decodeInboundDiagnostic({ieeeAddr: activeIeee, modelId:deviceModelId(activeDevice), data: aps});
                decoded=r.decoded; reason=r.reason; diagnostic=r.diagnostic;trialEvents=r.trialEvents;
            } else if (typeof this.codec?.decodeInbound === 'function') {
                decoded=this.codec.decodeInbound({ieeeAddr: activeIeee, modelId:deviceModelId(activeDevice), data: aps});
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
        if (deviceModelId(activeDevice)==='gfj5esbz') {
            const short=diagnostic ? ` clearBytes=${diagnostic.clear_bytes} headerCandidate=${diagnostic.header_candidate===null?'unknown':hexByte(diagnostic.header_candidate)}` : '';
            const previous=recentTx ? ` lastOperation=${this.lastTx.operation} lastTxId=${this.lastTx.transactionId} ageMs=${now-this.lastTx.at}` : ' lastOperation=none';
            if(diagnostic?.family_candidate)this.logger.info?.('[MFR1001-DIAG] conventional family candidate '+JSON.stringify(diagnostic.family_candidate)+' (not confirmed)');
            this.mfr1001ObserveTelemetry(decoded,diagnostic,activeIeee,sourceNwk,now);
            this.mfr1001ObserveTrial(trialEvents,activeIeee,sourceNwk,now);
            this.logger.debug?.(`[MFR1001-DIAG] RX seq=${responseSequence??extra.zdo_sequence??'unknown'} apsBytes=${aps.length} reason=${reason}${short}${previous} (temporal proximity only)`);
        }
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
            this.autoClockPending={ieeeAddr:this.targetIeee,short:sourceNwk,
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
            clockJob.ieeeAddr===this.targetIeee && clockJob.short===sourceNwk &&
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
            deleteNonSuccess={event:'credential_delete_non_success',ieee_addr:this.targetIeee,
                observed_at:new Date(now).toISOString(),user_id:decoded.userId,
                credential_id:decoded.credentialId,kind:this.lastTx.credentialKind,
                state:decoded.statusByte.toString(16).padStart(2,'0').toUpperCase(),application_confirmed:false};
        }
        const applicationConfirmed=confirmedOperation !== null;
        const meta={
            ieee_addr:this.targetIeee, source_nwk:sourceNwk, cluster_id:CLUSTER, source,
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
        this.logger.debug?.(`[MFR] RX ${source} src=0x${sourceNwk.toString(16).padStart(4,'0')} apsBytes=${aps.length} ${decoded ? `format=${hexByte(decoded.format)} type=${decoded.type===null?'TLV':hexByte(decoded.type)} state=${decoded.statusByte===null?'n/a':hexByte(decoded.statusByte)}` : `decode failed: ${reason}`}`);
        this.publishRx(meta);
        // Unknown alarm values must not trigger alerts, change state or send commands.
        if (decoded?.alert09Code != null &&
            !decoded.events?.some(ev=>ev.event==='security_alert' || ev.event==='tamper_alarm' || ev.lock_source==='alarm09')) {
            this.logger.debug?.(`[MFR] RX09 unclassified code=${hexByte(decoded.alert09Code)} aux=${hexByte(decoded.aux)} at=${meta.received_at}; no alarm classification`);
        }
        // Clock drift is supporting evidence, not confirmation of a clock write.
        if (deviceModelId(activeDevice)!=='gfj5esbz' && decoded?.format === 0x23 && Number.isInteger(decoded.clockLocalSeconds)) {
            const zone=this.clockTimeZone ?? hostClockZone();
            const reference=zoneClock(now,zone);
            const drift=decoded.clockLocalSeconds-reference.local;
            const recentSync=Number.isFinite(this.clockLastSentAt) &&
                now>=this.clockLastSentAt && now-this.clockLastSentAt<=180000;
            this.mqtt?.publish?.('intelbras_mfr/clock_observation', JSON.stringify({
                ieee_addr:this.targetIeee,observed_at:meta.received_at,
                clock_local_epoch:decoded.clockLocalSeconds,
                expected_local_epoch:reference.local,
                time_zone:reference.timeZone,time_zone_source:this.clockTimeZone?'last_clock_sync':'z2m_host_default',timezone_offset_seconds:reference.offset,
                drift_seconds:drift,within_15_seconds:Math.abs(drift)<=15,
                recent_sync_request:recentSync,
            }),{clientOptions:{retain:false}});
        }
        // Passive temporary credential observations are not application confirmations and must not include PINs.
        if (decoded?.temporaryResult) {
            this.logger.info?.(`[MFR] Temporary result type=${decoded.type} status=${decoded.temporaryResult.status} correlated=${!!confirmedOperationId}`);
            this.mqtt?.publish?.('intelbras_mfr/temporary_result',JSON.stringify({
                event:'temporary_pin_result_observed',ieee_addr:this.targetIeee,observed_at:meta.received_at,
                ...decoded.temporaryResult,correlated_to_local_tx:false,
                application_confirmed:false,
            }),{clientOptions:{retain:false}});
        }
        this.publishEnrollmentStatus(decoded, meta.received_at, responseSequence, sourceNwk);
        this.publishHaEvents(decoded, meta.received_at);
        if (deleteNonSuccess) {
            this.mqtt?.publish?.('intelbras_mfr/credential_delete_non_success',
                JSON.stringify(deleteNonSuccess),{clientOptions:{retain:false}});
        }
        if (['temporaryCreate','temporaryDelete','temporaryEdit'].includes(confirmedOperation) &&
            confirmedOperationId && decoded?.temporaryResult) {
            this.publishTemporaryConfirmation({
                event:confirmedOperation==='temporaryCreate'?'temporary_created':(confirmedOperation==='temporaryEdit'?'temporary_edited':'temporary_deleted'),
                ieee_addr:this.targetIeee,observed_at:meta.received_at,application_confirmed:true,
                operation_id:confirmedOperationId,
                reference_id:decoded.temporaryResult.reference_id,
                credential_id:decoded.temporaryResult.credential_id,
            }, temporaryMatch?.creationMode);
        }
        if (confirmedOperation === 'editUserPolicy') {
            // Atomic Registry commit only on CE/00 and byte-for-byte echo.
            this.mqtt?.publish?.('intelbras_mfr/registry_confirmed',JSON.stringify({
                event:'user_policy_updated',ieee_addr:this.targetIeee,
                observed_at:meta.received_at,application_confirmed:true,
                operation_id:confirmedOperationId,user_id:decoded.userId,
                profile:this.lastTx.profile,
            }),{clientOptions:{retain:false}});
        }
        if (decoded?.format === 0x05 && decoded.type === 0xce &&
            this.lastTx?.operation === 'editUserPolicy' &&
            decoded.userId === this.lastTx.userId && !this.lastTx.policyReplySeen &&
            now-this.lastTx.at <= 45000) {
            this.mqtt?.publish?.('intelbras_mfr/user_policy_diagnostic',JSON.stringify({
                event:'policy_response_not_confirmed',user_id:decoded.userId,
                status:decoded.statusByte, echo_matches:decoded.userPolicyEcho===this.lastTx.profileBodyHex,
                observed_at:meta.received_at,
            }),{clientOptions:{retain:false}});
        }
        // Publish profile removal confirmation separately from credential confirmation.
        if (confirmedOperation === 'deleteCredential') {
            this.mqtt?.publish?.('intelbras_mfr/credential_delete_confirmed', JSON.stringify({
                event:'credential_deleted',ieee_addr:this.targetIeee,observed_at:meta.received_at,
                user_id:decoded.userId,credential_id:decoded.credentialId,
                kind:decoded.kind === 3 ? 'bio' : 'pin',application_confirmed:true,
            }),{clientOptions:{retain:false}});
        }
        if (confirmedOperation === 'deleteUser') {
            this.mqtt?.publish?.('intelbras_mfr/user_delete_confirmed', JSON.stringify({
                event:'user_deleted', ieee_addr:this.targetIeee, user_id:decoded.userId,
                observed_at:meta.received_at, application_confirmed:true,
            }),{clientOptions:{retain:false}});
        }
        if (controlResult) {
            this.mqtt?.publish?.('intelbras_mfr/control_result', JSON.stringify({
                ieee_addr:this.targetIeee, observed_at:meta.received_at, ...controlResult,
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
                this.mqtt?.publish?.('intelbras_mfr/registry_confirmed', JSON.stringify({
                    ...ev,ieee_addr:this.targetIeee,observed_at:meta.received_at,application_confirmed:true,
                    ...(confirmedOperationId ? {operation_id:confirmedOperationId} : {}),
                }),{clientOptions:{retain:false}});
            }
        }
    }
}

