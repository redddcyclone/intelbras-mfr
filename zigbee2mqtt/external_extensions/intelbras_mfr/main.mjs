/* Proprietary lock protocol with a selectable transport backend. Explicit operations require one-shot authorization; automatic responses are limited to validated incoming messages. State reports are passive, never optimistic. Transport backends may use private adapter APIs; verify compatibility with the installed zigbee-herdsman version. */
import {createHash, randomInt} from 'node:crypto';
import {AsyncLocalStorage} from 'node:async_hooks';
import {MFR_MODELS, deviceModelId, normalizedIeee, isMfrDevice, CLUSTER, MAX_PAYLOAD, fail, userId, hexByte, TEMPORARY_TX_LIMIT} from './common.mjs';
import {codec, asId, createUserClear, policyBody, validatedClockZone, hostClockZone, zoneClock, MFR7000_AUTH_TRIAL_SECONDS} from './codec.mjs';
import {resolveTransport} from './transport.mjs';
import {ConfirmationOutbox, AccessOutbox, RECOVERY_FILE, ACCESS_FILE, RECOVERY_FIELDS, recoveryFresh, accessFresh, AuthorizationTrialStore, CredentialTrialStore, TemporaryTrialStore, DynamicTrialStore} from './persistence.mjs';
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
        this.mfr7000VolumeInFlight=false;
        this.mfr7000VolumeAttempt=null;
        this.mfr7000RemoteAttempt=null;
        this.mfr7000ClockAttempt=null;
        this.mfr7000AutoClockZone=null;this.mfr7000ClockRequest=null;this.mfr7000LastClockRequestAt=null;
        this.mfr7000AuthorizationAttempt=null;
        this.mfr7000AuthorizationRecords=new Map();
        this.mfr7000AuthorizationStore=new AuthorizationTrialStore();
        this.mfr7000CredentialSession=null;
        this.mfr7000CredentialAttempt=null;
        this.mfr7000TrialCredentials=new Map();
        this.mfr7000CredentialStore=new CredentialTrialStore();
        this.mfr7000TemporaryStore=new TemporaryTrialStore();this.mfr7000TemporaryAttempt=null;
        this.mfr7000DynamicStore=new DynamicTrialStore();this.mfr7000DynamicAttempt=null;
        this.warnedAmbiguous = false;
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
            this.mfr7000VolumeAttempt=null;
            this.mfr7000RemoteAttempt=null;
            this.mfr7000ClockAttempt=null;
        this.mfr7000AutoClockZone=null;this.mfr7000ClockRequest=null;this.mfr7000LastClockRequestAt=null;
            this.mfr7000AuthorizationAttempt=null;
            this.mfr7000AuthorizationRecords.clear();
            this.mfr7000CredentialSession=null;this.mfr7000CredentialAttempt=null;this.mfr7000TrialCredentials.clear();this.mfr7000TemporaryAttempt=null;this.mfr7000DynamicAttempt=null;
            this.clockTimeZone = null;
            this.clockLastSentAt = null;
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
        if (this.selectedLockModelId === 'LC0001') {
            this.armedUntil=0;
            fail('MFR 7000 phase 1 is receive-only');
        }
        return this.selectedLockModelId;
    }

    async start() {
        const {controller, transport} = resolveTransport(this.zigbee, this.logger, {
            isLive: () => this.live,
            acceptsSource: sourceNwk => this.acceptsSource(sourceNwk),
            modelForSource: sourceNwk => this.acceptsSource(sourceNwk) ? this.selectedLockModelId : null,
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
                if (this.selectedLockModelId === 'LC0001') fail('MFR 7000 phase 1 is receive-only');
                this.armLocal(); return {armed: true};
            },
            disarm: async () => { this.armedUntil=0; return {armed:false}; },
            sendBasic: async request => this.sendBasic(request),
            mfr7000VolumeTrial: async request => this.mfr7000VolumeTrial(request),
            mfr7000RemoteTrial: async request => this.mfr7000RemoteTrial(request),
            mfr7000ClockTrial: async request => this.mfr7000ClockTrial(request),
            mfr7000AuthorizationTrial: async request => this.mfr7000AuthorizationTrial(request),
            mfr7000CredentialTrial: async request => this.mfr7000CredentialTrial(request),
            mfr7000TemporaryTrial: async request => this.mfr7000TemporaryTrial(request),
            mfr7000DynamicTrial: async request => this.mfr7000DynamicTrial(request),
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
            this.checkMfr7000CredentialReply();
            this.checkMfr7000TemporaryReply();
            this.checkMfr7000DynamicReply();
            void this.pumpMfr7000ClockRequest();
        }, RECOVERY_POLL_MS);

        this.logger.info?.(`[MFR] ${this.transport.name} lock transport ready`);
        if (this.basicMqttGuardReady()) this.logger.info?.('[MFR] Native Z2M controls available (MQTT packet guard active; opt-in required)');
    }

    async stop() {
        this.live = false;
        this.mfr7000VolumeAttempt=null;
        this.mfr7000RemoteAttempt=null;
        this.mfr7000ClockAttempt=null;
        this.mfr7000AutoClockZone=null;this.mfr7000ClockRequest=null;this.mfr7000LastClockRequestAt=null;
        this.mfr7000AuthorizationAttempt=null;
        this.mfr7000AuthorizationRecords.clear();
        this.mfr7000CredentialSession=null;this.mfr7000CredentialAttempt=null;this.mfr7000TrialCredentials.clear();this.mfr7000TemporaryAttempt=null;this.mfr7000DynamicAttempt=null;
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
        if (!base || !ieee || model==='LC0001' || !this.mqtt?.isConnected?.()) return;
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
        // Experimental passive events have no HA Registry/recovery consumer yet.
        if (this.selectedLockModelId !== 'LC0001') this.accessOutbox.add(event,this.selectedLockModelId,this.confirmationBase());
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
        if (model==='LC0001') return;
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

    // Experimental fixed-operation probe: no retries, no fallback, no generic TX.
    mfr7000TrialTarget(ieeeAddr,networkAddress) {
        if(!this.live || this.targetIeee!==normalizedIeee(ieeeAddr) || this.selectedLockModelId!=='LC0001' ||
            this.transport?.name!=='Ember (experimental)' || !this.acceptsSource(networkAddress) ||
            this.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr7000_volume_trial!==true ||
            !this.basicMqttGuardReady() || this.basicMqttContext.getStore()?.blocked)
            fail('MFR 7000 volume trial requires enabled option, active Ember target and fresh MQTT request');
    }

    mfr7000TrialReport(job,event,extra={}) {
        const payload={ieee_addr:job.ieeeAddr,model_id:'LC0001',observed_at:new Date().toISOString(),
            transaction_id:job.transactionId,mode:job.mode,requested_volume:job.volume,event,
            application_confirmed:false,...extra};
        this.logger.info?.('[MFR7000-VOLUME] '+JSON.stringify({mode:job.mode,volume:job.volume,event,...extra}));
        this.mqtt?.publish?.('intelbras_mfr/mfr7000_volume_trial',JSON.stringify(payload),{clientOptions:{retain:false}});
    }

    async mfr7000VolumeTrial({ieeeAddr,networkAddress,volume,mode}={}) {
        this.mfr7000TrialTarget(ieeeAddr,networkAddress);
        if (!Number.isInteger(volume)||volume<0||volume>3||mode!=='plaintext')
            fail('MFR 7000 trial requires plaintext and integer volume 0..3');
        if(this.mfr7000TrialBusy())
            fail('MFR 7000 trial: wait 45 seconds between individual probes');
        const deadline=Date.now()+15000;
        this.mfr7000VolumeInFlight=true;
        try {
            return await this.transport.execute(async()=>{
                this.mfr7000TrialTarget(ieeeAddr,networkAddress);
                if(Date.now()>=deadline)fail('MFR 7000 trial authorization expired while queued');
                const job={ieeeAddr,networkAddress,volume,mode,at:Date.now(),transactionId:this.transport.nextTransactionId()};
                this.mfr7000VolumeAttempt=job;
                this.mfr7000TrialReport(job,'submitting');
                let receipt;
                try {
                    receipt=await this.transport.sendMfr7000Volume({destination:networkAddress,
                        transactionId:job.transactionId,ieeeAddr,volume,mode});
                } catch(error) {
                    this.mfr7000TrialReport(job,'submit_error',{detail:'outcome uncertain; no retry'});
                    throw error;
                }
                this.mfr7000TrialReport(job,receipt.accepted?'transport_accepted':'transport_rejected',{detail:receipt.detail});
                if(!receipt.accepted)fail('MFR 7000 local transport rejected');
                return {transportAccepted:true,applicationConfirmed:false};
            });
        } finally {this.mfr7000VolumeInFlight=false;}
    }

    // A single shared guard for both trial kinds. Never queue a second action.
    mfr7000TrialBusy() {
        const now=Date.now();
        return this.mfr7000VolumeInFlight || !!this.mfr7000CredentialSession ||
            !!(this.mfr7000ClockRequest&&now>=this.mfr7000ClockRequest.at&&now-this.mfr7000ClockRequest.at<15000) ||
            [this.mfr7000VolumeAttempt,this.mfr7000RemoteAttempt,this.mfr7000ClockAttempt,this.mfr7000AuthorizationAttempt,this.mfr7000CredentialAttempt,this.mfr7000TemporaryAttempt,this.mfr7000DynamicAttempt]
            .some(job=>job && (now<job.at || now-job.at<(job.automatic?5000:45000)));
    }

    mfr7000RemoteTarget(ieeeAddr,networkAddress) {
        if(!this.live || this.targetIeee!==normalizedIeee(ieeeAddr) || this.selectedLockModelId!=='LC0001' ||
            this.transport?.name!=='Ember (experimental)' || !this.acceptsSource(networkAddress) ||
            this.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr7000_remote_trial!==true ||
            !this.basicMqttGuardReady() || this.basicMqttContext.getStore()?.blocked!==false)
            fail('MFR 7000 remote trial requires enabled option, active Ember target and fresh non-retained MQTT publish');
    }

    mfr7000RemoteReport(job,event,extra={}) {
        const payload={ieee_addr:job.ieeeAddr,model_id:'LC0001',observed_at:new Date().toISOString(),
            transaction_id:job.transactionId,requested_state:job.value===1?'unlocked':'locked',
            event,application_confirmed:false,...extra};
        this.logger.info?.('[MFR7000-REMOTE] '+JSON.stringify(payload));
        this.mqtt?.publish?.('intelbras_mfr/mfr7000_remote_trial',JSON.stringify(payload),{clientOptions:{retain:false}});
    }

    async mfr7000RemoteTrial({ieeeAddr,networkAddress,value}={}) {
        this.mfr7000RemoteTarget(ieeeAddr,networkAddress);
        if(![0,1].includes(value))fail('MFR 7000 remote trial: invalid action');
        if(this.mfr7000TrialBusy())fail('MFR 7000 trial: wait 45 seconds between individual probes');
        const deadline=Date.now()+15000;
        this.mfr7000VolumeInFlight=true; // shared gate for experimental writes
        try {
            return await this.transport.execute(async()=>{
                this.mfr7000RemoteTarget(ieeeAddr,networkAddress);
                if(Date.now()>=deadline)fail('MFR 7000 trial authorization expired while queued');
                const job={ieeeAddr,networkAddress,value,at:Date.now(),transactionId:this.transport.nextTransactionId()};
                this.mfr7000RemoteAttempt=job;
                this.mfr7000RemoteReport(job,'submitting');
                let receipt;
                try {
                    receipt=await this.transport.sendMfr7000RemoteTrial({destination:networkAddress,
                        transactionId:job.transactionId,ieeeAddr,value});
                } catch(error) {
                    this.mfr7000RemoteReport(job,'submit_error',{detail:'outcome uncertain; no retry'});
                    throw error;
                }
                this.mfr7000RemoteReport(job,receipt.accepted?'transport_accepted':'transport_rejected',{detail:receipt.detail});
                if(!receipt.accepted)fail('MFR 7000 local transport rejected');
                return {transportAccepted:true,applicationConfirmed:false};
            });
        } finally {this.mfr7000VolumeInFlight=false;}
    }

    mfr7000ClockTarget(ieeeAddr,networkAddress) {
        if(!this.live || this.targetIeee!==normalizedIeee(ieeeAddr) || this.selectedLockModelId!=='LC0001' ||
            this.transport?.name!=='Ember (experimental)' || !this.acceptsSource(networkAddress) ||
            this.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr7000_clock_trial!==true ||
            !this.basicMqttGuardReady() || this.basicMqttContext.getStore()?.blocked!==false)
            fail('MFR 7000 clock trial requires enabled option, active Ember target and fresh non-retained MQTT publish');
    }

    mfr7000ClockReport(job,event,extra={}) {
        const payload={ieee_addr:job.ieeeAddr,model_id:'LC0001',observed_at:new Date().toISOString(),
            transaction_id:job.transactionId,time_zone:job.timeZone,event,application_confirmed:false,...(job.automatic?{automatic:true}:{}),...extra};
        this.logger.info?.('[MFR7000-CLOCK] '+JSON.stringify(payload));
        this.mqtt?.publish?.('intelbras_mfr/mfr7000_clock_trial',JSON.stringify(payload),{clientOptions:{retain:false}});
    }

    async mfr7000ClockTrial({ieeeAddr,networkAddress,timeZone}={}) {
        this.mfr7000ClockTarget(ieeeAddr,networkAddress);
        const zone=validatedClockZone(timeZone);
        if(this.mfr7000TrialBusy())fail('MFR 7000 trial: wait 45 seconds between individual probes');
        const deadline=Date.now()+15000;
        this.mfr7000VolumeInFlight=true;
        try {
            return await this.transport.execute(async()=>{
                this.mfr7000ClockTarget(ieeeAddr,networkAddress);
                if(Date.now()>=deadline)fail('MFR 7000 trial authorization expired while queued');
                const job={ieeeAddr,networkAddress,timeZone:zone,at:Date.now(),transactionId:this.transport.nextTransactionId()};
                this.mfr7000ClockAttempt=job;
                this.mfr7000ClockReport(job,'submitting');
                let receipt;
                try {
                    receipt=await this.transport.sendMfr7000ClockTrial({destination:networkAddress,
                        transactionId:job.transactionId,ieeeAddr,timeZone:zone});
                } catch(error) {
                    this.mfr7000ClockReport(job,'submit_error',{detail:'outcome uncertain; no retry'});
                    throw error;
                }
                this.mfr7000ClockReport(job,receipt.accepted?'transport_accepted':'transport_rejected',{detail:receipt.detail});
                if(!receipt.accepted)fail('MFR 7000 local transport rejected');
                this.mfr7000AutoClockZone=zone;
                return {transportAccepted:true,applicationConfirmed:false};
            });
        } finally {this.mfr7000VolumeInFlight=false;}
    }

    mfr7000ClockRequestEnabled(ieeeAddr,networkAddress) {
        return this.live&&this.targetIeee===ieeeAddr&&this.selectedLockModelId==='LC0001'&&
            this.transport?.name==='Ember (experimental)'&&this.acceptsSource(networkAddress)&&
            this.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr7000_auto_clock_trial===true;
    }

    observeMfr7000ClockRequest(sourceNwk) {
        const ieeeAddr=this.targetIeee,now=Date.now();
        if(!this.mfr7000ClockRequestEnabled(ieeeAddr,sourceNwk))return;
        const request={ieeeAddr,networkAddress:sourceNwk,timeZone:this.mfr7000AutoClockZone,at:now,automatic:true,transactionId:null};
        this.mfr7000ClockReport(request,'clock_request_observed');
        if(!request.timeZone){
            this.mfr7000ClockReport(request,'clock_request_skipped',{detail:'manual time zone initialization required in this process'});
            return;
        }
        if(this.mfr7000LastClockRequestAt!==null&&
            (now<this.mfr7000LastClockRequestAt||now-this.mfr7000LastClockRequestAt<15000)){
            this.mfr7000ClockReport(request,'clock_request_coalesced');
            return;
        }
        this.mfr7000LastClockRequestAt=now;
        this.mfr7000ClockRequest=request;
        void this.pumpMfr7000ClockRequest();
    }

    async pumpMfr7000ClockRequest() {
        const job=this.mfr7000ClockRequest,now=Date.now();
        if(!job)return;
        if(!this.mfr7000ClockRequestEnabled(job.ieeeAddr,job.networkAddress)||now<job.at||now-job.at>=15000){
            if(this.mfr7000ClockRequest===job)this.mfr7000ClockRequest=null;
            this.mfr7000ClockReport(job,'clock_request_skipped',{detail:'disabled, target changed, or expired while busy'});
            return;
        }
        // Never interrupt an active enrollment or a just-submitted operation.
        if(this.mfr7000VolumeInFlight||this.mfr7000CredentialSession||
            [this.mfr7000VolumeAttempt,this.mfr7000RemoteAttempt,this.mfr7000AuthorizationAttempt,this.mfr7000ClockAttempt,this.mfr7000CredentialAttempt,this.mfr7000TemporaryAttempt,this.mfr7000DynamicAttempt]
            .some(v=>v&&(now<v.at||now-v.at<10000)))return;
        this.mfr7000VolumeInFlight=true;
        try{
            await this.transport.execute(async()=>{
                if(this.mfr7000ClockRequest!==job||!this.mfr7000ClockRequestEnabled(job.ieeeAddr,job.networkAddress)||
                    Date.now()-job.at>=15000||Date.now()<job.at||this.mfr7000CredentialSession)return;
                this.mfr7000ClockRequest=null;
                job.at=Date.now();job.transactionId=this.transport.nextTransactionId();
                this.mfr7000ClockAttempt=job;
                this.mfr7000ClockReport(job,'automatic_clock_submitting');
                const receipt=await this.transport.sendMfr7000ClockTrial({destination:job.networkAddress,
                    transactionId:job.transactionId,ieeeAddr:job.ieeeAddr,timeZone:job.timeZone});
                this.mfr7000ClockReport(job,receipt.accepted?'transport_accepted':'transport_rejected',{detail:receipt.detail});
            });
        }catch(_){
            this.mfr7000ClockReport(job,'submit_error',{detail:'outcome uncertain; no automatic retry'});
        }finally{
            if(this.mfr7000ClockRequest===job)this.mfr7000ClockRequest=null;
            this.mfr7000VolumeInFlight=false;
        }
    }

    mfr7000AuthorizationTarget(ieeeAddr,networkAddress,persistent=false) {
        if(!this.live || this.targetIeee!==normalizedIeee(ieeeAddr) || this.selectedLockModelId!=='LC0001' ||
            this.transport?.name!=='Ember (experimental)' || !this.acceptsSource(networkAddress) ||
            this.zigbee?.resolveEntity?.(ieeeAddr)?.options?.[persistent?'mfr7000_persistence_trial':'mfr7000_authorization_trial']!==true ||
            !this.basicMqttGuardReady() || this.basicMqttContext.getStore()?.blocked!==false)
            fail('MFR 7000 authorization trial requires enabled option, active Ember target and fresh non-retained MQTT publish');
    }

    mfr7000AuthorizationReport(job,event,extra={}) {
        // Deliberately do not serialize the record or code.
        const payload={ieee_addr:job.ieeeAddr,model_id:'LC0001',observed_at:new Date().toISOString(),
            transaction_id:job.transactionId,slot:job.slot,action:job.action,expires_at:job.end,
            event,application_confirmed:false,...extra};
        this.logger.info?.('[MFR7000-AUTH] '+JSON.stringify(payload));
        this.mqtt?.publish?.('intelbras_mfr/mfr7000_authorization_trial',JSON.stringify(payload),{clientOptions:{retain:false}});
    }

    async mfr7000AuthorizationTrial({ieeeAddr,networkAddress,action}={}) {
        if(typeof action!=='string'||!(/^(REGISTER|LOCK|UNLOCK)_[ABP]$/.test(action)||action==='RENEW_P'))
            fail('invalid authorization trial action');
        const [verb,slot]=action.split('_'), persistent=slot==='P', register=verb==='REGISTER'||verb==='RENEW';
        this.mfr7000AuthorizationTarget(ieeeAddr,networkAddress,persistent);
        if(this.mfr7000TrialBusy())fail('MFR 7000 trial: wait 45 seconds between individual probes');
        const deadline=Date.now()+15000;
        this.mfr7000VolumeInFlight=true;
        try {
            return await this.transport.execute(async()=>{
                this.mfr7000AuthorizationTarget(ieeeAddr,networkAddress,persistent);
                if(Date.now()>=deadline)fail('MFR 7000 trial authorization expired while queued');
                const now=Math.floor(Date.now()/1000);
                let record=this.mfr7000AuthorizationRecords.get(slot);
                const stored=this.mfr7000AuthorizationStore.read();
                if(persistent) {
                    if(stored && stored.ieeeAddr!==ieeeAddr)fail('authorization trial storage belongs to another lock');
                    if(stored?.status==='pending')fail('previous registration outcome uncertain; owner review required');
                    if(verb==='REGISTER') {
                        if(stored && stored.end>now)fail('existing authorization trial record; renew instead');
                        record={code:String(randomInt(10000000,100000000)),start:now,end:now+MFR7000_AUTH_TRIAL_SECONDS};
                    } else {
                        if(!stored||stored.status!=='confirmed'||stored.start>now||stored.end<=now)
                            fail('no unexpired confirmed persistent authorization');
                        record={code:stored.code,start:stored.start,end:stored.end};
                        if(verb==='RENEW') {
                            if(now<=stored.start)fail('renewal requires later clock time');
                            record.start=now;record.end=now+MFR7000_AUTH_TRIAL_SECONDS;
                        }
                    }
                    record.replyOk=!register;record.deliveryOk=!register;
                    if(register) {
                        this.mfr7000AuthorizationStore.write({version:1,model:'LC0001',ieeeAddr,
                            code:record.code,start:record.start,end:record.end,status:'pending'});
                    }
                    this.mfr7000AuthorizationRecords.set(slot,record);
                } else if(stored) {
                    fail('A/B trial disabled once persistent authorization storage exists');
                } else if(register) {
                    if(record)fail('authorization trial slot already attempted; no replacement or retry in this session');
                    const a=this.mfr7000AuthorizationRecords.get('A');
                    if(slot==='B'&&(!a?.replyOk||!a?.deliveryOk||a.end<=now))
                        fail('register and validate A before registering B');
                    let code;
                    do {code=String(randomInt(10000000,100000000));}
                    while([...this.mfr7000AuthorizationRecords.values()].some(r=>r.code===code));
                    record={code,start:now,end:now+MFR7000_AUTH_TRIAL_SECONDS,replyOk:false,deliveryOk:false};
                    this.mfr7000AuthorizationRecords.set(slot,record);
                } else if(!record?.replyOk||!record?.deliveryOk||record.end<=now||record.start>now) {
                    fail('authorization trial requires an unexpired locally registered slot with observed registration reply and delivery');
                }
                const value=register?null:verb==='UNLOCK'?1:0;
                const job={ieeeAddr,networkAddress,slot,action,value,end:record.end,at:Date.now(),persistent,accepted:false,
                    transactionId:this.transport.nextTransactionId()};
                this.mfr7000AuthorizationAttempt=job;
                this.mfr7000AuthorizationReport(job,'submitting');
                let receipt;
                try {
                    receipt=await this.transport.sendMfr7000AuthorizationTrial({destination:networkAddress,
                        transactionId:job.transactionId,ieeeAddr,record,value});
                } catch {
                    this.mfr7000AuthorizationReport(job,'submit_error',{detail:'outcome uncertain; no retry'});
                    fail('authorization trial submission failed; inspect sanitized observations');
                }
                this.mfr7000AuthorizationReport(job,receipt.accepted?'transport_accepted':'transport_rejected',{detail:receipt.detail});
                if(!receipt.accepted)fail('MFR 7000 local transport rejected');
                job.accepted=true;
                this.finishPersistentAuthorization(job);
                return {transportAccepted:true,applicationConfirmed:false};
            });
        } finally {this.mfr7000VolumeInFlight=false;}
    }

    finishPersistentAuthorization(job) {
        if(!job.persistent||job.value!==null||!job.accepted||job.storageDone||
            this.mfr7000AuthorizationAttempt!==job||this.targetIeee!==job.ieeeAddr||
            Date.now()<job.at||Date.now()-job.at>=45000)return;
        const record=this.mfr7000AuthorizationRecords.get('P');
        if(!record?.deliveryOk||!record?.replyOk)return;
        job.storageDone=true;
        try {
            const stored=this.mfr7000AuthorizationStore.read();
            if(stored?.status!=='pending'||stored.ieeeAddr!==job.ieeeAddr||
                stored.code!==record.code||stored.start!==record.start||stored.end!==record.end)
                fail('authorization trial storage mismatch');
            this.mfr7000AuthorizationStore.write({...stored,status:'confirmed'});
            this.mfr7000AuthorizationReport(job,'persistent_registration_saved');
        } catch(_) {
            this.mfr7000AuthorizationReport(job,'persistent_storage_error',{detail:'registration outcome requires owner review'});
        }
    }

    mfr7000CredentialTarget(ieeeAddr,networkAddress) {
        if(!this.live||this.targetIeee!==normalizedIeee(ieeeAddr)||this.selectedLockModelId!=='LC0001'||
            this.transport?.name!=='Ember (experimental)'||!this.acceptsSource(networkAddress)||
            this.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr7000_credential_trial!==true||
            !this.basicMqttGuardReady()||this.basicMqttContext.getStore()?.blocked!==false)
            fail('MFR 7000 credential trial requires enabled option, active Ember target and fresh non-retained MQTT publish');
    }
    mfr7000CredentialReport(job,event,extra={}) {
        const payload={model_id:'LC0001',ieee_addr:job.ieeeAddr,observed_at:new Date().toISOString(),
            transaction_id:job.transactionId,action:job.action,kind:job.kind,group_ref:job.group,
            event,application_confirmed:false,...extra};
        this.logger.info?.('[MFR7000-CREDENTIAL] '+JSON.stringify(payload));
        this.mqtt?.publish?.('intelbras_mfr/mfr7000_credential_trial',JSON.stringify(payload),{clientOptions:{retain:false}});
    }
    async mfr7000CredentialTrial({ieeeAddr,networkAddress,action,kind,group,slot,confirm}={}) {
        this.mfr7000CredentialTarget(ieeeAddr,networkAddress);
        const adoption=action==='ADOPT_TEST',reset=action==='RESET_SESSION',hasSlot=action==='DELETE'||adoption;
        if(!['START','CLOSE','DELETE','ADOPT_TEST','RESET_SESSION'].includes(action)||![1,2,3].includes(kind)||
            !Number.isInteger(group)||group<1||group>=999||
            (hasSlot?(!Number.isInteger(slot)||slot<1||slot>=999):slot!==undefined)||
            (adoption?confirm!=='OWNER_VERIFIED_TEST_CREDENTIAL':reset?confirm!=='OWNER_VERIFIED_IDLE':confirm!==undefined))
            fail('invalid credential trial request');
        const key=JSON.stringify([group,kind,slot]);
        const row={ieeeAddr,group,kind,slot};
        const prior=this.mfr7000CredentialAttempt;
        if(this.mfr7000VolumeInFlight)fail('another trial is in flight');
        // A terminal lock event is sufficient evidence to release a local session.
        // The former mandatory CLOSE is now an idempotent local acknowledgement.
        if(action==='CLOSE'&&!this.mfr7000CredentialSession&&prior?.terminalObserved&&
            prior.ieeeAddr===ieeeAddr&&prior.networkAddress===networkAddress&&prior.kind===kind&&prior.group===group){
            this.mfr7000CredentialReport(prior,'already_terminal_no_tx');
            return {transportAccepted:true,applicationConfirmed:false};
        }
        if(reset){
            const session=this.mfr7000CredentialSession;
            if(!session||session.ieeeAddr!==ieeeAddr||session.networkAddress!==networkAddress||
                session.group!==group||session.kind!==kind||!prior||Date.now()-prior.at<45000)
                fail('reset requires matching stalled session and 45 seconds elapsed');
            this.mfr7000CredentialSession=null;
            this.mfr7000CredentialReport(prior,'owner_reviewed_session_reset_no_tx');
            return {transportAccepted:true,applicationConfirmed:false};
        }
        const rows=this.mfr7000CredentialStore.read();
        this.mfr7000TrialCredentials=new Map(rows.filter(r=>r.ieeeAddr===ieeeAddr).map(r=>[JSON.stringify([r.group,r.kind,r.slot]),true]));
        if(adoption){
            if(this.mfr7000CredentialSession||this.mfr7000TrialBusy())fail('wait for idle trial before adopting test credential');
            // Explicit owner review of a known disposable test credential. No radio TX.
            this.mfr7000CredentialStore.update(row,true);
            this.mfr7000TrialCredentials.set(key,true);
            this.mfr7000CredentialReport({ieeeAddr,kind,group,action,transactionId:null},'owner_adopted_test_credential',{slot_ref:slot});
            return {transportAccepted:true,applicationConfirmed:false};
        }
        const check=()=>{
            const session=this.mfr7000CredentialSession;
            if(action==='CLOSE'){
                if(!session||session.group!==group||session.kind!==kind||session.ieeeAddr!==ieeeAddr||
                    session.networkAddress!==networkAddress||session.closeSent)
                    fail('close requires matching active enrollment');
            } else {
                if(session)fail('close the previous enrollment first');
                if(this.mfr7000TrialBusy()&&!this.mfr7000VolumeInFlight) {
                    // The queue's own mutex is excluded by the caller below.
                    fail('MFR 7000 trial: wait 45 seconds between individual probes');
                }
                if(action==='DELETE'&&!this.mfr7000TrialCredentials.has(key))
                    fail('delete restricted to an observed or explicitly owner-adopted test credential');
            }
        };
        if(this.mfr7000VolumeInFlight)fail('another trial is in flight');
        check();
        const deadline=Date.now()+15000;
        this.mfr7000VolumeInFlight=true;
        try{
            return await this.transport.execute(async()=>{
                this.mfr7000CredentialTarget(ieeeAddr,networkAddress);
                if(Date.now()>=deadline)fail('credential trial expired while queued');
                const existing=this.mfr7000CredentialSession;
                if(action==='CLOSE'&&(!existing||existing.group!==group||existing.kind!==kind||
                    existing.ieeeAddr!==ieeeAddr||existing.networkAddress!==networkAddress||existing.closeSent))
                    fail('enrollment changed while queued');
                if(action==='DELETE'&&!this.mfr7000CredentialStore.read().some(r=>r.ieeeAddr===ieeeAddr&&r.group===group&&r.kind===kind&&r.slot===slot))
                    fail('test credential no longer available');
                const job={ieeeAddr,networkAddress,action,kind,group,slot,at:Date.now(),transactionId:this.transport.nextTransactionId()};
                this.mfr7000CredentialAttempt=job;
                if(action==='START')this.mfr7000CredentialSession={ieeeAddr,networkAddress,group,kind,slot:null,terminal:false,closeSent:false,at:job.at};
                if(action==='CLOSE')existing.closeSent=true;
                this.mfr7000CredentialReport(job,'submitting');
                let receipt;
                try {receipt=await this.transport.sendMfr7000CredentialTrial({destination:networkAddress,
                    transactionId:job.transactionId,ieeeAddr,action,kind,group,slot});}
                catch(_) {this.mfr7000CredentialReport(job,'submit_error',{detail:'uncertain; stop trial and review physically'});fail('credential trial submission uncertain');}
                this.mfr7000CredentialReport(job,receipt.accepted?'transport_accepted':'transport_rejected',{detail:receipt.detail});
                if(!receipt.accepted)fail('credential trial rejected; stop and review physically');
                return {transportAccepted:true,applicationConfirmed:false};
            });
        } finally {this.mfr7000VolumeInFlight=false;}
    }
    checkMfr7000CredentialReply() {
        const job=this.mfr7000CredentialAttempt,now=Date.now();
        if(!this.live||!job||job.ieeeAddr!==this.targetIeee||!this.acceptsSource(job.networkAddress)||
            job.replySeen||job.replyTimeoutReported||now<job.at||now-job.at<10000)return;
        job.replyTimeoutReported=true;
        this.mfr7000CredentialReport(job,'application_reply_timeout',{detail:'outcome unknown; verify physically before retry; no automatic retransmission'});
    }

    observeMfr7000CredentialTrial(decoded,sourceNwk) {
        const job=this.mfr7000CredentialAttempt,session=this.mfr7000CredentialSession,now=Date.now();
        if(!job||job.ieeeAddr!==this.targetIeee||job.networkAddress!==sourceNwk||now<job.at||now-job.at>=120000)return;
        for(const ev of decoded.events) {
            if(ev.kind!==job.kind||ev.group_ref!==job.group)continue;
            if(ev.event==='enrollment_observation'&&session&&session.group===ev.group_ref&&session.kind===ev.kind){
                if((job.action==='START'&&[0,0xfc,0xfd,0xff].includes(ev.stage))||
                    (job.action==='CLOSE'&&[0xfd,0xfe,0xff].includes(ev.stage)))job.replySeen=true;
                this.mfr7000CredentialReport(job,'enrollment_observed',{stage:ev.stage,slot_ref:ev.slot_ref,progress:ev.progress,detail:ev.detail});
                if(ev.stage===0&&ev.detail===0&&!session.terminal&&ev.slot_ref>=1&&ev.slot_ref<999)
                    session.slot=ev.slot_ref;
                if(ev.stage===0xff&&!session.terminal&&session.slot===ev.slot_ref&&ev.detail===0&&!session.closeSent){
                    const key=JSON.stringify([session.group,session.kind,session.slot]);
                    try{
                        this.mfr7000CredentialStore.update({ieeeAddr:session.ieeeAddr,group:session.group,kind:session.kind,slot:session.slot},true);
                        this.mfr7000TrialCredentials.set(key,true);
                        this.mfr7000CredentialReport(job,'test_credential_observed',{slot_ref:session.slot});
                    }catch(_){
                        this.mfr7000CredentialReport(job,'test_credential_storage_error',{slot_ref:session.slot,detail:'owner cleanup required'});
                    }
                }
                if(ev.stage===0xfd||(ev.stage===0xff&&ev.detail===0&&session.slot===ev.slot_ref)||
                    (ev.stage===0xfe&&session.closeSent&&ev.slot_ref===999&&ev.progress===0&&ev.detail===1)){
                    job.terminalObserved=true;
                    this.mfr7000CredentialSession=null;
                    this.mfr7000CredentialReport(job,'enrollment_terminal',{stage:ev.stage});
                }
            }
            if(ev.event==='deletion_observation'&&job.action==='DELETE'&&ev.slot_ref===job.slot) {
                job.replySeen=true;
                this.mfr7000CredentialReport(job,'deletion_observed',{slot_ref:ev.slot_ref,status:ev.status});
                if(ev.status===255){
                    try{
                        this.mfr7000CredentialStore.update({ieeeAddr:job.ieeeAddr,group:job.group,kind:job.kind,slot:job.slot},false);
                        this.mfr7000TrialCredentials.delete(JSON.stringify([job.group,job.kind,job.slot]));
                    }catch(_){
                        this.mfr7000CredentialReport(job,'test_credential_storage_error',{slot_ref:job.slot,detail:'deletion observed; owner review required before retry'});
                    }
                }
            }
        }
    }

    mfr7000TemporaryTarget(ieeeAddr,networkAddress) {
        if(!this.live||this.targetIeee!==normalizedIeee(ieeeAddr)||this.selectedLockModelId!=='LC0001'||
            this.transport?.name!=='Ember (experimental)'||!this.acceptsSource(networkAddress)||
            this.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr7000_temporary_trial!==true||
            !this.basicMqttGuardReady()||this.basicMqttContext.getStore()?.blocked!==false)
            fail('MFR 7000 temporary trial requires enabled option, active Ember target and fresh non-retained MQTT publish');
    }
    mfr7000TemporaryReport(job,event,extra={}) {
        const payload={model_id:'LC0001',ieee_addr:job.ieeeAddr,observed_at:new Date().toISOString(),transaction_id:job.transactionId,
            action:job.action,reference:job.reference,group_ref:job.group,event,application_confirmed:false,...extra};
        this.logger.info?.('[MFR7000-TEMP] '+JSON.stringify(payload));
        this.mqtt?.publish?.('intelbras_mfr/mfr7000_temporary_trial',JSON.stringify(payload),{clientOptions:{retain:false}});
    }
    async mfr7000TemporaryTrial({ieeeAddr,networkAddress,action,category,reference,group,confirm,startDelay,duration,days,from,to}={}) {
        this.mfr7000TemporaryTarget(ieeeAddr,networkAddress);
        if(!['CREATE','EDIT','DELETE','FORGET_INACTIVE','DELETE_EMPTY_GROUP'].includes(action))fail('invalid temporary trial action');
        if(this.mfr7000TrialBusy())fail('MFR 7000 trial: wait 45 seconds between individual probes');
        const deadline=Date.now()+15000;
        this.mfr7000VolumeInFlight=true;
        try{
            return await this.transport.execute(async()=>{
                this.mfr7000TemporaryTarget(ieeeAddr,networkAddress);
                if(Date.now()>=deadline)fail('temporary trial expired while queued');
                const old=this.mfr7000TemporaryStore.read(),now=Math.floor(Date.now()/1000);
                if(old&&old.ieeeAddr!==ieeeAddr)fail('temporary trial store belongs to another lock');
                let profile=null;
                if(action==='DELETE_EMPTY_GROUP'){
                    if(confirm!=='OWNER_VERIFIED_EMPTY_TEST_GROUP'||!Number.isInteger(group)||group<1||group>=999||
                        this.mfr7000CredentialStore.read().some(r=>r.ieeeAddr===ieeeAddr&&r.group===group))
                        fail('group deletion requires explicitly verified empty test group');
                }else if(action==='CREATE'){
                    if(old||confirm!=='OWNER_VERIFIED_UNUSED_REFERENCE'||![0,32].includes(category)||
                        !Number.isInteger(reference)||reference<1||reference>255||!this.mfr7000AutoClockZone)
                        fail('create requires empty trial store, unused reference confirmation and manual clock initialization');
                    if(category===0){
                        if([startDelay,duration,days,from,to].some(v=>v!==undefined))fail('one-time PIN uses captured fixed validity');
                        profile={ieeeAddr,category,reference,pin:String(randomInt(100000,1000000)),start:now,end:now+86400,
                            days:0,from:0,to:0,slot:0,status:'pending_create'};
                    }else{
                        if(!Number.isInteger(startDelay)||startDelay<60||startDelay>600||
                            !Number.isInteger(duration)||duration<600||duration>86400||
                            !Number.isInteger(days)||days<1||days>127||!Number.isInteger(from)||!Number.isInteger(to)||from<0||to>1439||from>=to)
                            fail('invalid scheduled trial window');
                        profile={ieeeAddr,category,reference,pin:String(randomInt(100000,1000000)),start:now+startDelay,
                            end:now+startDelay+duration,days,from,to,slot:0,status:'pending_create'};
                    }
                }else{
                    if(!old||old.reference!==reference||old.category!==category)fail('matching test record required');
                    if(action==='FORGET_INACTIVE'){
                        if(confirm!=='OWNER_VERIFIED_INACTIVE_TEST_PIN'||((old.category===32||old.status!=='confirmed')&&now<old.end+60))
                            fail('physical inactivity confirmation and permanent inactivity required; use DELETE for a scheduled PIN before expiry');
                        this.mfr7000TemporaryStore.write(null);
                        this.mfr7000TemporaryReport({ieeeAddr,action,reference:category*256+reference,transactionId:null},'owner_verified_inactive_no_tx');
                        return {transportAccepted:true,applicationConfirmed:false};
                    }
                    if(old.status!=='confirmed'&&!(action==='DELETE'&&old.slot>0&&confirm==='OWNER_VERIFIED_TEST_PIN_STILL_ACTIVE'))
                        fail('pending outcome requires owner review; no automatic retry');
                    if(action==='EDIT'){
                        if(category!==32||!this.mfr7000AutoClockZone||old.end<=now||
                            !Number.isInteger(duration)||duration<600||duration>86400||old.start+duration<=now||
                            !Number.isInteger(days)||days<1||days>127||!Number.isInteger(from)||!Number.isInteger(to)||from<0||to>1439||from>=to)
                            fail('invalid scheduled trial edit');
                        profile={...old,end:old.start+duration,days,from,to,status:'pending_edit'};
                    }else{
                        profile={...old,status:'pending_delete'};
                    }
                }
                const job={ieeeAddr,networkAddress,action,group,reference:profile?profile.category*256+profile.reference:undefined,
                    slot:profile?.slot,at:Date.now(),transactionId:this.transport.nextTransactionId(),accepted:false};
                if(profile)this.mfr7000TemporaryStore.write(profile);
                this.mfr7000TemporaryAttempt=job;
                this.mfr7000TemporaryReport(job,'submitting',profile?{start:profile.start,end:profile.end,slot_ref:profile.slot}:{});
                let receipt;
                try{receipt=await this.transport.sendMfr7000TemporaryTrial({destination:networkAddress,
                    transactionId:job.transactionId,ieeeAddr,action,profile,group});}
                catch(_){this.mfr7000TemporaryReport(job,'submit_error',{detail:'outcome unknown; no retry'});fail('temporary trial submission uncertain');}
                job.accepted=receipt.accepted;
                this.mfr7000TemporaryReport(job,receipt.accepted?'transport_accepted':'transport_rejected',{detail:receipt.detail});
                if(!receipt.accepted)fail('temporary trial transport rejected; owner review required');
                this.finishMfr7000TemporaryTrial(job);
                return {transportAccepted:true,applicationConfirmed:false};
            });
        }finally{this.mfr7000VolumeInFlight=false;}
    }
    checkMfr7000TemporaryReply(){
        const job=this.mfr7000TemporaryAttempt,now=Date.now();
        if(!this.live||!job||job.ieeeAddr!==this.targetIeee||!this.acceptsSource(job.networkAddress)||
            job.reply||job.timeoutReported||now<job.at||now-job.at<10000)return;
        job.timeoutReported=true;
        this.mfr7000TemporaryReport(job,'application_reply_timeout',{detail:'outcome unknown; no retry'});
    }
    observeMfr7000TemporaryTrial(decoded,sourceNwk){
        const job=this.mfr7000TemporaryAttempt,now=Date.now();
        if(!job||job.ieeeAddr!==this.targetIeee||job.networkAddress!==sourceNwk||now<job.at||now-job.at>=45000)return;
        for(const ev of decoded.events){
            if(job.action==='DELETE_EMPTY_GROUP'){
                if(ev.event!=='deletion_observation'||ev.kind!==0||ev.group_ref!==job.group||ev.slot_ref!==999)continue;
            }else if(ev.event!=='temporary_pin_observation'||ev.opcode!==({CREATE:0x18,EDIT:0x1a,DELETE:0x19}[job.action])||
                ev.reference!==job.reference||(job.action!=='CREATE'&&ev.slot_ref!==job.slot))continue;
            if(job.reply)continue;
            job.reply={status:ev.status,slot_ref:ev.slot_ref};
            this.mfr7000TemporaryReport(job,'application_reply_observed',job.reply);
            this.finishMfr7000TemporaryTrial(job);
        }
    }
    finishMfr7000TemporaryTrial(job){
        if(job.done||!job.accepted||job.deliveryOk!==true||!job.reply||
            this.mfr7000TemporaryAttempt!==job||this.targetIeee!==job.ieeeAddr)return;
        job.done=true;
        const success=job.action==='DELETE_EMPTY_GROUP'?job.reply.status===255:job.reply.status===1&&job.reply.slot_ref>=1&&job.reply.slot_ref<999;
        if(!success){this.mfr7000TemporaryReport(job,'application_success_not_observed',{status:job.reply.status});return;}
        if(job.action==='DELETE_EMPTY_GROUP'){this.mfr7000TemporaryReport(job,'group_deletion_observed');return;}
        try{
            const row=this.mfr7000TemporaryStore.read();
            if(!row||row.ieeeAddr!==job.ieeeAddr||row.category*256+row.reference!==job.reference||
                row.status!==({CREATE:'pending_create',EDIT:'pending_edit',DELETE:'pending_delete'}[job.action]))fail('temporary trial storage mismatch');
            this.mfr7000TemporaryStore.write(job.action==='DELETE'?null:{...row,slot:job.reply.slot_ref,status:'confirmed'});
            this.mfr7000TemporaryReport(job,job.action==='DELETE'?'test_pin_deleted':'test_pin_saved',{slot_ref:job.reply.slot_ref});
        }catch(_){this.mfr7000TemporaryReport(job,'temporary_storage_error',{detail:'owner review required'});}
    }

    mfr7000DynamicTarget(ieeeAddr,networkAddress) {
        if(!this.live||this.targetIeee!==normalizedIeee(ieeeAddr)||this.selectedLockModelId!=='LC0001'||
            this.transport?.name!=='Ember (experimental)'||!this.acceptsSource(networkAddress)||
            this.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr7000_dynamic_trial!==true||
            !this.basicMqttGuardReady()||this.basicMqttContext.getStore()?.blocked!==false)
            fail('MFR 7000 dynamic trial requires enabled option, active Ember target and fresh non-retained MQTT publish');
    }
    mfr7000DynamicReport(job,event,extra={}){
        const payload={model_id:'LC0001',ieee_addr:job.ieeeAddr,observed_at:new Date().toISOString(),
            transaction_id:job.transactionId,action:job.action,expires_at:job.end,event,application_confirmed:false,...extra};
        this.logger.info?.('[MFR7000-DYNAMIC] '+JSON.stringify(payload));
        this.mqtt?.publish?.('intelbras_mfr/mfr7000_dynamic_trial',JSON.stringify(payload),{clientOptions:{retain:false}});
    }
    async mfr7000DynamicTrial({ieeeAddr,networkAddress,action,confirm}={}){
        this.mfr7000DynamicTarget(ieeeAddr,networkAddress);
        if(!((action==='CREATE'&&confirm==='OWNER_VERIFIED_NO_ACTIVE_DYNAMIC_PIN')||
            (action==='FORGET_EXPIRED'&&confirm==='OWNER_VERIFIED_EXPIRED_TEST_PIN')))
            fail('invalid owner-confirmed dynamic trial action');
        if(this.mfr7000TrialBusy())fail('MFR 7000 trial: wait 45 seconds between independent probes');
        const deadline=Date.now()+15000;
        this.mfr7000VolumeInFlight=true;
        try{
            return await this.transport.execute(async()=>{
                this.mfr7000DynamicTarget(ieeeAddr,networkAddress);
                if(Date.now()>=deadline)fail('dynamic trial expired while queued');
                const old=this.mfr7000DynamicStore.read(),now=Math.floor(Date.now()/1000);
                if(old&&old.ieeeAddr!==ieeeAddr)fail('dynamic trial store belongs to another lock');
                if(action==='FORGET_EXPIRED'){
                    if(!old||now<old.end+60)fail('wait until 60 seconds after requested expiry and verify physical refusal');
                    this.mfr7000DynamicStore.write(null);
                    this.mfr7000DynamicReport({ieeeAddr,action,end:old.end,transactionId:null},'owner_verified_expired_no_tx');
                    return {transportAccepted:true,applicationConfirmed:false};
                }
                if(old||!this.mfr7000AutoClockZone)
                    fail('create requires empty dynamic trial store and manual clock initialization');
                const record={ieeeAddr,pin:String(randomInt(10000000,100000000)),start:now,end:now+300,status:'pending'};
                const job={ieeeAddr,networkAddress,action,end:record.end,at:Date.now(),transactionId:this.transport.nextTransactionId(),accepted:false};
                this.mfr7000DynamicStore.write(record);
                this.mfr7000DynamicAttempt=job;
                this.mfr7000DynamicReport(job,'submitting');
                let receipt;
                try{receipt=await this.transport.sendMfr7000DynamicTrial({destination:networkAddress,transactionId:job.transactionId,ieeeAddr,record});}
                catch(_){this.mfr7000DynamicReport(job,'submit_error',{detail:'outcome unknown; wait for expiry; no retry'});fail('dynamic trial submission uncertain');}
                job.accepted=receipt.accepted;
                this.mfr7000DynamicReport(job,receipt.accepted?'transport_accepted':'transport_rejected',{detail:receipt.detail});
                if(!receipt.accepted)fail('dynamic trial rejected; owner review required');
                this.finishMfr7000DynamicTrial(job);
                return {transportAccepted:true,applicationConfirmed:false};
            });
        }finally{this.mfr7000VolumeInFlight=false;}
    }
    checkMfr7000DynamicReply(){
        const job=this.mfr7000DynamicAttempt,now=Date.now();
        if(!this.live||!job||job.ieeeAddr!==this.targetIeee||!this.acceptsSource(job.networkAddress)||
            job.replySeen||job.timeoutReported||now<job.at||now-job.at<10000)return;
        job.timeoutReported=true;
        this.mfr7000DynamicReport(job,'application_reply_timeout',{detail:'outcome unknown; no retry'});
    }
    observeMfr7000DynamicTrial(decoded,sourceNwk){
        const job=this.mfr7000DynamicAttempt,now=Date.now();
        if(!job||job.ieeeAddr!==this.targetIeee||job.networkAddress!==sourceNwk||now<job.at||now-job.at>=45000)return;
        for(const ev of decoded.events){
            if(ev.event!=='dynamic_pin_observation'||ev.status!==0||job.replySeen)continue;
            job.replySeen=true;
            this.mfr7000DynamicReport(job,'application_reply_observed',{status:0});
            this.finishMfr7000DynamicTrial(job);
        }
    }
    finishMfr7000DynamicTrial(job){
        if(job.done||!job.accepted||job.deliveryOk!==true||!job.replySeen||
            this.mfr7000DynamicAttempt!==job||this.targetIeee!==job.ieeeAddr)return;
        job.done=true;
        try{
            const row=this.mfr7000DynamicStore.read();
            if(!row||row.ieeeAddr!==job.ieeeAddr||row.end!==job.end||row.status!=='pending')
                fail('dynamic trial storage mismatch');
            this.mfr7000DynamicStore.write({...row,status:'confirmed'});
            this.mfr7000DynamicReport(job,'dynamic_pin_saved');
        }catch(_){this.mfr7000DynamicReport(job,'dynamic_storage_error',{detail:'owner review required'});}
    }

    basicControlsEnabled(ieeeAddr) {
        return this.selectedLockModelId !== 'LC0001' && !!ieeeAddr && this.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr_basic_controls === true;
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
            const receipt = await this.transport.sendFrame({destination:currentShort, sourceEndpoint:0, transactionId, data});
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
                       (['inside','fingerprint','pin','temporary_pin','administrator_pin','remote'].includes(evt.method) ||
                        (this.selectedLockModelId==='LC0001' && evt.method==='rfid'))) {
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
            if ((this.selectedLockModelId === 'LC0001' || device.options?.mfr_basic_controls === true) && payload.mfr_lock_state != null) {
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
        const trial=this.mfr7000VolumeAttempt;
        if(sourceEndpoint===0 && trial?.transactionId===transactionId && this.targetIeee===trial.ieeeAddr &&
            this.selectedLockModelId==='LC0001' && this.acceptsSource(trial.networkAddress)) {
            this.mfr7000TrialReport(trial,'delivery_callback',{outcome,detail,aps_ack_requested:true});
            return;
        }
        const remote=this.mfr7000RemoteAttempt;
        if(sourceEndpoint===0 && remote?.transactionId===transactionId && this.targetIeee===remote.ieeeAddr &&
            this.selectedLockModelId==='LC0001' && this.acceptsSource(remote.networkAddress)) {
            this.mfr7000RemoteReport(remote,'delivery_callback',{outcome,detail,aps_ack_requested:true});
            return;
        }
        const clock=this.mfr7000ClockAttempt;
        if(sourceEndpoint===0 && clock?.transactionId===transactionId && this.targetIeee===clock.ieeeAddr &&
            this.selectedLockModelId==='LC0001' && this.acceptsSource(clock.networkAddress)) {
            this.mfr7000ClockReport(clock,'delivery_callback',{outcome,detail,aps_ack_requested:true});
            return;
        }
        const authorization=this.mfr7000AuthorizationAttempt;
        if(sourceEndpoint===0 && authorization?.transactionId===transactionId && this.targetIeee===authorization.ieeeAddr &&
            this.selectedLockModelId==='LC0001' && this.acceptsSource(authorization.networkAddress)) {
            if(authorization.value===null) {
                const record=this.mfr7000AuthorizationRecords.get(authorization.slot);
                if(record)record.deliveryOk=outcome==='confirmed';
            }
            this.mfr7000AuthorizationReport(authorization,'delivery_callback',{outcome,detail,aps_ack_requested:true});
            this.finishPersistentAuthorization(authorization);
            return;
        }
        const dynamic=this.mfr7000DynamicAttempt;
        if(sourceEndpoint===0&&dynamic?.transactionId===transactionId&&this.targetIeee===dynamic.ieeeAddr&&
            this.selectedLockModelId==='LC0001'&&this.acceptsSource(dynamic.networkAddress)){
            dynamic.deliveryOk=outcome==='confirmed';
            this.mfr7000DynamicReport(dynamic,'delivery_callback',{outcome,detail,aps_ack_requested:true});
            this.finishMfr7000DynamicTrial(dynamic);
            return;
        }
        const temporary=this.mfr7000TemporaryAttempt;
        if(sourceEndpoint===0&&temporary?.transactionId===transactionId&&this.targetIeee===temporary.ieeeAddr&&
            this.selectedLockModelId==='LC0001'&&this.acceptsSource(temporary.networkAddress)){
            temporary.deliveryOk=outcome==='confirmed';
            this.mfr7000TemporaryReport(temporary,'delivery_callback',{outcome,detail,aps_ack_requested:true});
            this.finishMfr7000TemporaryTrial(temporary);
            return;
        }
        const credential=this.mfr7000CredentialAttempt;
        if(sourceEndpoint===0&&credential?.transactionId===transactionId&&this.targetIeee===credential.ieeeAddr&&
            this.selectedLockModelId==='LC0001'&&this.acceptsSource(credential.networkAddress)){
            this.mfr7000CredentialReport(credential,'delivery_callback',{outcome,detail,aps_ack_requested:true});
            return;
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
        if (!this.acceptsSource(sourceNwk)) return;
        const trial=this.selectedLockModelId==='LC0001';
        // Only the verified Ember EP0 route is enabled for this model in phase 1.
        if(trial && (source!=='EMBER_ZDO_RAW' || responseSequence===null))return;
        if (responseSequence === null) {
            this.emitDecodedRx(source, sourceNwk, aps, extra);
            return;
        }
        // IMPORTANT: A repeated RX must be ACKed again. The `seenRx` map is
        // deduplication of HA events ONLY, not of radio confirmations.
        if (!trial) this.scheduleMcaDefaultResponse(sourceNwk, responseSequence);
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
        if (!AUTO_ZCL_DEFAULT_RESPONSE || !this.live || !this.acceptsSource(sourceNwk) || this.selectedLockModelId==='LC0001') return;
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
                if (!dev || dev.networkAddress !== job.sourceNwk || deviceModelId(dev)==='LC0001') throw new Error('device NWK changed or receive-only model');
                const transactionId = this.transport.nextTransactionId();
                job.transactionId = transactionId;
                // Register before sending; delivery confirmation might arrive early.
                this.defaultRspConfirms.set(transactionId, job);
                const receipt = await this.transport.sendFrame({destination:job.sourceNwk, sourceEndpoint:1, transactionId, data, requestAck:true});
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

    // Keep experimental diagnostic observations separate from legacy alarm, clock,
    // administrative and low-battery pipelines. Only physical access/position events
    // use the shared passive publisher. No automatic proprietary radio traffic.
    emitMfr7000Rx(source,sourceNwk,aps) {
        const observedAt=new Date().toISOString();
        const {decoded,reason}=this.codec.decodeInboundDiagnostic({ieeeAddr:this.targetIeee,modelId:'LC0001',data:aps});
        const context={ieee_addr:this.targetIeee,model_id:'LC0001',observed_at:observedAt};
        this.publishRx({...context,received_at:observedAt,source,source_nwk:sourceNwk,cluster_id:CLUSTER,
            aps_bytes:aps.length,plaintext_parsed:!!decoded,cbc_parsed:false,authenticated_decoded:false,
            application_confirmed:false,decode_reason:reason,zdo_sequence:aps[0],
            ...(decoded?{format:hexByte(decoded.format),body_bytes:decoded.bodyLength,
                ...(decoded.type===null?{}:{type:hexByte(decoded.type),aux:hexByte(decoded.aux)}),
                tlv_types:decoded.tlvTypes.map(hexByte),events:decoded.events}:{})});
        this.logger.debug?.('[MFR7000-DIAG] RX seq='+aps[0]+' bytes='+aps.length+' '+(decoded?'format='+hexByte(decoded.format)+' events='+decoded.events.map(e=>e.event).join(','):'rejected '+reason));
        if(!decoded)return;
        this.observeMfr7000CredentialTrial(decoded,sourceNwk);
        this.observeMfr7000TemporaryTrial(decoded,sourceNwk);
        this.observeMfr7000DynamicTrial(decoded,sourceNwk);
        if(decoded.events.some(e=>e.event==='heartbeat'))this.observeMfr7000ClockRequest(sourceNwk);
        for(const event of decoded.events){
            if(event.event==='access'||event.event==='lock_state')continue;
            this.mqtt?.publish?.('intelbras_mfr/mfr7000_observation',JSON.stringify({...context,...event}),{clientOptions:{retain:false}});
        }
        for(const event of decoded.events.filter(e=>e.event==='volume_report')) {
            const job=this.mfr7000VolumeAttempt;
            if(job && job.ieeeAddr===this.targetIeee && job.networkAddress===sourceNwk && Date.now()-job.at<45000) {
                this.mfr7000TrialReport(job,'volume_echo_observed',{reported_volume:event.volume,matches_request:event.volume===job.volume});
            }
            // A report is observed volume, not proof of a causally related physical change.
            this.publishHaEvents({events:[event]},observedAt);
        }
        const remote=this.mfr7000RemoteAttempt;
        if(remote && remote.ieeeAddr===this.targetIeee && remote.networkAddress===sourceNwk &&
            Date.now()>=remote.at && Date.now()-remote.at<45000) {
            for(const event of decoded.events) {
                if(event.event==='remote_reply_observation'&&event.opcode===0x31)
                    this.mfr7000RemoteReport(remote,'remote_reply_observed',{status:event.status,detail_bytes:event.detail_bytes,
                        known_success_shape:event.known_success_shape,known_refusal_shape:event.known_refusal_shape});
                if(event.event==='auxiliary_dp16')
                    this.mfr7000RemoteReport(remote,'remote_result_observed',{value:event.value});
                if(event.event==='lock_state')
                    this.mfr7000RemoteReport(remote,'actuator_state_observed',{lock_state:event.lock_state,
                        source:event.lock_source,matches_request:event.lock_state===(remote.value===1?'unlocked':'locked')});
                if(event.event==='access_candidate'&&event.method==='remote')
                    this.mfr7000RemoteReport(remote,'remote_access_observed');
            }
        }
        const auth=this.mfr7000AuthorizationAttempt;
        if(auth && auth.ieeeAddr===this.targetIeee && auth.networkAddress===sourceNwk &&
            Date.now()>=auth.at && Date.now()-auth.at<45000) {
            for(const event of decoded.events) {
                if(auth.value===null && event.event==='remote_reply_observation'&&event.opcode===0x30) {
                    const record=this.mfr7000AuthorizationRecords.get(auth.slot);
                    // Only the observed 00 00 01 shape is accepted by decoder as opcode 30.
                    if(record)record.replyOk=event.status===0;
                    this.mfr7000AuthorizationReport(auth,'registration_reply_observed',{status:event.status,known_success_shape:event.status===0});
                    this.finishPersistentAuthorization(auth);
                }
                if(auth.value!==null) {
                    if(event.event==='remote_reply_observation'&&event.opcode===0x31)
                        this.mfr7000AuthorizationReport(auth,'remote_reply_observed',{status:event.status,
                            known_success_shape:event.known_success_shape,known_refusal_shape:event.known_refusal_shape});
                    if(event.event==='auxiliary_dp16')this.mfr7000AuthorizationReport(auth,'remote_result_observed',{value:event.value});
                    if(event.event==='lock_state')this.mfr7000AuthorizationReport(auth,'actuator_state_observed',{
                        lock_state:event.lock_state,source:event.lock_source,matches_request:event.lock_state===(auth.value===1?'unlocked':'locked')});
                    if(event.event==='access_candidate'&&event.method==='remote')this.mfr7000AuthorizationReport(auth,'remote_access_observed');
                }
            }
        }
        const clock=this.mfr7000ClockAttempt;
        const now=Date.now();
        if(clock && clock.ieeeAddr===this.targetIeee && clock.networkAddress===sourceNwk &&
            now>=clock.at && now-clock.at<180000 && Number.isInteger(decoded.clockUtcSeconds)) {
            const expected=Math.floor(now/1000);
            this.mfr7000ClockReport(clock,'clock_observation',{clock_utc_epoch:decoded.clockUtcSeconds,
                expected_utc_epoch:expected,drift_seconds:decoded.clockUtcSeconds-expected});
        }
        this.publishHaEvents({events:decoded.events.filter(e=>e.event==='access'||e.event==='lock_state')},observedAt);
    }

    emitDecodedRx(source, sourceNwk, aps, extra = {}, responseSequence = null) {
        const activeIeee = this.targetIeee;
        const activeDevice = activeIeee && this.controller?.getDeviceByIeeeAddr?.(activeIeee);
        if (!isMfrDevice(activeDevice) || deviceModelId(activeDevice) !== this.selectedLockModelId ||
            sourceNwk !== activeDevice.networkAddress) return;
        if (deviceModelId(activeDevice)==='LC0001') {
            if(source==='EMBER_ZDO_RAW')this.emitMfr7000Rx(source,sourceNwk,aps);
            return;
        }
        let decoded=null, reason='codec_missing';
        try {
            if (typeof this.codec?.decodeInboundDiagnostic === 'function') {
                const r=this.codec.decodeInboundDiagnostic({ieeeAddr: activeIeee, modelId:deviceModelId(activeDevice), data: aps});
                decoded=r.decoded; reason=r.reason;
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
        if (decoded?.format === 0x23 && Number.isInteger(decoded.clockLocalSeconds)) {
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
