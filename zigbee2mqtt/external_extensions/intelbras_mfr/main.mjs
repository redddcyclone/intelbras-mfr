/* Proprietary lock protocol with a selectable transport backend. Explicit operations require one-shot authorization; automatic responses are limited to validated incoming messages. State reports are passive, never optimistic. Transport backends may use private adapter APIs; verify compatibility with the installed zigbee-herdsman version. */
import {createHash} from 'node:crypto';
import {AsyncLocalStorage} from 'node:async_hooks';
import {deviceModelId, normalizedIeee, isMfrDevice, fail} from './common.mjs';
import {modelProfile} from './models.mjs';
import {codec} from './codec.mjs';
import {resolveTransport} from './transport.mjs';
import {AccessOutbox, ACCESS_FILE, accessFresh} from './persistence.mjs';
import {MFR3000VOperations} from './operations-mfr3000v.mjs';
import {LC0001Operations} from './operations-lc0001.mjs';
import {TransactionCoordinator} from './transaction-coordinator.mjs';
import {OperationGateway} from './operation-contract.mjs';
const RECOVERY_POLL_MS = 5000;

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
        this.accessOutbox = new AccessOutbox(ACCESS_FILE, logger || console);
        this.accessRecoveryInFlight = new Set();
        this.recoveryTimer = null;
        this.logger = logger || console;
        this.transport = null;
        this.basicMqttContext = new AsyncLocalStorage();
        this.basicMqttClient = null;
        this.codec = null;
        this.live = false;
        this.bridge = null;
        this.seenRx = new Map(); // recent ciphertext identities for ZDO retransmission deduplication
        // Observed RX only. Never infer physical door position from lock actuator state.
        // In-memory snapshot starts unknown after restart; never publish a guessed state.
        this.haReadModel = {lock_state:null, last_access_method:null,
            last_access_ref_be32:null, last_access_credential_id:null};
        this.selectedLockIeee = null;
        this.selectedLockModelId = null;
        const ports={
            isLive: () => this.live,
            targetIeee: () => this.targetIeee,
            modelId: () => this.selectedLockModelId,
            transport: () => this.transport,
            controller: () => this.controller,
            acceptsSource: sourceNwk => this.acceptsSource(sourceNwk),
            mqttGuardReady: () => this.basicMqttGuardReady(),
            mqttContext: this.basicMqttContext,
            zigbee: this.zigbee,
            mqtt: this.mqtt,
            logger: this.logger,
            codec: () => this.codec,
            confirmationBase: () => this.confirmationBase(),
            publishRx: meta => this.publishRx(meta),
            publishHaEvents: (decoded,observedAt) => this.publishHaEvents(decoded,observedAt),
        };
        this.transactions=new TransactionCoordinator(ports);
        ports.transactions=this.transactions;
        this.mfr3000v=new MFR3000VOperations(ports);
        this.lc0001=new LC0001Operations(ports);
        this.operationServices=new Map([['mfr3000v',this.mfr3000v],['lc0001',this.lc0001]]);
        this.operationGateway=new OperationGateway({...ports,activeOperations:()=>this.activeOperations()});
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
            this.transactions.reset();
            for(const service of this.operationServices.values())service.reset();
            this.seenRx.clear();
            this.haReadModel = {lock_state:null, last_access_method:null,
                last_access_ref_be32:null, last_access_credential_id:null};
            this.selectedLockIeee = selected;
            this.selectedLockModelId = selectedModelId;
        }
        return selected;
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
            arm: async request => this.mfr3000v.arm(request),
            disarm: async () => this.mfr3000v.disarm(),
            sendBasic: async request => this.mfr3000v.sendBasic(request),
            executeOperationV1: async request => this.operationGateway.execute(request),
            mfr7000VolumeTrial: async request => this.lc0001.volumeTrial(request),
            mfr7000RemoteTrial: async request => this.lc0001.remoteTrial(request),
            mfr7000ClockTrial: async request => this.lc0001.clockTrial(request),
            mfr7000AuthorizationTrial: async request => this.lc0001.authorizationTrial(request),
            mfr7000CredentialTrial: async request => this.lc0001.credentialTrial(request),
            mfr7000TemporaryTrial: async request => this.lc0001.temporaryTrial(request),
            mfr7000DynamicTrial: async request => this.lc0001.dynamicTrial(request),
            createUser: async ({ieeeAddr, networkAddress, userId: id, operationId=null, profile=null}) => this.mfr3000v.sendCoded('createUser', ieeeAddr, networkAddress, id, operationId, profile),
            editUserPolicy: async ({ieeeAddr, networkAddress, userId, profile, operationId}) =>
                this.mfr3000v.sendUserPolicy(ieeeAddr,networkAddress,userId,profile,operationId),
            syncClock: async ({ieeeAddr, networkAddress, timeZone}) => this.mfr3000v.sendClockSync(ieeeAddr,networkAddress,timeZone),
            temporaryCreateV49: async ({ieeeAddr,networkAddress,operationId,profile,timeZone}) =>
                this.mfr3000v.sendTemporaryV49('temporaryCreate',ieeeAddr,networkAddress,operationId,profile,timeZone),
            temporaryDeleteV49: async ({ieeeAddr,networkAddress,operationId,profile}) =>
                this.mfr3000v.sendTemporaryV49('temporaryDelete',ieeeAddr,networkAddress,operationId,profile),
            temporaryEditV509: async ({ieeeAddr,networkAddress,operationId,profile}) =>
                this.mfr3000v.sendTemporaryV49('temporaryEdit',ieeeAddr,networkAddress,operationId,profile),
            deleteUser: async ({ieeeAddr, networkAddress, userId: id}) => this.mfr3000v.sendCoded('deleteUser', ieeeAddr, networkAddress, id),
            deleteCredential: async ({ieeeAddr, networkAddress, userId, credentialId, kind}) => this.mfr3000v.sendCredentialDelete(ieeeAddr, networkAddress, userId, credentialId, kind),
            enrollBio: async ({ieeeAddr, networkAddress, userId: id, operationId=null}) => this.mfr3000v.sendCoded('enrollBio', ieeeAddr, networkAddress, id, operationId),
            enrollPin: async ({ieeeAddr, networkAddress, userId: id, operationId=null}) => this.mfr3000v.sendCoded('enrollPin', ieeeAddr, networkAddress, id, operationId),
            cancelEnrollment: async ({ieeeAddr, networkAddress, userId, kind}) => this.mfr3000v.sendEnrollmentCancel(ieeeAddr,networkAddress,userId,kind),
            setVolume: async ({ieeeAddr, networkAddress, volume}) => this.mfr3000v.sendVolume(ieeeAddr, networkAddress, volume),
            remoteUnlock: async ({ieeeAddr, networkAddress, remoteOperationId=null}) => this.mfr3000v.sendRemoteControl(ieeeAddr, networkAddress, 1, remoteOperationId),
            remoteLock: async ({ieeeAddr, networkAddress}) => this.mfr3000v.sendRemoteControl(ieeeAddr, networkAddress, 0),
        });
        await this.transport.start();
        this.startBasicMqttGuard();
        globalThis.__INTELBRAS_MFR_APS_BRIDGE__ = this.bridge;
        this.live = true;
        for(const service of this.operationServices.values())service.start?.();
        this.accessOutbox.load();
        this.eventBus?.onMQTTMessage?.(this, data => {
            this.activeOperations()?.onConfirmationAck?.(data);
            this.onAccessAck(data);
        });
        this.recoveryTimer = setInterval(() => {
            this.recoverAccesses();
            this.activeOperations()?.poll();
        }, RECOVERY_POLL_MS);

        this.logger.info?.(`[MFR] ${this.transport.name} lock transport ready`);
        if (this.basicMqttGuardReady()) this.logger.info?.('[MFR] Native Z2M controls available (MQTT packet guard active; opt-in required)');
    }

    async stop() {
        this.live = false;
        this.transactions.reset();
        for(const service of this.operationServices.values())service.reset();
        clearInterval(this.recoveryTimer);
        this.recoveryTimer = null;
        this.stopBasicMqttGuard();
        if (this.transport) await this.transport.stop();
        this.seenRx.clear();
        if (globalThis.__INTELBRAS_MFR_APS_BRIDGE__ === this.bridge) delete globalThis.__INTELBRAS_MFR_APS_BRIDGE__;
        this.eventBus?.removeListeners?.(this);
    }

    confirmationBase() {
        const base=this.settings?.get?.()?.mqtt?.base_topic;
        return typeof base==='string' && /^[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/.test(base) ? base : null;
    }

    onAccessAck(data) {
        const base=this.confirmationBase();
        if (!this.live || !base || data?.topic!==`${base}/intelbras_mfr/access_ack` ||
            typeof data.message!=='string' || data.message.length>1024) return;
        try {
            const envelope=JSON.parse(data.message);
            const ieee=this.targetIeee,model=this.selectedLockModelId;
            // For LC0001 a retained or unclassified packet must not erase
            // queued evidence. Fresh retries are safe and expected.
            if(model==='LC0001'&&(!this.basicMqttGuardReady()||
                this.basicMqttContext.getStore()?.blocked!==false))return;
            this.accessOutbox.acknowledge(envelope,base,ieee,model);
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
        // Same durable outbox, with model-specific event validation and keys.
        this.accessOutbox.add(event,this.selectedLockModelId,this.confirmationBase());
        // Keep the existing live event contract, even when local storage fails.
        try {
            Promise.resolve(this.mqtt?.publish?.('intelbras_mfr/events', JSON.stringify(event),
                {clientOptions:{retain:false}})).catch(() => this.logger.warn?.('[MFR] Live access publication failed'));
        } catch (_) { this.logger.warn?.('[MFR] Live access publication failed'); }
    }

    attachCodec(codec) {
        if (!codec || !['createUser', 'enrollBio'].every(x => typeof codec[x] === 'function')) {
            fail('codec must implement createUser and enrollBio');
        }
        this.codec = codec;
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
    // Publish only interpreted metadata: stable user/credential references are needed
    // for HA registry, but never raw ciphertext/plaintext/PIN/AES material.
    // MQTT must be private and protected; messages are never retained.
    publishRx(meta) {
        this.mqtt?.publish?.('intelbras_mfr/rx_meta', JSON.stringify(meta), {clientOptions: {retain: false}});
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
                const inferred=this.activeOperations()?.onLockState?.(evt,observedAt);
                if(inferred){
                    this.haReadModel.last_access_method='remote';
                    this.haReadModel.last_access_ref_be32=null;
                    this.haReadModel.last_access_credential_id=null;
                    this.publishAccess(inferred);
                }
                this.haReadModel.lock_state=evt.lock_state;
                published.lock_state=evt.lock_state;
                changed=true;
            } else if (evt.event === 'access' &&
                       (['inside','fingerprint','pin','temporary_pin','administrator_pin','remote'].includes(evt.method) ||
                        (this.selectedLockModelId==='LC0001' && ['rfid','dynamic_pin'].includes(evt.method)))) {
                const attribution=this.activeOperations()?.onAccess?.(evt);
                if(attribution?.suppress)continue;
                if(this.selectedLockModelId==='LC0001'&&evt.method==='remote'){
                    if(typeof evt.remote_operation_id!=='string'||!/^[a-f0-9]{32}$/.test(evt.remote_operation_id))continue;
                    published.remote_operation_id=evt.remote_operation_id;
                }else if(attribution?.remoteOperationId)published.remote_operation_id=attribution.remoteOperationId;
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

    activeOperations(){
        // Resolve the live device before selecting a service, including the
        // first poll after startup and changes in the coordinator inventory.
        if(!this.targetIeee)return null;
        return this.operationServices.get(modelProfile(this.selectedLockModelId)?.operations)??null;
    }

    onTransportConfirm(confirmation) {
        if (!this.live||!this.targetIeee) return;
        if(this.transactions.acceptConfirmation(confirmation)){
            const evidence=this.transactions.snapshot().find(row=>row.sourceEndpoint===confirmation.sourceEndpoint&&row.transactionId===confirmation.transactionId);
            this.operationGateway.onDelivery(evidence);
            this.activeOperations()?.onConfirm(confirmation);
        }
    }

    onTransportRx({source, sourceNwk, aps, metadata:extra = {}, responseSequence = null}) {
        if (!this.acceptsSource(sourceNwk)) return;
        const operations=this.activeOperations();
        if(!operations?.acceptsRx(source,responseSequence))return;
        if (responseSequence === null) {
            this.emitDecodedRx(source, sourceNwk, aps, extra);
            return;
        }
        // IMPORTANT: A repeated RX must be ACKed again. The `seenRx` map is
        // deduplication of HA events ONLY, not of radio confirmations.
        operations.beforeRx(sourceNwk,responseSequence);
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

    emitDecodedRx(source, sourceNwk, aps, extra = {}, responseSequence = null) {
        if(!this.acceptsSource(sourceNwk))return;
        const operations=this.activeOperations();
        if(operations?.acceptsRx(source,responseSequence))operations.onRx(source,sourceNwk,aps,extra,responseSequence);
    }
}
