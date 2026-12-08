/* External converter for supported REXENSE lock definitions. Proprietary operations require the armed EP0 extension; telemetry is passive. */
import {presets as e, access as ea} from 'zigbee-herdsman-converters/lib/exposes';
const LOCK_IEEE_RE = /^0x[0-9a-f]{16}$/i; // Only matched REXENSE lock devices
// Read standard Zigbee diagnostic reports, unrelated to proprietary EP0 transport.
// This is the RSSI measured/reported by the lock, NOT coordinator LQI.
const lastMessageRssi = {
    cluster: 'haDiagnostic',
    type: ['attributeReport', 'readResponse'],
    convert: (_model, msg) => {
        const value = msg?.data?.lastMessageRssi ?? msg?.data?.[0x011d];
        if (!Number.isInteger(value) || value < -128 || value > 0) return;
        return {mfr_last_message_rssi: value};
    },
};

/* Standard battery reports use half-percent units. Reject unknown or out-of-range readings; proprietary battery reports are handled by the extension. */
const batteryPercentage = {
    cluster: 'genPowerCfg',
    type: ['attributeReport', 'readResponse'],
    convert: (_model, msg) => {
        const value = msg?.data?.batteryPercentageRemaining ?? msg?.data?.[0x0021];
        if (!Number.isInteger(value) || value < 0 || value > 200) return;
        return {battery: value / 2};
    },
};

const t = {profileId: 0x0000, clusterId: 0x0FA0, sourceEndpoint: 0, destinationEndpoint: 0};
function assertTarget(meta) {
    const device = meta?.device;
    // Device identity is matched by the converter fingerprint (model/manufacturer),
    // not by a hardcoded owner's IEEE. Reject malformed device metadata.
    const ieeeAddr = device?.ieeeAddr?.toLowerCase();
    if (!ieeeAddr || !LOCK_IEEE_RE.test(ieeeAddr) ||
        !Number.isInteger(device.networkAddress)) throw new Error('MFR: invalid target device');
    return {ieeeAddr, networkAddress: device.networkAddress, ...t};
}
function getBridge() {
    const b = globalThis.__INTELBRAS_MFR_APS_BRIDGE__;
    if (!b) throw new Error('MFR: external extension intelbras_mfr-aps unavailable; no frames sent');
    return b;
}
function validateId(v) {
    if (typeof v !== 'number' || !Number.isInteger(v) || v < 1 || v > 65535) {
        throw new Error('MFR: user ID must be an integer from 1 to 65535');
    }
    return v;
}
function command(key, fn) {
    return {key: [key], convertSet: async (_, _key, value, meta) => {
        // Z2M frontend sometimes clears another expose in the same interaction.
        // Null/empty is a UI clear, not a command. Never arm or transmit for it.
        if (value == null || value === '') return;
        const target = assertTarget(meta), b = getBridge();
        if (typeof b[fn] !== 'function') throw new Error(`MFR: ${fn} not available`);
        const r = await b[fn]({...target, userId: validateId(value)});
        if (r?.transportAccepted !== true) throw new Error(`MFR: ${fn} was not accepted by the local transport`);
        return; // Do not reflect command as a created user/credential
    }};
}
/** Registry transactions carry an operation ID for create/enrollment. */
const txnCommandV461 = {key:['mfr_txn_command'], convertSet: async (_, _key, value, meta) => {
    if (value == null || value === '') return;
    if (typeof value !== 'string' || value.length > 480) throw new Error('MFR: txn must be JSON string');
    let p;
    try { p=JSON.parse(value); } catch { throw new Error('MFR: invalid transaction JSON'); }
    if (!p || Array.isArray(p) || typeof p !== 'object' ||
        !(Object.keys(p).sort().join(',') === 'operation,operation_id,user_id' ||
          (p.operation === 'createUser' && p.profile && typeof p.profile === 'object' && !Array.isArray(p.profile) &&
           Object.keys(p).sort().join(',') === 'operation,operation_id,profile,user_id')) ||
        !['createUser','enrollBio','enrollPin'].includes(p.operation) ||
        typeof p.operation_id !== 'string' || !/^[a-f0-9]{32}$/.test(p.operation_id))
        throw new Error('MFR: operation, operation_id (UUID hex), user_id required');
    const target=assertTarget(meta), b=getBridge(), userId=validateId(p.user_id);
    if (typeof b[p.operation] !== 'function') throw new Error('MFR: bridge action unavailable');
    let r;
    try {
        r=await b[p.operation]({...target,userId,operationId:p.operation_id,
            ...(p.profile ? {profile:p.profile} : {})});
    } catch(err) {
        await b.disarm?.();
        throw err;
    }
    if (r?.transportAccepted !== true) throw new Error('MFR: local transport refused transaction');
}};
/* Policy changes require a correlated operation and explicit installation timezone. */
const clockSyncTZV48={key:['mfr_clock_sync_tz'],convertSet:async (_, _key, value, meta)=>{
    if (value == null || value === '') return;
    const target=assertTarget(meta),b=getBridge();
    // A failed validation MUST consume the arm issued by HA immediately prior;
    // never leave an armed sender ready for an unrelated operation.
    try {
        if (typeof value !== 'string' || value.length > 128) throw new Error('MFR: clock zone must be a JSON string');
        let p; try {p=JSON.parse(value);}catch {throw new Error('MFR: invalid clock zone JSON');}
        if (!p || typeof p !== 'object' || Array.isArray(p) ||
            Object.keys(p).join(',') !== 'time_zone' ||
            typeof p.time_zone!=='string' || p.time_zone.length>64 ||
            !/^[A-Za-z0-9_+./-]+$/.test(p.time_zone))
            throw new Error('MFR: expected exactly time_zone as an IANA identifier');
        try { new Intl.DateTimeFormat('en-US',{timeZone:p.time_zone}); }
        catch { throw new Error('MFR: unknown time_zone'); }
        if (typeof b.syncClock !== 'function') throw new Error('MFR: clock sync bridge unavailable');
        const r=await b.syncClock({...target,timeZone:p.time_zone});
        if (r?.transportAccepted !== true) throw new Error('MFR: clock sync not accepted by the local transport');
    } catch (err) {
        await b.disarm?.();
        throw err;
    }
}};
/* Temporary credentials use correlated requests. Never log or publish the PIN back. */
function temporaryActionV49(key,bridgeAction,deleting,editing=false) {
 return {key:[key],convertSet:async (_,_key,value,meta)=>{
    if (value==null || value==='') return;
    const target=assertTarget(meta),bridge=getBridge();
    try {
      if (typeof value!=='string' || value.length>1024) throw Error('MFR: invalid temporary request');
      let p;try{p=JSON.parse(value);}catch{throw Error('MFR: invalid temporary JSON');}
      const expectedKeys = (!deleting && !editing && Object.hasOwn(p ?? {}, 'time_zone'))
          ? 'operation_id,profile,time_zone' : 'operation_id,profile';
      if (!p || typeof p!=='object' || Array.isArray(p) ||
          Object.keys(p).sort().join(',')!==expectedKeys ||
          typeof p.operation_id!=='string' || !/^[a-f0-9]{32}$/.test(p.operation_id) ||
          !p.profile || typeof p.profile!=='object' || Array.isArray(p.profile))
          throw Error('MFR: temporary requires operation_id and profile');
      const x=p.profile;
      const keys=Object.keys(x).sort().join(',');
      if (deleting && keys!=='credential_id,reference_id') throw Error('MFR: invalid temporary deletion fields');
      if (editing && keys!=='credential_id,days_mask,end_epoch,from_hh,from_mm,mode,pin,reference_id,start_epoch,to_hh,to_mm')
          throw Error('MFR: invalid temporary edit fields');
      if (!deleting && !editing && keys!=='days_mask,end_epoch,from_hh,from_mm,mode,pin,reference_id,start_epoch,to_hh,to_mm')
          throw Error('MFR: invalid temporary creation fields');
      if (!Number.isInteger(x.reference_id) || x.reference_id<1 || x.reference_id>65535)
          throw Error('MFR: invalid temporary reference');
      if ((deleting || editing) ? (!Number.isInteger(x.credential_id)||x.credential_id<1||x.credential_id>65535) :
          (typeof x.pin!=='string'||!/^[0-9]{6}$/.test(x.pin)||!['one_time','scheduled'].includes(x.mode)))
          throw Error('MFR: invalid temporary credential');
      if (editing && (x.mode!=='scheduled' || typeof x.pin!=='string' || !/^[0-9]{6}$/.test(x.pin)))
          throw Error('MFR: editing requires original 6-digit scheduled PIN');
      // Without an explicit installation timezone, omit the automatic clock follow-up.
      if (!deleting && !editing && p.time_zone !== undefined) {
          if (typeof p.time_zone !== 'string' || p.time_zone.length > 64 ||
              !/^[A-Za-z0-9_+./-]+$/.test(p.time_zone)) throw Error('MFR: invalid time_zone');
          try { new Intl.DateTimeFormat('en-US',{timeZone:p.time_zone}); }
          catch { throw Error('MFR: unknown time_zone'); }
      }
      if (typeof bridge[bridgeAction]!=='function') throw Error('MFR: temporary bridge not installed');
      let r;
      try {
          r=await bridge[bridgeAction]({...target,operationId:p.operation_id,profile:x,
              ...(!deleting && !editing && p.time_zone ? {timeZone:p.time_zone} : {})});
      } catch {
          // Adapter exceptions can contain the original request. Do not attach a cause.
          throw Error('MFR: temporary transport failed or uncertain; inspect Registry, do not retry');
      }
      if (r?.transportAccepted!==true) throw Error('MFR: temporary transport not accepted');
    }catch(err) {
      try {await bridge.disarm?.();} catch { /* never expose disarm exception payload */ }
      throw err;
    }
 }};
}
const tempCreateV49=temporaryActionV49('mfr_temporary_create_v49','temporaryCreateV49',false);
const tempDeleteV49=temporaryActionV49('mfr_temporary_delete_v49','temporaryDeleteV49',true);
const tempEditV509=temporaryActionV49('mfr_temporary_edit_v509','temporaryEditV509',false,true);
const userPolicyEditV47={key:['mfr_user_policy_edit'],convertSet:async (_, _key, value, meta)=>{
    if (value == null || value === '') return;
    if (typeof value !== 'string' || value.length > 480) throw new Error('MFR: CE must be JSON string');
    let p; try {p=JSON.parse(value);} catch {throw new Error('MFR: invalid CE JSON');}
    if (!p || typeof p !== 'object' || Array.isArray(p) ||
        Object.keys(p).sort().join(',') !== 'operation_id,profile,user_id' ||
        typeof p.operation_id!=='string' || !/^[a-f0-9]{32}$/.test(p.operation_id))
        throw new Error('MFR: CE requires exactly operation_id, profile, user_id');
    const target=assertTarget(meta), b=getBridge(), userId=validateId(p.user_id);
    if (typeof b.editUserPolicy !== 'function') throw new Error('MFR: CE extension unavailable');
    const r=await b.editUserPolicy({...target,userId,operationId:p.operation_id,profile:p.profile});
    if (r?.transportAccepted !== true) throw new Error('MFR: CE rejected by local transport');
}};
/* One-shot credential removal using Registry-selected identities. */
const removeCredential = {key:['mfr_credential_delete'], convertSet: async (_, _key, value, meta) => {
    if (value == null || value === '') return;
    if (typeof value !== 'string' || value.length > 160) throw new Error('MFR: invalid credential removal payload');
    let p;
    try { p=JSON.parse(value); } catch { throw new Error('MFR: invalid credential removal JSON'); }
    if (!p || Array.isArray(p) || typeof p !== 'object' ||
        Object.keys(p).sort().join(',') !== 'credential_id,kind,user_id') {
        throw new Error('MFR: expected only user_id, credential_id and kind');
    }
    const userId=validateId(p.user_id), credentialId=validateId(p.credential_id);
    if (!['bio','pin'].includes(p.kind)) throw new Error('MFR: credential kind must be bio or pin');
    const target=assertTarget(meta), bridge=getBridge();
    if (typeof bridge.deleteCredential !== 'function') throw new Error('MFR: credential removal unavailable');
    const r=await bridge.deleteCredential({...target,userId,credentialId,kind:p.kind});
    if (r?.transportAccepted !== true) throw new Error('MFR: credential removal not accepted by local transport');
    // Application confirmation arrives separately on intelbras_mfr/credential_delete_confirmed.
}};
/* Cancellation closes an existing enrollment; it is not enrollment success. */
const cancelEnrollment = {key:['mfr_enroll_cancel'], convertSet: async (_, _key, value, meta) => {
    if (value == null || value === '') return;
    if (typeof value !== 'string' || value.length > 120) throw new Error('MFR: cancel must be JSON string');
    let p;
    try { p=JSON.parse(value); } catch { throw new Error('MFR: invalid enrollment cancel JSON'); }
    if (!p || typeof p !== 'object' || Array.isArray(p) ||
        Object.keys(p).sort().join(',') !== 'kind,user_id' || !['bio','pin'].includes(p.kind)) {
        throw new Error('MFR: cancel expects exactly user_id and kind (bio|pin)');
    }
    const target=assertTarget(meta), b=getBridge();
    if (typeof b.cancelEnrollment !== 'function') throw new Error('MFR: enrollment cancel unavailable');
    const r=await b.cancelEnrollment({...target,userId:validateId(p.user_id),kind:p.kind});
    if (r?.transportAccepted !== true) throw new Error('MFR: enrollment cancel not accepted locally');
    // RX36/FE is a separate read-only report; never declare cancellation done from local transport acceptance.
}};
const volume = {key: ['mfr_volume_set'], convertSet: async (_, _key, value, meta) => {
    // A value of zero is a REAL command. Only null/empty mean a UI reset.
    if (value == null || value === '') return;
    if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 5) {
        throw new Error('MFR: volume must be an integer 0..5');
    }
    const target=assertTarget(meta), b=getBridge();
    if (typeof b.setVolume !== 'function') throw new Error('MFR: setVolume unavailable');
    const result=await b.setVolume({...target,volume:value});
    if (result?.transportAccepted !== true) throw new Error('MFR: volume request not accepted locally');
    return; // Wait for D3 lock echo, do not optimistically report.
}};
// One-shot actions (unlock optionally carries an opaque correlation ID), NOT optimistic switches, so the UI
// cannot accidentally treat a delivered MQTT message as a lock-state reading.
function remoteAction(key, bridgeAction) {
    return {key:[key], convertSet:async (_, _key, value, meta) => {
        if (value == null || value === '') return;
        const token=key==='mfr_remote_unlock' && typeof value==='string' && /^[a-f0-9]{32}$/.test(value) ? value : null;
        if (value !== 1 && token === null) throw new Error('MFR: invalid one-shot remote request');
        const target=assertTarget(meta), b=getBridge();
        if (typeof b[bridgeAction] !== 'function') throw new Error(`MFR: ${bridgeAction} unavailable`);
        const r=await b[bridgeAction](token ? {...target,remoteOperationId:token} : target);
        if (r?.transportAccepted !== true) throw new Error('MFR: remote request was not accepted locally');
        // Never publish an optimistic locked/unlocked state from a command.
    }};
}
const arm = {key: ['mfr_arm'], convertSet: async (_, _key, value, meta) => {
    if (value == null || value === '') return;
    const target = assertTarget(meta);
    if (value !== 1) throw new Error('MFR: arm accepts only 1');
    await getBridge().arm(target);
    return;
}};
// Every rejected non-empty command invalidates any outstanding arm, including
// errors that occur before obtaining the bridge or validating a target.
function failClosed(converter) {
    const original = converter.convertSet;
    return {...converter, convertSet: async (...args) => {
        try { return await original(...args); }
        catch (error) {
            try { await globalThis.__INTELBRAS_MFR_APS_BRIDGE__?.disarm?.(); } catch { /* preserve original error */ }
            throw error;
        }
    }};
}
// Native controls are opt-in; each command authorizes only its own transmission.
const basicControl = {key:['state','mfr_volume_reported'], convertSet: async (_, key, value, meta) => {
    if (value == null || value === '') return;
    if (meta?.options?.mfr_basic_controls !== true) throw Error('MFR: native controls disabled');
    const bridge = getBridge();
    if (typeof bridge.sendBasic !== 'function')
        throw new Error('MFR: incompatible external extension; install the complete matching Z2M package and restart Zigbee2MQTT');
    const result = await bridge.sendBasic({...assertTarget(meta), key, value});
    if (result?.transportAccepted !== true) throw Error('MFR: native request not accepted locally');
    // Only real device reports update state and volume.
}};
// WindFront Dashboard derives its captions from expose.name, not label.
// Keep the existing MQTT property and change only the capability name.
function publicName(expose, name) {
    expose.name = name;
    return expose;
}
// Explicit model-specific probe. No automatic transport fallback and no other writes.
const mfr7000VolumeModes=Object.freeze({
    mfr7000_volume_plaintext:'plaintext',
});
const mfr7000VolumeLevels=Object.freeze(['0','1','2','3']);
const mfr7000VolumeTrial={key:Object.keys(mfr7000VolumeModes),convertSet:async(_entity,key,value,meta)=>{
    if(value==null||value==='')return;
    if(meta?.options?.mfr7000_volume_trial!==true)throw Error('MFR: volume trial disabled');
    if(!Object.hasOwn(mfr7000VolumeModes,key)||!mfr7000VolumeLevels.includes(value))
        throw Error('MFR: select the plaintext trial control and volume 0..3');
    const result=await getBridge().mfr7000VolumeTrial({...assertTarget(meta),mode:mfr7000VolumeModes[key],volume:Number(value)});
    if(result?.transportAccepted!==true)throw Error('MFR: trial not accepted locally');
    // SET-only action: never echo the requested value as observed device state.
}};
const mfr7000RemoteTrial={key:['mfr7000_remote_trial_action'],convertSet:async(_entity,key,value,meta)=>{
    if(key!=='mfr7000_remote_trial_action'||!['LOCK','UNLOCK'].includes(value))
        throw Error('MFR: invalid one-shot remote trial action');
    if(meta?.options?.mfr7000_remote_trial!==true)throw Error('MFR: remote trial disabled');
    const result=await getBridge().mfr7000RemoteTrial({...assertTarget(meta),value:value==='UNLOCK'?1:0});
    if(result?.transportAccepted!==true)throw Error('MFR: remote trial not accepted locally');
    // Explicit MQTT only. No optimistic state.
}};
const mfr7000ClockTrial={key:['mfr7000_clock_trial_tz'],convertSet:async(_entity,key,value,meta)=>{
    if(key!=='mfr7000_clock_trial_tz'||typeof value!=='string'||value.length>64||
        !/^[A-Za-z0-9_+./-]+$/.test(value))throw Error('MFR: expected IANA time zone');
    if(meta?.options?.mfr7000_clock_trial!==true)throw Error('MFR: clock trial disabled');
    try { new Intl.DateTimeFormat('en-US',{timeZone:value}); }
    catch { throw Error('MFR: unknown time zone'); }
    const result=await getBridge().mfr7000ClockTrial({...assertTarget(meta),timeZone:value});
    if(result?.transportAccepted!==true)throw Error('MFR: clock trial not accepted locally');
}};
const mfr7000AuthorizationTrial={key:['mfr7000_authorization_trial_action'],convertSet:async(_entity,key,value,meta)=>{
    if(key!=='mfr7000_authorization_trial_action'||typeof value!=='string'||!/^(REGISTER|LOCK|UNLOCK)_[AB]$/.test(value))
        throw Error('MFR: invalid authorization trial action');
    if(meta?.options?.mfr7000_authorization_trial!==true)throw Error('MFR: authorization trial disabled');
    const result=await getBridge().mfr7000AuthorizationTrial({...assertTarget(meta),action:value});
    if(result?.transportAccepted!==true)throw Error('MFR: authorization trial not accepted locally');
}};
const mfr7000PersistenceTrial={key:['mfr7000_persistence_trial_action'],convertSet:async(_entity,key,value,meta)=>{
    if(key!=='mfr7000_persistence_trial_action'||!['REGISTER_P','RENEW_P','LOCK_P','UNLOCK_P'].includes(value))
        throw Error('MFR: invalid persistent authorization trial action');
    if(meta?.options?.mfr7000_persistence_trial!==true)throw Error('MFR: persistence trial disabled');
    const result=await getBridge().mfr7000AuthorizationTrial({...assertTarget(meta),action:value});
    if(result?.transportAccepted!==true)throw Error('MFR: persistence trial not accepted locally');
}};
const mfr7000CredentialTrial={key:['mfr7000_credential_trial_action'],convertSet:async(_entity,key,value,meta)=>{
    if(key!=='mfr7000_credential_trial_action'||typeof value!=='object'||value===null||Array.isArray(value)||
        !['START','CLOSE','DELETE','ADOPT_TEST','RESET_SESSION'].includes(value.action)||
        Object.keys(value).sort().join(',')!==({DELETE:'action,group,kind,slot',ADOPT_TEST:'action,confirm,group,kind,slot',
            RESET_SESSION:'action,confirm,group,kind'}[value.action]||'action,group,kind'))
        throw Error('MFR: invalid credential trial request');
    if(meta?.options?.mfr7000_credential_trial!==true)throw Error('MFR: credential trial disabled');
    const result=await getBridge().mfr7000CredentialTrial({...assertTarget(meta),...value});
    if(result?.transportAccepted!==true)throw Error('MFR: credential trial not accepted locally');
}};
const mfr7000TemporaryTrial={key:['mfr7000_temporary_trial_action'],convertSet:async(_entity,key,value,meta)=>{
    if(key!=='mfr7000_temporary_trial_action'||!value||typeof value!=='object'||Array.isArray(value))
        throw Error('MFR: invalid temporary trial request');
    const fields=({CREATE:value.category===0?'action,category,confirm,reference':'action,category,confirm,days,duration,from,reference,startDelay,to',
        EDIT:'action,category,days,duration,from,reference,to',DELETE:'action,category,reference',
        FORGET_INACTIVE:'action,category,confirm,reference',DELETE_EMPTY_GROUP:'action,confirm,group'})[value.action];
    const actual=Object.keys(value).sort().join(',');
    if(!fields||(actual!==fields&&!(value.action==='DELETE'&&actual==='action,category,confirm,reference')))
        throw Error('MFR: invalid temporary trial fields');
    if(meta?.options?.mfr7000_temporary_trial!==true)throw Error('MFR: temporary trial disabled');
    const result=await getBridge().mfr7000TemporaryTrial({...assertTarget(meta),...value});
    if(result?.transportAccepted!==true)throw Error('MFR: temporary trial not accepted locally');
}};
const mfr7000DynamicTrial={key:['mfr7000_dynamic_trial_action'],convertSet:async(_entity,key,value,meta)=>{
    if(key!=='mfr7000_dynamic_trial_action'||!value||typeof value!=='object'||Array.isArray(value)||
        Object.keys(value).sort().join(',')!=='action,confirm'||
        !['CREATE','FORGET_EXPIRED'].includes(value.action))
        throw Error('MFR: invalid dynamic trial request');
    if(meta?.options?.mfr7000_dynamic_trial!==true)throw Error('MFR: dynamic trial disabled');
    const result=await getBridge().mfr7000DynamicTrial({...assertTarget(meta),...value});
    if(result?.transportAccepted!==true)throw Error('MFR: dynamic trial not accepted locally');
}};
// Private versioned contract, deliberately absent from frontend exposes.
const operationV1={key:['mfr_operation_v1'],convertSet:async(_entity,key,value,meta)=>{
    if(key!=='mfr_operation_v1'||typeof value!=='string'||value.length>1024)
        throw Error('MFR: invalid v1 operation request');
    const result=await getBridge().executeOperationV1({...assertTarget(meta),value});
    if(result?.transportAccepted!==true&&result?.localCompleted!==true)throw Error('MFR: v1 operation not accepted');
}};
const ignoreMfr7000ZclState={cluster:'closuresDoorLock',type:['attributeReport','readResponse'],convert:()=>undefined};

function definition(modelID, model) {
    const trial=modelID==='LC0001';
    return {
        fingerprint: [{modelID, manufacturerName: 'REXENSE'}],
        model, vendor: 'Intelbras',
        // The native integration provides these telemetry entities. MQTT consumers
        // and the Zigbee2MQTT interface remain available independently of discovery.
        meta: {overrideHaDiscoveryPayload: (payload) => { payload.enabled_by_default = false; }},
        ...(modelID === '4UYLTLTE' ? {icon: 'device_icons/mfr3000v.png'} : {}),
        description: 'Zigbee smart lock with fingerprint and PIN access',
        fromZigbee: [lastMessageRssi, batteryPercentage,...(trial?[ignoreMfr7000ZclState]:[])],
        toZigbee: trial ? [mfr7000VolumeTrial,mfr7000RemoteTrial,mfr7000ClockTrial,mfr7000AuthorizationTrial,mfr7000PersistenceTrial,mfr7000CredentialTrial,mfr7000TemporaryTrial,mfr7000DynamicTrial,operationV1] : [arm, txnCommandV461, userPolicyEditV47, clockSyncTZV48, tempCreateV49, tempDeleteV49, tempEditV509, command('mfr_user_delete','deleteUser'), removeCredential, cancelEnrollment, volume, remoteAction('mfr_remote_unlock','remoteUnlock'), remoteAction('mfr_remote_lock','remoteLock')].map(failClosed).concat(basicControl, ...(modelID==='4UYLTLTE'?[operationV1]:[])),
        options: trial ? [e.binary('mfr7000_volume_trial',ea.SET,true,false)
            .withLabel('Experimental volume trial')
            .withDescription('Enable only for controlled volume probes; disable after testing.'),
            e.binary('mfr7000_remote_trial',ea.SET,true,false)
                .withLabel('Experimental remote trial')
                .withDescription('MQTT-only controlled test on your own lock, while physically present. Disable after testing.'),
            e.binary('mfr7000_clock_trial',ea.SET,true,false)
                .withLabel('Experimental clock trial')
                .withDescription('Manual MQTT time sync with explicit installation IANA time zone; disable after testing.'),
            e.text('mfr_time_zone',ea.SET)
                .withLabel('Installation time zone')
                .withDescription('IANA time zone, for example America/Sao_Paulo. Saved by Zigbee2MQTT per device. Does not send any command.'),
            e.binary('mfr7000_auto_clock_trial',ea.SET,true,false)
                .withLabel('Experimental requested clock sync')
                .withDescription('Respond to validated time requests using the saved installation timezone, or the current manual session if not configured. No startup TX.'),
            e.binary('mfr7000_authorization_trial',ea.SET,true,false)
                .withLabel('Experimental authorization trial')
                .withDescription('Owner-approved MQTT-only test; may replace existing remote authorization. Keep alternative entry available. Disable after testing.'),
            e.binary('mfr7000_managed_remote',ea.SET,true,false)
                .withLabel('Managed remote authorization (experimental)')
                .withDescription('Opt-in MQTT v1 authorization lifecycle. Registration can replace the hub authorization. No startup writes or automatic renewal. Restrict MQTT access and keep alternate entry.'),
            e.binary('mfr7000_persistence_trial',ea.SET,true,false)
                .withLabel('Experimental persistence trial')
                .withDescription('Owner-approved 30-minute authorization, locally stored. Explicit renewal only; keep alternative entry available.'),
            e.binary('mfr7000_pin_reveal',ea.SET,true,false)
                .withLabel('Sealed temporary PIN presentation (experimental)')
                .withDescription('Only enable with trusted MQTT command publishers and authorized HA clients. Returns encrypted PIN material, no RF commands.'),
            e.binary('mfr7000_managed_credentials',ea.SET,true,false)
                .withLabel('Managed credential operations (experimental)')
                .withDescription('Opt-in v1 credential transactions. Requires trusted MQTT, owner presence and no legacy test credentials. No startup commands.'),
            e.binary('mfr7000_credential_trial',ea.SET,true,false)
                .withLabel('Experimental credential trial')
                .withDescription('Owner-present enrollment and deletion of new test credentials only. Keep alternate entry.'),
            e.binary('mfr7000_temporary_trial',ea.SET,true,false)
                .withLabel('Experimental temporary PIN trial')
                .withDescription('Owner-present disposable PINs and explicitly verified empty test group deletion; local sensitive file.'),
            e.binary('mfr7000_dynamic_trial',ea.SET,true,false)
                .withLabel('Experimental dynamic PIN trial')
                .withDescription('Owner-present five-minute disposable PIN; no deletion supported; local sensitive file.')] : [e.binary('mfr_basic_controls', ea.SET, true, false)
            .withLabel('Basic Zigbee2MQTT controls')
            .withDescription('Enable only after restricting frontend and MQTT access to trusted users. Disabled by default.')],
        // Keep administrative operations private to the existing MQTT contract.
        // Exposes are presentation, not access control.
        exposes: (_device, options) => [
            ...(!trial && options?.mfr_basic_controls === true ? [
                e.lock().setAccess('state', ea.STATE_SET),
            ] : [publicName(e.enum('mfr_lock_state', ea.STATE, ['locked','unlocked','jammed'])
                .withLabel('Lock state')
                .withDescription('Last reported lock position; does not indicate whether the door is open or closed.'), 'lock_state')]),
            e.battery().withLabel('Battery')
                .withDescription('Last reported battery percentage.'),
            publicName(e.numeric('mfr_volume_reported', !trial && options?.mfr_basic_controls === true ? ea.STATE_SET : ea.STATE).withValueMin(0).withValueMax(trial ? 3 : 5).withValueStep(1)
                .withLabel('Volume')
                .withDescription(trial ? 'Last observed experimental volume report (0–3).' : 'Last confirmed sound volume (0–5).'), 'volume'),
            ...(trial && options?.mfr7000_volume_trial===true ? [
                e.enum('mfr7000_volume_plaintext',ea.SET,[...mfr7000VolumeLevels])
                    .withLabel('Test volume (plaintext)')
                    .withDescription('Send one plaintext volume probe; wait at least 45 seconds before another.'),
            ] : []),
            publicName(e.enum('mfr_last_access_method', ea.STATE, trial ? ['inside','fingerprint','pin','administrator_pin','rfid','temporary_pin','dynamic_pin','remote'] : ['inside','fingerprint','pin','temporary_pin','administrator_pin','remote'])
                .withLabel('Last access method')
                .withDescription('Method used for the last recorded access.'), 'last_access_method'),
            publicName(e.numeric('mfr_last_message_rssi', ea.STATE).withUnit('dBm').withValueMin(-128).withValueMax(0)
                .withLabel('Received signal strength (RSSI)')
                .withDescription('Signal strength measured by the lock.'), 'radio_strength'),
            publicName(e.text('mfr_observed_at', ea.STATE).withLabel('Last observed event')
                .withDescription('Time of the last proprietary event; not a live state query.'), 'timestamp'),
        ],
    };
}

// MFR 7000 is passive except for explicitly opted-in volume, remote and clock trials in this branch. MFR 3000 V
// remains the only physically validated complete implementation.
export default [
    definition('4UYLTLTE', 'MFR 3000 V'),
    definition('gfj5esbz', 'MFR 1001'),
    definition('w1ulysrx', 'MFR 4000'),
    definition('LC0001', 'MFR 7000'),
];
