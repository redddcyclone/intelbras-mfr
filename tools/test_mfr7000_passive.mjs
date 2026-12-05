import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {mkdtemp,rm,readFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {codec,encodeMfr7000Volume} from '../zigbee2mqtt/external_extensions/intelbras_mfr/codec.mjs';
import MFR from '../zigbee2mqtt/external_extensions/intelbras_mfr/main.mjs';

// Public issue #4, pedroprio: exact 78 non-heartbeat samples (no IEEE, PINs or keys).
// Sequence and reference bytes are as published. No real hardware/broker.
const samples=[
    "5d23000d00000000000102000400000001",
    "5e23000a00000000000801000101",
    "5f0500053901000101",
    "600500052f04000100",
    "610500080a0200040000005a",
    "6a23000d00000000000702000400000000",
    "6b23000a00000000000801000101",
    "6c0500053901000101",
    "6d0500052f04000100",
    "6e0500080a02000400000064",
    "6f23000a00000000000801000100",
    "700500053901000100",
    "710500052f04000101",
    "720500080a02000400000064",
    "7323000d00000000000202000400000000",
    "7423000a00000000000801000101",
    "750500053901000101",
    "760500052f04000100",
    "770500080a02000400000050",
    "7823000a00000000000801000100",
    "790500053901000100",
    "7a0500052f04000101",
    "7b0500080a0200040000005f",
    "7e23000d00000000000702000400000000",
    "7f23000a00000000000801000101",
    "000500053901000101",
    "010500052f04000100",
    "020500080a02000400000064",
    "0323000a00000000000801000100",
    "040500053901000100",
    "050500052f04000101",
    "060500080a02000400000064",
    "0723000d00000000000102000400000003",
    "0823000a00000000000801000101",
    "090500053901000101",
    "0a0500052f04000100",
    "0b0500080a0200040000005f",
    "0c23000a00000000000801000100",
    "0d0500053901000100",
    "0e0500052f04000101",
    "0f0500080a0200040000005f",
    "1323000d00000000000702000400000000",
    "1423000a00000000000801000101",
    "150500053901000101",
    "160500052f04000100",
    "170500080a02000400000064",
    "1823000a00000000000801000100",
    "190500053901000100",
    "1a0500052f04000101",
    "1b0500080a0200040000005f",
    "1c0500050904000101",
    "1d23000d00000000000202000400000000",
    "1e23000a00000000000801000101",
    "1f0500053901000101",
    "200500052f04000100",
    "210500080a02000400000050",
    "2223000a00000000000801000100",
    "230500053901000100",
    "240500052f04000101",
    "250500080a0200040000005f",
    "2723000d00000000000702000400000000",
    "2823000a00000000000801000101",
    "290500053901000101",
    "2a0500052f04000100",
    "2b0500080a02000400000064",
    "2c23000a00000000000801000100",
    "2d0500053901000100",
    "2e0500052f04000101",
    "2f0500080a0200040000005f",
    "3023000d00000000000502000400000001",
    "3123000a00000000000801000101",
    "320500053901000101",
    "330500052f04000100",
    "340500080a02000400000064",
    "3523000a00000000000801000100",
    "360500053901000100",
    "370500052f04000101",
    "380500080a0200040000005f"
];
const ieeeAddr='0x0011223344556677',networkAddress=0x1234,modelId='LC0001';
const decode=(hex,model=modelId)=>codec.decodeInboundDiagnostic({ieeeAddr,modelId:model,data:Buffer.from(hex,'hex')});
test('all 78 issue #4 messages decode with verified event counts and no canonical identities',()=>{
    const counts={};
    for(const hex of samples){
        const r=decode(hex);assert.equal(r.reason,'ok',hex);
        assert.equal(r.decoded.clockLocalSeconds,null);
        assert.equal(r.decoded.events.length,1);
        const ev=r.decoded.events[0];assert.equal(ev.credential_id,undefined);
        const k=ev.event==='access'?ev.method:ev.event==='lock_state'?ev.lock_source:ev.event;
        counts[k]=(counts[k]||0)+1;
    }
    assert.deepEqual(counts,{fingerprint:2,dp08:17,state_correlation:17,state2f:17,battery_candidate:17,inside:4,pin:2,incorrect_pin:1,rfid:1});
    assert.equal(decode('43240000').decoded.events[0].event,'heartbeat');
});
test('different fingerprint references remain opaque; RFID is distinct',()=>{
    assert.deepEqual(decode(samples[0]).decoded.events,[{event:'access',method:'fingerprint',access_ref_be32:1}]);
    assert.deepEqual(decode('0723000d00000000000102000400000003').decoded.events,[{event:'access',method:'fingerprint',access_ref_be32:3}]);
    assert.deepEqual(decode('3023000d00000000000502000400000001').decoded.events,[{event:'access',method:'rfid',access_ref_be32:1}]);
    assert.equal(decode('6b23000a00000000000801000101').decoded.events[0].lock_state,'unlocked');
    assert.equal(decode('6d0500052f04000100').decoded.events[0].lock_state,'unlocked');
    assert.equal(decode('712500052f04000101').decoded,null);
});
test('malformed length, trailer, aux, unverified fields and other model plaintext fail closed',()=>{
    for(const hex of ['432400','43240001','4324000100','6b23000a00000000000801000101'+'00'.repeat(9),
        '6b23000a00000000000801000201','6b23000a00000000000802000101','6b23000a01000000000801000101',
        '6b23000a00000000000801000102','6d0500052f04000102','1c0500050904000100','1c0500050904000104',
        '6e0500080a02000400000065','6e0500080a02000300000064','00050005d300000103','00050005d304000106','00050005d304000203']){
        assert.equal(decode(hex).decoded,null,hex);
    }
    for(const model of ['4UYLTLTE','gfj5esbz','w1ulysrx'])assert.equal(decode(samples[0],model).decoded,null);
    assert.throws(()=>codec.setVolume({ieeeAddr,modelId,volume:3}),/receive-only/);
});
class EmberAdapter {
    constructor(){
        this.frames=[];this.ezsp=new EventEmitter();
        this.queue={execute:fn=>Promise.resolve().then(fn)};
        this.ezsp.nextSendSequence=()=>1;
        this.ezsp.ezspSendUnicast=async(...args)=>{this.frames.push(args);return [0,1]};
        this.ezsp.ezspGetConfigurationValue=async()=>[0,2];
    }
    checkInterpanLock(){}
}
async function fixture(t){
    const dir=await mkdtemp(join(tmpdir(),'mfr7000-passive-'));
    const adapter=new EmberAdapter(),dev={ieeeAddr,networkAddress,modelID:modelId,manufacturerName:'REXENSE'};
    const entity={options:{mfr_basic_controls:true}},client=new EventEmitter(),pub=[],native=[];
    const controller={adapter,getDevices:()=>[dev],getDeviceByIeeeAddr:a=>a===ieeeAddr?dev:null};
    const mqtt={client,onMessage(){},publish(topic,payload,options){pub.push({topic,data:JSON.parse(payload),options})},isConnected:()=>true};
    client.on('message',mqtt.onMessage);
    const ext=new MFR({zhController:controller,resolveEntity:()=>entity},mqtt,null,(_e,p)=>native.push(p),null,null,null,null,
        {get:()=>({mqtt:{base_topic:'trial'}})},{debug(){},info(){},warn(){}});
    ext.confirmationOutbox.path=join(dir,'confirmations.json');
    ext.accessOutbox.path=join(dir,'access.json');
    t.after(async()=>{await ext.nativePublishTail;await ext.stop();await rm(dir,{recursive:true,force:true})});
    await ext.start();
    const frame={profileId:0,clusterId:0xfa0,sourceEndpoint:0,destinationEndpoint:0,options:0};
    const rx=(hex,overrides={},sender=networkAddress)=>adapter.ezsp.emit('zdoResponse',{...frame,...overrides},sender,Buffer.from(hex,'hex'));
    return {ext,adapter,rx,pub,native,dev,entity};
}
test('real extension + Ember callback: 78 frames, heartbeat, dedup, no radio TX or false alarm/battery/RTC',async t=>{
    const f=await fixture(t);
    for(const hex of samples)f.rx(hex);
    f.rx(samples[0]); // identical repeat inside dedup window
    f.rx('43240000');
    f.rx('43240000');
    f.rx('6b23000a00000000000801000101',{clusterId:1});
    f.rx('43240000',{},networkAddress+1);
    f.rx('43240000',{options:0x8000});
    await f.ext.nativePublishTail;
    const access=f.pub.filter(x=>x.topic==='intelbras_mfr/events'&&x.data.event==='access');
    const pos=f.pub.filter(x=>x.topic==='intelbras_mfr/events'&&x.data.event==='lock_state');
    const obs=f.pub.filter(x=>x.topic==='intelbras_mfr/mfr7000_observation');
    assert.equal(access.length,9);
    assert.equal(pos.length,17);
    assert.equal(obs.filter(x=>x.data.event==='heartbeat').length,1);
    assert.equal(obs.filter(x=>x.data.event==='incorrect_pin').length,1);
    assert.equal(obs.filter(x=>x.data.event==='battery_candidate').length,17);
    assert.equal(f.native.at(-1).mfr_lock_state,'locked');
    assert.ok(f.native.some(x=>x.mfr_last_access_method==='rfid'));
    assert.ok(f.native.every(x=>!('battery' in x)));
    assert.ok(f.native.filter(x=>x.mfr_lock_state).every(x=>x.lock_state===x.mfr_lock_state && x.state===(x.mfr_lock_state==='locked'?'LOCK':'UNLOCK')));
    assert.ok(!f.pub.some(x=>/security_alert|battery_reported|clock_observation|registry_confirmed/.test(x.topic)));
    assert.equal(f.ext.accessOutbox.rows.size,0);
    assert.equal(f.ext.defaultRspStats.scheduled,0);
    assert.equal(f.adapter.frames.length,0);
});
test('even stale enabled native option and explicit arm/direct transport cannot transmit',async t=>{
    const f=await fixture(t);
    await assert.rejects(f.ext.bridge.arm({ieeeAddr}),/receive-only/);
    await assert.rejects(f.ext.bridge.sendBasic({ieeeAddr,networkAddress,key:'state',value:'UNLOCK'}));
    await assert.rejects(f.ext.bridge.setVolume({ieeeAddr,networkAddress,volume:3}),/receive-only/);
    await assert.rejects(f.ext.transport.sendFrame({destination:networkAddress,sourceEndpoint:0,transactionId:1,data:Buffer.alloc(17)}),/receive-only/);
    await assert.rejects(f.ext.bridge.mfr7000VolumeTrial({ieeeAddr,networkAddress,volume:3,mode:'plaintext'}),/requires enabled option/);
    f.ext.scheduleMcaDefaultResponse(networkAddress,1);
    assert.equal(f.ext.defaultRspStats.scheduled,0);
    assert.equal(f.adapter.frames.length,0);
});

// TX probes are synthetic, use the exact fixed volume encoder, and never actuate locks.
for(const mode of ['plaintext','aes_cbc']) {
    test('explicit '+mode+' volume probe sends once and observes separate delivery/echo',async t=>{
        const f=await fixture(t);
        f.entity.options.mfr7000_volume_trial=true;
        const args={ieeeAddr,networkAddress,mode,volume:3};
        const result=await f.ext.bridge.mfr7000VolumeTrial(args);
        assert.deepEqual(result,{transportAccepted:true,applicationConfirmed:false});
        assert.equal(f.adapter.frames.length,1);
        const [type,destination,frame,tag,data]=f.adapter.frames[0];
        assert.equal(type,0);assert.equal(destination,networkAddress);
        assert.equal(frame.sourceEndpoint,0);assert.equal(frame.destinationEndpoint,0);
        assert.equal(frame.profileId,0);assert.equal(frame.clusterId,0xfa0);
        assert.ok(tag>=128&&tag<=255);assert.equal(data.length,mode==='plaintext'?9:17);
        if(mode==='plaintext')assert.equal(data.subarray(1).toString('hex'),'040005d304000103');
        assert.equal(f.native.length,0);
        f.adapter.ezsp.emit('messageSent',0,type,destination,{...frame,sequence:1},tag);
        f.rx('44050005d304000103');
        await f.ext.nativePublishTail;
        const reports=f.pub.filter(x=>x.topic==='intelbras_mfr/mfr7000_volume_trial').map(x=>x.data);
        assert.deepEqual(reports.map(x=>x.event),['submitting','transport_accepted','delivery_callback','volume_echo_observed']);
        assert.equal(reports.at(-1).matches_request,true);
        assert.ok(reports.every(x=>x.application_confirmed===false));
        assert.equal(f.native.at(-1).mfr_volume_reported,3);
        await assert.rejects(f.ext.bridge.mfr7000VolumeTrial(args),/wait 45 seconds/);
        await assert.rejects(f.ext.bridge.remoteUnlock({ieeeAddr,networkAddress}),/receive-only/);
        assert.equal(f.adapter.frames.length,1);
    });
}
test('invalid mode or volume, wrong target, and disabled option never submit',async t=>{
    const f=await fixture(t);
    const args={ieeeAddr,networkAddress,mode:'plaintext',volume:3};
    f.entity.options.mfr7000_volume_trial=true;
    for(const changes of [{mode:'auto'},{volume:6},{networkAddress:networkAddress+1},{ieeeAddr:'0x0000000000000000'}])
        await assert.rejects(f.ext.bridge.mfr7000VolumeTrial({...args,...changes}));
    f.entity.options.mfr7000_volume_trial=false;
    await assert.rejects(f.ext.bridge.mfr7000VolumeTrial(args));
    assert.equal(f.adapter.frames.length,0);
});

// Test the real converter's dispatch and expose definitions without installing Z2M.
// The dependency stub checks declared metadata, not the physical frontend rendering.
test('volume trial exposes two SET-only controls exclusively when opted in',async()=>{
    const source=await readFile(new URL('../zigbee2mqtt/external_converters/intelbras_mfr.mjs',import.meta.url),'utf8');
    const importLine="import {presets as e, access as ea} from 'zigbee-herdsman-converters/lib/exposes';";
    assert.ok(source.includes(importLine));
    // Use a fluent, self-returning proxy for expose builder methods.
    const mock=`
const ea={STATE:1,SET:2,STATE_SET:3};
const e=new Proxy({}, {get:(_target,type)=>(property,access,values)=>{
    const obj={type,property,name:property,access,values};
    const proxy=new Proxy(obj,{get:(target,k)=>k in target?target[k]:(...args)=>{target[k+'Args']=args;return proxy;}});
    return proxy;
}});
`;
    const {default:defs}=await import('data:text/javascript;base64,'+Buffer.from(source.replace(importLine,mock)).toString('base64'));
    const mfr=defs.find(d=>d.fingerprint[0].modelID==='LC0001');
    const enabled={mfr7000_volume_trial:true};
    const props=['mfr7000_volume_plaintext','mfr7000_volume_aes_cbc'];
    assert.ok(mfr.exposes(null,{}).every(x=>!props.includes(x.property)));
    const controls=mfr.exposes(null,enabled).filter(x=>props.includes(x.property));
    assert.deepEqual(controls.map(x=>x.property),props);
    for(const control of controls){
        assert.equal(control.access,2);
        assert.deepEqual(control.values,['0','1','2','3','4','5']);
    }
    const previous=globalThis.__INTELBRAS_MFR_APS_BRIDGE__;
    const calls=[];
    globalThis.__INTELBRAS_MFR_APS_BRIDGE__={mfr7000VolumeTrial:async args=>{calls.push(args);return {transportAccepted:true}}};
    try{
        const converter=mfr.toZigbee.find(x=>x.key.includes(props[0]));
        const meta={device:{ieeeAddr,networkAddress},options:enabled};
        assert.equal(await converter.convertSet(null,props[0],'3',meta),undefined);
        assert.equal(await converter.convertSet(null,props[1],'2',meta),undefined);
        assert.deepEqual(calls.map(x=>[x.mode,x.volume]),[['plaintext',3],['aes_cbc',2]]);
        await assert.rejects(converter.convertSet(null,props[0],'6',meta));
        await assert.rejects(converter.convertSet(null,props[1],'2',{...meta,options:{}}));
        assert.equal(calls.length,2);
        for(const other of defs.filter(x=>x!==mfr)){
            assert.ok(other.exposes(null,enabled).every(x=>!props.includes(x.property)));
        }
    }finally{globalThis.__INTELBRAS_MFR_APS_BRIDGE__=previous;}
});
