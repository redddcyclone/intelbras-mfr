import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {mkdtemp,rm,readFile,stat} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {codec,protocolForProfile,encodeMfr7000Volume,encodeMfr7000RemoteTrial,encodeMfr7000ClockTrial,encodeMfr7000AuthorizationTrial,encodeMfr7000AuthorizedControl} from '../zigbee2mqtt/external_extensions/intelbras_mfr/codec.mjs';
import MFR from '../zigbee2mqtt/external_extensions/intelbras_mfr/main.mjs';
import {MODEL_PROFILES,modelProfile} from '../zigbee2mqtt/external_extensions/intelbras_mfr/models.mjs';
import {decodeCbcInbound,cbcCodec} from '../zigbee2mqtt/external_extensions/intelbras_mfr/codec-cbc.mjs';
import {decodeMfr7000,validateMfr7000Outbound} from '../zigbee2mqtt/external_extensions/intelbras_mfr/codec-lc0001.mjs';
import {createHash,createDecipheriv} from 'node:crypto';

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
    assert.deepEqual(counts,{fingerprint:2,dp08:17,state_correlation:17,state2f:17,battery_candidate:17,inside:4,administrator_pin:2,incorrect_pin:1,rfid:1});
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
        '6b23000a00000000000801000102','6d0500052f04000102','1c0500050904000103','1c0500050904000104',
        '6e0500080a02000400000065','6e0500080a02000300000064','00050005d300000103','00050005d304000106','00050005d304000203','00050005d304000103','000500051304000104']){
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
const useZStack=process.env.MFR_TEST_TRANSPORT==='zstack';
class ZStackAdapter {
    constructor(){
        this.frames=[];this.id=0;this.znp=new EventEmitter();this.znp.transport=new EventEmitter();
        this.queue={execute:fn=>Promise.resolve().then(fn)};
        this.znp.request=async(subsystem,command,p)=>{
            if(command==='dataRequest'){
                assert.equal(subsystem,4);assert.equal(p.destendpoint,0);assert.equal(p.len,p.data.length);
                assert.equal(p.clusterid,0xfa0);assert.equal(p.srcendpoint,0);assert.equal(p.options,0x10);
                this.frames.push([0,p.dstaddr,{profileId:0,clusterId:p.clusterid,sourceEndpoint:p.srcendpoint,
                    destinationEndpoint:p.destendpoint,options:0x40},p.transid,p.data]);
            }
            return {payload:{status:0}};
        };
    }
    nextTransactionID(){return this.id=(this.id+1)&255;}
    checkInterpanLock(){}
}
function znpRx(adapter,hex,overrides,sender){
    // ZNP ZDO_MSG_CB_INCOMING: source, broadcast, cluster, security,
    // sequence, MAC destination, then message contents without sequence.
    const aps=Buffer.from(hex,'hex'),p=Buffer.alloc(9+aps.length-1);
    p.writeUInt16LE(sender,0);p.writeUInt16LE(overrides.clusterId??0xfa0,3);p[6]=aps[0];aps.subarray(1).copy(p,9);
    const frame=Buffer.concat([Buffer.from([0xfe,p.length,0x45,0xff]),p,Buffer.alloc(1)]);
    for(let i=1;i<frame.length-1;i++)frame[frame.length-1]^=frame[i];
    adapter.znp.transport.emit('data',frame.subarray(0,3));
    adapter.znp.transport.emit('data',frame.subarray(3));
}
async function fixture(t){
    const dir=await mkdtemp(join(tmpdir(),'mfr7000-passive-'));
    const adapter=useZStack?new ZStackAdapter():new EmberAdapter(),dev={ieeeAddr,networkAddress,modelID:modelId,manufacturerName:'REXENSE'};
    const entity={options:{mfr_basic_controls:true}},client=new EventEmitter(),pub=[],native=[];
    const controller={adapter,getDevices:()=>[dev],getDeviceByIeeeAddr:a=>a===ieeeAddr?dev:null};
    let lastRequest;
    const mqtt={client,onMessage(_topic,payload){const {method,args}=JSON.parse(payload.toString());lastRequest=ext.bridge[method](args);},publish(topic,payload,options){pub.push({topic,data:JSON.parse(payload),options})},isConnected:()=>true};
    client.on('message',mqtt.onMessage);
    const ext=new MFR({zhController:controller,resolveEntity:()=>entity},mqtt,null,(_e,p)=>native.push(p),null,null,null,null,
        {get:()=>({mqtt:{base_topic:'trial'}})},{debug(){},info(){},warn(){}});
    ext.mfr3000v.confirmationOutbox.path=join(dir,'confirmations.json');
    ext.accessOutbox.path=join(dir,'access.json');
    ext.lc0001.authorizationStore.path=join(dir,'authorization.json');
    ext.lc0001.managedAuthorization.store.path=join(dir,'managed-authorization.json');
    ext.lc0001.credentialStore.path=join(dir,'credentials.json');
    ext.lc0001.managedCredentials.store.path=join(dir,'managed-credentials.json');
    ext.lc0001.temporaryStore.path=join(dir,'temporary.json');
    ext.lc0001.dynamicStore.path=join(dir,'dynamic.json');
    ext.lc0001.resetReconciliation.store.path=join(dir,'reset-fence.json');
    t.after(async()=>{await ext.nativePublishTail;await ext.stop();await rm(dir,{recursive:true,force:true})});
    await ext.start();
    const frame={profileId:0,clusterId:0xfa0,sourceEndpoint:0,destinationEndpoint:0,options:0};
    const rx=(hex,overrides={},sender=networkAddress)=>{
        if(useZStack){
            // ZNP raw callback does not expose APS fragmentation flags.
            if(overrides.options)return;
            znpRx(adapter,hex,overrides,sender);
        }else adapter.ezsp.emit('zdoResponse',{...frame,...overrides},sender,Buffer.from(hex,'hex'));
    };
    const confirm=(status,type,destination,frame,tag)=>{
        if(useZStack){
            assert.equal(type,0);assert.equal(destination,networkAddress);
            adapter.znp.emit('received',{subsystem:4,command:{name:'dataConfirm'},
                payload:{endpoint:frame.sourceEndpoint,transid:tag,status:status===0x41?0xf0:status}});
        }else adapter.ezsp.emit('messageSent',status,type,destination,frame,tag);
    };
    const packet=(method,args,flags={cmd:'publish',retain:false,dup:false})=>{
        client.emit('message','trial/lock/set',Buffer.from(JSON.stringify({method,args})),flags);
        return lastRequest;
    };
    return {ext,adapter,rx,confirm,pub,native,dev,entity,packet};
}
test('real extension + selected coordinator callback: 78 frames, heartbeat, dedup, no radio TX or false alarm/battery/RTC',async t=>{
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
    assert.equal(f.ext.accessOutbox.rows.size,9);
    assert.equal(f.ext.mfr3000v.defaultRspStats.scheduled,0);
    assert.equal(f.adapter.frames.length,0);
});
test('even stale enabled native option and explicit arm/direct transport cannot transmit',async t=>{
    const f=await fixture(t);
    await assert.rejects(f.ext.bridge.arm({ieeeAddr}),/receive-only/);
    await assert.rejects(f.ext.bridge.sendBasic({ieeeAddr,networkAddress,key:'state',value:'UNLOCK'}));
    await assert.rejects(f.ext.bridge.setVolume({ieeeAddr,networkAddress,volume:3}),/receive-only/);
    await assert.rejects(f.ext.transport.sendFrame({destination:networkAddress,sourceEndpoint:0,transactionId:1,data:Buffer.alloc(17)}),/receive-only/);
    await assert.rejects(f.ext.bridge.mfr7000VolumeTrial({ieeeAddr,networkAddress,volume:3,mode:'plaintext'}),/requires enabled option/);
    f.ext.mfr3000v.scheduleMcaDefaultResponse(networkAddress,1);
    assert.equal(f.ext.mfr3000v.defaultRspStats.scheduled,0);
    assert.equal(f.adapter.frames.length,0);
});

// TX probes are synthetic, use the exact fixed volume encoder, and never actuate locks.
for(const mode of ['plaintext']) {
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
        assert.ok(tag>=(useZStack?0:128)&&tag<=255);assert.equal(data.length,9);
        assert.equal(data.subarray(1).toString('hex'),'0400051304000103');
        assert.equal(frame.options&0x0040,0x0040);
        assert.equal(f.native.length,0);
        f.confirm(0,type,destination,{...frame,sequence:1},tag);
        f.rx('44050005d304000103'); // obsolete opcode must not count as an echo
        f.rx('450500051304000103');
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
    for(const changes of [{mode:'auto'},{mode:'aes_cbc'},{volume:4},{volume:6},{networkAddress:networkAddress+1},{ieeeAddr:'0x0000000000000000'}])
        await assert.rejects(f.ext.bridge.mfr7000VolumeTrial({...args,...changes}));
    f.entity.options.mfr7000_volume_trial=false;
    await assert.rejects(f.ext.bridge.mfr7000VolumeTrial(args));
    assert.equal(f.adapter.frames.length,0);
});

// Test the real converter's dispatch and expose definitions without installing Z2M.
// The dependency stub checks declared metadata, not the physical frontend rendering.
test('volume trial exposes one SET-only control exclusively when opted in',async()=>{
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
    assert.ok(mfr.options.some(x=>x.property==='mfr_time_zone'&&x.type==='text'));
    assert.ok(defs.filter(x=>x!==mfr).every(x=>!x.options.some(o=>o.property==='mfr_time_zone'||o.property==='mfr7000_managed_remote')));
    const props=['mfr7000_volume_plaintext'];
    assert.ok(mfr.exposes(null,enabled).every(x=>x.property!=='mfr7000_volume_aes_cbc'));
    assert.ok(mfr.exposes(null,{}).every(x=>!props.includes(x.property)));
    const controls=mfr.exposes(null,enabled).filter(x=>props.includes(x.property));
    assert.deepEqual(controls.map(x=>x.property),props);
    for(const control of controls){
        assert.equal(control.access,2);
        assert.deepEqual(control.values,['0','1','2','3']);
    }
    const previous=globalThis.__INTELBRAS_MFR_APS_BRIDGE__;
    const calls=[];
    globalThis.__INTELBRAS_MFR_APS_BRIDGE__={mfr7000VolumeTrial:async args=>{calls.push(args);return {transportAccepted:true}}};
    try{
        const converter=mfr.toZigbee.find(x=>x.key.includes(props[0]));
        const meta={device:{ieeeAddr,networkAddress},options:enabled};
        assert.equal(await converter.convertSet(null,props[0],'3',meta),undefined);
        await assert.rejects(converter.convertSet(null,'mfr7000_volume_aes_cbc','2',meta));
        assert.deepEqual(calls.map(x=>[x.mode,x.volume]),[['plaintext',3]]);
        await assert.rejects(converter.convertSet(null,props[0],'4',meta));
        await assert.rejects(converter.convertSet(null,props[0],'2',{...meta,options:{}}));
        assert.equal(calls.length,1);
        for(const other of defs.filter(x=>x!==mfr)){
            assert.ok(other.exposes(null,enabled).every(x=>!props.includes(x.property)));
        }
    }finally{globalThis.__INTELBRAS_MFR_APS_BRIDGE__=previous;}
});

// Public issue #4, sessions A-D. Only lock->hub proprietary frames; no TX,
// PIN digits, IEEE addresses or network keys. Retransmissions retained.
// 436 RX frames out of 994 listed APS data frames. Sources: 7443964453,
// 7444269262 and 7445068607. No hardware or network access.
const sessionRx=`
5b05000d36000009010001000500010200
5c05000d3600000901fd01000500010001
5d23000d006b145e0a0702000400000000
5e05000d3600000901fe01000503e70001
5f05000d3600000901fe01000503e70001
6023000a006b145e0b0801000101
610500053901000101
620500052f04000100
630500080a0200040000005a
6405000d36000009010001000500010200
6605000d3600000901fc01000500010100
6705000d3600000901ff01000500010100
6823000a006b145e550801000100
690500053901000100
6a0500052f04000101
6b0500080a02000400000064
6c23000d006b145e590202000400000001
6d23000a006b145e5a0801000101
6e0500053901000101
6f0500052f04000100
700500080a02000400000050
7105000d36000009010001000500020200
7205000d3600000901fd01000500020000
7305000d3600000901fe01000503e70001
7405000d3600000901fe01000503e70001
7505000d36000009010001000500020200
7605000d3600000901fd01000500020001
7705000d3600000901fe01000503e70001
7805000d3600000901fe01000503e70001
7923000a006b145eb80801000100
7a0500053901000100
7b0500052f04000101
7c0500080a0200040000005a
7d05000d3600000901fe01000503e70001
7e05000d36000009010001000500020200
7f05000d3600000901fd01000500020000
0005000d3600000901fe01000503e70001
0105000d3600000901fe01000503e70001
0205000d3600000901fe01000503e70001
0405000d36000009010001000500020200
0505000d3600000901fd01000500020005
0605000d3600000901fe01000503e70001
0705000d3600000901fe01000503e70001
0805000d36000009010001000500020200
0905000d3600000901fc01000500020100
0a05000d3600000901fd010005000201fe
0b05000d3600000901fe01000503e70001
0c05000d3600000901fe01000503e70001
0d05000d3600000901fe01000503e70001
0e05000d36000009010001000500020200
0f05000d3600000901fd01000500020002
1005000d3600000901fe01000503e70001
1105000d3600000901fe01000503e70001
1205000d3600000901fe01000503e70001
1305000d36000009030001000500040300
1405000d3600000903fc01000500040100
1505000d3600000903fc01000500040101
1605000d3600000903fc01000500040200
1705000d3600000903ff01000500040300
1923000d006b1460380102000400000004
1a23000a006b1460390801000101
1b0500053901000101
1c0500052f04000100
1d0500080a0200040000005f
1e23000a006b14603f0801000100
1f0500053901000100
200500052f04000101
210500080a02000400000064
2205000d36000009030001000500050300
2305000d3600000903fd01000500050000
2405000d3600000903fe01000503e70001
2505000d3600000903fe01000503e70001
2605000d3600000903fe01000503e70001
2705000d36000009030001000500050300
2805000d3600000903fc01000500050100
2905000d3600000903fd01000500050100
2a05000d3600000903fe01000503e70001
2b05000d3600000903fe01000503e70001
2c05000d3600000903fe01000503e70001
2d05000d36000009030001000500050300
2e05000d3600000903fd01000500050001
2f05000d3600000903fe01000503e70001
3005000d3600000903fe01000503e70001
3105000d3600000903fe01000503e70001
3205000d36000009030001000500050300
3305000d3600000903fc01000500050100
3405000d3600000903fc01000500050101
3505000d3600000903fc01000500050101
3605000d3600000903fc01000500050101
3705000d3600000903fc01000500050100
3805000d3600000903fc01000500050200
3905000d3600000903ff01000500050300
3a05000d36000009020001000500020100
3b05000d3600000902ff01000500020100
3d23000d006b1461b70502000400000002
3e23000a006b1461b80801000101
3f0500053901000101
410500080a0200040000005f
4205000d36000009020001000500030100
4305000d3600000902fd01000500030100
4405000d3600000902fe01000503e70001
4505000d36000009020001000500030100
4605000d3600000902fd01000500030101
4705000d3600000902fe01000503e70001
4805000d3600000902fe01000503e70001
4905000d36000009020001000500030100
4a05000d3600000902fd01000500030100
4b05000d3600000902fe01000503e70001
4c05000d3600000902fe01000503e70001
4d05000d3600000902fe01000503e70001
4e05000d36000009020001000500030100
4f05000d3600000902fd01000500030108
5005000d3600000902fe01000503e70001
5105000d3600000902fe01000503e70001
5205000d3600000902fe01000503e70001
5323000a006b1462880801000100
540500053901000100
550500052f04000101
560500080a02000400000064
570500050904000102
5805000d36000009030001000500060300
5905000d3600000903fe01000503e70001
5a05000d36000009030001000500060300
5b05000d3600000903fc01000500060100
5c05000d3600000903fe01000503e70001
6723000d006b1466000702000400000000
6823000a006b1466010801000101
690500053901000101
6a0500052f04000100
6b0500080a02000400000064
6c05000d370000090100010005000101ff
6d23000a006b1466200801000100
6e0500053901000100
6f0500052f04000101
700500080a0200040000005a
710500050904000101
7205000d370000090300010005000401ff
7323000d006b14665a0102000400000005
7423000a006b14665b0801000101
750500053901000101
760500052f04000100
770500080a0200040000005f
7805000d370000090300010005000501ff
7923000a006b1466790801000100
7a0500053901000100
7b0500052f04000101
7c0500080a02000400000064
7d0500050904000100
7f05000d37000009020001000500020100
0023000d006b1466c90502000400000002
0123000a006b1466ca0801000101
020500053901000101
030500052f04000100
040500080a0200040000005a
0505000d370000090200010005000201ff
0623000a006b14670b0801000100
070500053901000100
080500052f04000101
090500080a02000400000064
0a0500050904000102
0b05000d36000009010001000600010200
0c05000d3600000901fc01000600010100
0d05000d3600000901ff01000600010100
0e05000d36000009030001000600040300
0f05000d3600000903fc01000600040100
1005000d3600000903fc01000600040200
1105000d3600000903fc01000600040201
1205000d3600000903fc01000600040201
1305000d3600000903ff01000600040300
1405000d36000009020001000600020100
1505000d3600000902ff01000600020100
1605000d36000009010001000600020200
1705000d3600000901fc01000600020100
1805000d3600000901ff01000600020100
1a05000d370000090100010006000101ff
1b05000d370000090100010006000201ff
1c05000d370000090300010006000401ff
1d05000d370000090200010006000201ff
1e05000d37000009000001000603e700ff
1f05000d36000009010001000500010200
2005000d3600000901fc01000500010100
2105000d3600000901ff01000500010100
2205000d36000009020001000500020100
2305000d3600000902ff01000500020100
2405000d370000090100010005000101ff
2505000d370000090200010005000201ff
2605000d37000009000001000503e700ff
2705000b1800000700020001000101
2823000d006b1468ae0302000400000001
2923000a006b1468af0801000101
2a0500053901000101
2b0500052f04000100
2c0500080a02000400000050
2d23000a006b1468c00801000100
2e0500053901000100
2f0500052f04000101
300500080a0200040000005a
3123000d006b1468c60702000400000000
3223000a006b1468c70801000101
330500053901000101
340500052f04000100
350500080a02000400000064
3623000a006b1468c80801000100
370500053901000100
380500052f04000101
390500080a0200040000005a
3a0500050904000101
3b0500050904000101
3c0500050904000101
3d23000d006b1468dd0702000400000000
3e23000a006b1468de0801000101
3f0500053901000101
400500052f04000100
410500080a0200040000005a
4223000a006b1468e60801000100
430500053901000100
440500052f04000101
450500080a02000400000055
4705000b1800000700030001000101
4823000d006b1469310702000400000000
4923000a006b1469310801000101
4a0500053901000101
4b0500052f04000100
4c0500080a02000400000064
4d23000a006b1469330801000100
4e0500053901000100
4f0500052f04000101
500500080a0200040000005a
5105000b1900000700030001000101
52240000
5305000730000003000001
5e23000d006b146ba20702000400000000
5f23000a006b146ba30801000101
600500053901000101
610500052f04000100
620500080a02000400000064
6323000a006b146ba50801000100
640500053901000100
650500052f04000101
660500080a0200040000005f
6705000b1800000720010001000101
680500050904000101
690500050904000101
6a23000d006b146c1f0302000400000001
6b23000a006b146c200801000101
6c0500053901000101
6d0500052f04000100
6e0500080a02000400000050
6f23000a006b146c350801000100
700500053901000100
710500052f04000101
720500080a0200040000005a
7323000d006b146c3a0302000400000001
7423000a006b146c3b0801000101
750500053901000101
760500052f04000100
770500080a0200040000004b
7823000a006b146c490801000100
790500053901000100
7a0500052f04000101
7b0500080a0200040000005a
7c05000b1a00000720010001000101
7e05000b1a00000720010001000101
7f05000b1a00000720010001000101
0005000b1a00000720010001000101
0105000b1a00000720010001000101
0105000b1a00000720010001000101
0223000d006b146cf30702000400000000
0323000a006b146cf40801000101
040500053901000101
050500052f04000100
060500080a02000400000064
0723000a006b146cf60801000100
080500053901000100
090500052f04000101
0a0500080a0200040000005f
0b05000b1900000720010001000101
0c0500050904000101
0d05000b1800000720020001000101
0e0500050904000101
0f23000d006b146dd70202000400000000
1023000a006b146dd80801000101
110500053901000101
120500052f04000100
130500080a0200040000004b
1423000a006b146ddf0801000100
150500053901000100
160500052f04000101
170500080a02000400000064
1923000d006b146e0c0702000400000000
1a23000a006b146e0c0801000101
1b0500053901000101
1c0500052f04000100
1e23000a006b146e3b0801000100
1f0500053901000100
200500052f04000101
210500080a0200040000005a
2223000d006b146e3c0702000400000000
2323000a006b146e3d0801000101
240500053901000101
250500052f04000100
260500080a0200040000005a
2723000a006b146e5e0801000100
280500053901000100
290500052f04000101
2a0500080a0200040000005a
2b23000d006b146e630302000400000001
2c23000a006b146e640801000101
2d0500053901000101
2e0500052f04000100
2f0500080a0200040000004b
3023000a006b146e760801000100
310500053901000100
320500052f04000101
330500080a02000400000064
3423000d006b146e770702000400000000
3523000a006b146e780801000101
360500053901000101
370500052f04000100
380500080a0200040000005a
3923000a006b146e800801000100
3a0500053901000100
3b0500052f04000101
3c0500080a02000400000055
3d23000d006b146e870702000400000000
3e23000a006b146e870801000101
3f0500053901000101
400500052f04000100
400500052f04000100
4123000a006b146ea20801000100
420500053901000100
430500052f04000101
4505000730000003000001
4605000731000003000001
4605000731000003000001
4723000a006b146ef51601000101
4823000d006b146ef52902000400000001
4923000a006b146ef60801000101
4a0500053901000101
4b0500052f04000100
4c0500080a02000400000055
4d23000a006b146efe0801000100
4e0500053901000100
4f0500052f04000101
500500080a02000400000055
5123000d006b146fb80702000400000000
5223000a006b146fb90801000101
530500053901000101
540500052f04000100
550500080a02000400000064
5623000a006b146fbb0801000100
570500053901000100
580500052f04000101
590500080a02000400000064
5a23000a006b146fbd0801000100
5b0500053901000100
5c0500052f04000101
5d0500080a0200040000005a
5f23000d006b1470cf0702000400000000
6023000a006b1470d00801000101
610500053901000101
620500052f04000100
630500080a02000400000064
6423000a006b1470d20801000100
650500053901000100
660500052f04000101
670500080a0200040000005a
680500050904000101
6923000d006b1470d90702000400000000
6a23000a006b1470da0801000101
6b0500053901000101
6c0500052f04000100
6d0500080a0200040000005a
6e23000a006b1470e20801000100
6f0500053901000100
700500052f04000101
710500080a02000400000055
710500080a02000400000055
7323000d006b1474680702000400000000
7423000a006b1474690801000101
750500053901000101
760500052f04000100
770500080a02000400000064
7823000a006b14746a0801000100
790500053901000100
7a0500052f04000101
7b0500080a0200040000005a
7cc1000100
7d23000d006b1474890402000400000001
7e23000a006b14748a0801000101
7f0500053901000101
000500052f04000100
010500080a02000400000050
0223000a006b1474990801000100
030500053901000100
040500052f04000101
050500080a02000400000064
060500050904000101
09c1000100
0a23000d006b1475b90402000400000001
0b23000a006b1475ba0801000101
0c0500053901000101
0d0500052f04000100
0e0500080a0200040000004b
0f23000a006b1475bd0801000100
100500053901000100
110500052f04000101
120500080a0200040000005a
1323000d006b1475c60402000400000001
1423000a006b1475c70801000101
150500053901000101
160500052f04000100
170500080a0200040000004b
1823000a006b1475cc0801000100
190500053901000100
1a0500052f04000101
1b0500080a0200040000005a
1c23000d006b1477450702000400000000
1d23000a006b1477450801000101
1e0500053901000101
1f0500052f04000100
200500080a02000400000064
2123000a006b1477490801000100
220500053901000100
230500052f04000101
240500080a02000400000055
250500050904000101
2623000d006b1477510702000400000000
2723000a006b1477520801000101
280500053901000101
290500052f04000100
2a0500080a02000400000055
2b23000a006b14775a0801000100
2c0500053901000100
2d0500052f04000101
2e0500080a02000400000055
`.trim().split(/\s+/);
test('sessions A-D: all 436 captured proprietary RX envelopes decode as observations',()=>{
    assert.equal(sessionRx.length,436);
    const counts={};
    for(const hex of sessionRx){
        const r=decode(hex);assert.equal(r.reason,'ok',hex);
        assert.equal(r.decoded.events.length,1,hex);
        assert.equal(r.decoded.clockLocalSeconds,null);
        assert.equal(r.decoded.credentialId,null);
        const key=r.decoded.format===0x23?'23/'+r.decoded.tlvTypes[0].toString(16):r.decoded.format===5?'05/'+r.decoded.type.toString(16):r.decoded.format.toString(16);
        counts[key]=(counts[key]||0)+1;
    }
    assert.deepEqual(counts,{'05/36':108,'23/7':17,'23/8':63,'05/39':63,'05/2f':63,'05/a':61,'23/2':2,'23/1':2,'23/5':2,'05/9':14,'05/37':13,'05/18':4,'23/3':4,'05/19':2,'24':1,'05/30':2,'05/1a':6,'05/31':2,'23/16':1,'23/29':1,'c1':2,'23/4':3});
});
test('UTC timestamps and administrative replies do not imply confirmed operations',()=>{
    const r=decode('6a23000d006b146c1f0302000400000001').decoded;
    assert.equal(new Date(r.clockUtcSeconds*1000).toISOString(),'2026-12-05T19:55:11.000Z');
    assert.deepEqual(r.events[0],{event:'access',method:'temporary_pin',access_ref_be32:1});
    assert.equal(decode('7f05000d37000009020001000500020100').decoded.events[0].status,0);
    assert.equal(decode('7cc1000100').decoded.events[0].event,'dynamic_pin_observation');
    assert.equal(decode('440500051304000103').decoded.events[0].event,'volume_report');
    assert.equal(decode('440500051304000104').decoded,null);
});

test('MFR 7000 exact four volume levels; old AES probe and out-of-range values rejected',()=>{
    for(const volume of [0,1,2,3]){
        const data=encodeMfr7000Volume({ieeeAddr,volume,mode:'plaintext'});
        assert.equal(data.subarray(1).toString('hex'),'040005130400010'+volume);
    }
    for(const volume of [-1,4,5,1.5,'1'])assert.throws(()=>encodeMfr7000Volume({ieeeAddr,volume,mode:'plaintext'}));
    assert.throws(()=>encodeMfr7000Volume({ieeeAddr,volume:1,mode:'aes_cbc'}));
});

test('MFR 7000 remote trial requires fresh MQTT, explicit option, exact target and valid action',async t=>{
    const f=await fixture(t);
    const args={ieeeAddr,networkAddress,value:0};
    await assert.rejects(f.packet('mfr7000RemoteTrial',args),/requires enabled option/);
    f.entity.options.mfr7000_remote_trial=true;
    await assert.rejects(f.ext.bridge.mfr7000RemoteTrial(args),/fresh non-retained MQTT/);
    for(const flags of [{cmd:'publish',retain:true,dup:false},{cmd:'publish',retain:false,dup:true},{cmd:'publish',retain:false}]){
        await assert.rejects(f.packet('mfr7000RemoteTrial',args,flags),/fresh non-retained MQTT/);
    }
    for(const changes of [{value:2},{value:'0'},{networkAddress:networkAddress+1},{ieeeAddr:'0x0000000000000000'}])
        await assert.rejects(f.packet('mfr7000RemoteTrial',{...args,...changes}));
    assert.equal(f.adapter.frames.length,0);
});
for(const value of [0,1]){
    test('explicit remote trial '+value+' sends one fixed frame and keeps confirmation distinct',async t=>{
        const f=await fixture(t);
        f.entity.options.mfr7000_remote_trial=true;
        f.entity.options.mfr7000_volume_trial=true;
        const args={ieeeAddr,networkAddress,value};
        assert.deepEqual(await f.packet('mfr7000RemoteTrial',args),{transportAccepted:true,applicationConfirmed:false});
        assert.equal(f.adapter.frames.length,1);
        const [type,destination,frame,tag,data]=f.adapter.frames[0];
        assert.equal(data.length,21);
        assert.deepEqual(data,Buffer.concat([data.subarray(0,1),encodeMfr7000RemoteTrial(args).subarray(1)]));
        assert.equal(frame.profileId,0);assert.equal(frame.clusterId,0xfa0);
        assert.equal(frame.sourceEndpoint,0);assert.equal(frame.destinationEndpoint,0);
        assert.equal(frame.options&0x40,0x40);assert.equal(destination,networkAddress);
        assert.equal(f.native.length,0);
        f.confirm(0,type,destination,{...frame,sequence:1},tag);
        f.rx('4405000730000003000001'); // other opcode is not a 31 reply
        f.rx('4505000731000003030001');
        f.rx('4605000731000003000001');
        f.rx('4723000a0000000000080100010'+value);
        await f.ext.nativePublishTail;
        const reports=f.pub.filter(x=>x.topic==='intelbras_mfr/mfr7000_remote_trial').map(x=>x.data);
        assert.deepEqual(reports.map(x=>x.event),['submitting','transport_accepted','delivery_callback','remote_reply_observed','remote_reply_observed','actuator_state_observed']);
        assert.equal(reports[3].known_success_shape,false);
        assert.equal(reports[4].known_success_shape,true);
        assert.equal(reports[5].matches_request,true);
        assert.ok(reports.every(x=>x.application_confirmed===false));
        assert.equal(f.native.at(-1).mfr_lock_state,value===1?'unlocked':'locked');
        await assert.rejects(f.packet('mfr7000RemoteTrial',{...args,value:1-value}),/wait 45 seconds/);
        await assert.rejects(f.ext.bridge.mfr7000VolumeTrial({ieeeAddr,networkAddress,mode:'plaintext',volume:1}),/wait 45 seconds/);
        await assert.rejects(f.ext.bridge.remoteUnlock({ieeeAddr,networkAddress}),/receive-only/);
        assert.equal(f.adapter.frames.length,1);
    });
}

// The actual rejected RX05/31 and RX23/16 shape from issue #4 (epoch substituted).
test('remote refusal is diagnostic only; DP16 accepts both boolean values',async t=>{
    const f=await fixture(t);
    const args={ieeeAddr,networkAddress,value:1};
    f.entity.options.mfr7000_remote_trial=true;
    await f.packet('mfr7000RemoteTrial',args);
    f.rx('1505000731000003030001');
    f.rx('1623000a006b15c3601601000100');
    await f.ext.nativePublishTail;
    const reports=f.pub.filter(x=>x.topic==='intelbras_mfr/mfr7000_remote_trial').map(x=>x.data);
    assert.deepEqual(reports.map(x=>x.event),['submitting','transport_accepted','remote_reply_observed','remote_result_observed']);
    assert.equal(reports[2].known_refusal_shape,true);
    assert.equal(reports[3].value,0);
    assert.ok(reports.every(x=>x.application_confirmed===false));
    assert.equal(f.native.length,0);
    assert.equal(f.adapter.frames.length,1);
    assert.equal(decode('1723000a006b15c3601601000101').decoded.events[0].value,1);
    assert.equal(decode('1723000a006b15c3601601000102').decoded,null);
});
test('clock codec encodes UTC and explicit local epoch without AES or trailer',()=>{
    const nowMs=Date.UTC(2026,11,6,21,0,0);
    const data=encodeMfr7000ClockTrial({ieeeAddr,timeZone:'America/Sao_Paulo',nowMs});
    assert.equal(data.length,12);
    assert.equal(data.subarray(1,4).toString('hex'),'240008');
    assert.equal(data.readUInt32BE(4),nowMs/1000);
    assert.equal(data.readUInt32BE(8),nowMs/1000-10800);
    assert.throws(()=>encodeMfr7000ClockTrial({ieeeAddr,timeZone:'Invalid/Zone',nowMs}));
    assert.throws(()=>encodeMfr7000ClockTrial({ieeeAddr,timeZone:'UTC',nowMs:0}));
});
test('clock trial rejects stale MQTT and invalid zones, observes UTC without claiming sync',async t=>{
    const f=await fixture(t);
    const args={ieeeAddr,networkAddress,timeZone:'America/Sao_Paulo'};
    await assert.rejects(f.packet('mfr7000ClockTrial',args),/requires enabled option/);
    f.entity.options.mfr7000_clock_trial=true;
    await assert.rejects(f.ext.bridge.mfr7000ClockTrial(args),/fresh non-retained MQTT/);
    for(const flags of [{cmd:'publish',retain:true,dup:false},{cmd:'publish',retain:false,dup:true},{cmd:'publish',retain:false}])
        await assert.rejects(f.packet('mfr7000ClockTrial',args,flags));
    await assert.rejects(f.packet('mfr7000ClockTrial',{...args,timeZone:'Invalid/Zone'}));
    await assert.rejects(f.packet('mfr7000ClockTrial',{...args,networkAddress:networkAddress+1}));
    assert.equal(f.adapter.frames.length,0);
    assert.deepEqual(await f.packet('mfr7000ClockTrial',args),{transportAccepted:true,applicationConfirmed:false});
    const [type,destination,frame,tag,data]=f.adapter.frames[0];
    assert.equal(data.length,12);
    assert.equal(data.subarray(1,4).toString('hex'),'240008');
    assert.equal(data.readUInt32BE(4)-data.readUInt32BE(8),10800);
    assert.equal(frame.options&0x40,0x40);assert.equal(frame.profileId,0);
    assert.equal(frame.sourceEndpoint,0);assert.equal(frame.destinationEndpoint,0);
    f.confirm(0,type,destination,{...frame,sequence:1},tag);
    const event=Buffer.from('6b23000a00000000000801000101','hex');
    event.writeUInt32BE(Math.floor(Date.now()/1000),5);
    f.rx(event.toString('hex'));
    await f.ext.nativePublishTail;
    const reports=f.pub.filter(x=>x.topic==='intelbras_mfr/mfr7000_clock_trial').map(x=>x.data);
    assert.deepEqual(reports.map(x=>x.event),['submitting','transport_accepted','delivery_callback','clock_observation']);
    assert.ok(Math.abs(reports[3].drift_seconds)<=2);
    assert.ok(reports.every(x=>x.application_confirmed===false));
    await assert.rejects(f.packet('mfr7000ClockTrial',args),/wait 45 seconds/);
    assert.equal(f.adapter.frames.length,1);
});

// Synthetic in-memory credentials; never real hardware, network or owner secrets.
test('authorization trial isolates two generated records, requires registration evidence and does not expose codes',async t=>{
    const f=await fixture(t);
    const args={ieeeAddr,networkAddress};
    const send=(action,flags)=>f.packet('mfr7000AuthorizationTrial',{...args,action},flags);
    await assert.rejects(send('REGISTER_A'),/requires enabled option/);
    f.entity.options.mfr7000_authorization_trial=true;
    await assert.rejects(send('REGISTER_A',{cmd:'publish',retain:true,dup:false}));
    await assert.rejects(send('REGISTER_B'),/register and validate A/);
    await assert.rejects(send('UNLOCK_A'),/unexpired locally registered/);
    assert.equal(f.adapter.frames.length,0);
    const register=async slot=>{
        await send('REGISTER_'+slot);
        const [type,destination,frame,tag,data]=f.adapter.frames.at(-1);
        assert.equal(data.length,29);
        assert.equal(data.subarray(1,11).toString('hex'),'04001930000015010001');
        assert.equal(data.readUInt32BE(15)-data.readUInt32BE(11),1800);
        assert.equal(frame.options&0x40,0x40);
        const code=data.subarray(21).toString('ascii');
        assert.match(code,/^\d{8}$/);
        f.confirm(0,type,destination,{...frame,sequence:1},tag);
        f.rx((slot==='A'?'51':'52')+'05000730000003000001');
        f.ext.lc0001.authorizationAttempt.at-=46000; // simulate elapsed guard
        return code;
    };
    const a=await register('A');
    await send('UNLOCK_A');
    assert.equal(f.adapter.frames.at(-1)[4].subarray(11,19).toString('ascii'),a);
    f.ext.lc0001.authorizationAttempt.at-=46000;
    const b=await register('B');
    assert.notEqual(a,b);
    for(const [slot,code] of [['A',a],['B',b]]){
        await send('LOCK_'+slot);
        assert.equal(f.adapter.frames.at(-1)[4].subarray(11,19).toString('ascii'),code);
        f.ext.lc0001.authorizationAttempt.at-=46000;
    }
    await assert.rejects(send('REGISTER_A'),/already attempted/);
    const record=f.ext.lc0001.authorizationRecords.get('A');
    record.end=0;
    await assert.rejects(send('UNLOCK_A'),/unexpired/);
    const logs=JSON.stringify(f.pub);
    assert.ok(!logs.includes(a)&&!logs.includes(b));
    assert.equal(f.adapter.frames.length,5);
});

test('persistent authorization trial recovers only a confirmed owner-approved record after restart; renewal keeps code',async t=>{
    const f=await fixture(t);
    f.entity.options.mfr7000_persistence_trial=true;
    const args={ieeeAddr,networkAddress};
    const send=(fixture,action)=>fixture.packet('mfr7000AuthorizationTrial',{...args,action});
    const confirm=(fixture,seq)=>{
        const [type,destination,frame,tag]=fixture.adapter.frames.at(-1);
        fixture.confirm(0,type,destination,{...frame,sequence:1},tag);
        fixture.rx(seq+'05000730000003000001');
    };
    await send(f,'REGISTER_P');
    const path=f.ext.lc0001.authorizationStore.path;
    assert.equal((await stat(path)).mode&0o777,0o600);
    assert.equal(f.ext.lc0001.authorizationStore.read().status,'pending');
    confirm(f,'63');
    const first=f.ext.lc0001.authorizationStore.read();
    assert.equal(first.status,'confirmed');
    assert.ok(f.pub.some(x=>x.data.event==='persistent_registration_saved'));
    const g=await fixture(t);
    g.ext.lc0001.authorizationStore.path=path;
    g.entity.options.mfr7000_persistence_trial=true;
    assert.equal(g.adapter.frames.length,0);
    await send(g,'UNLOCK_P');
    assert.equal(g.adapter.frames.at(-1)[4].subarray(11,19).toString('ascii'),first.code);
    g.ext.lc0001.authorizationAttempt.at-=46000;
    // Simulate elapsed real time by moving the stored original interval back together.
    g.ext.lc0001.authorizationStore.write({...first,start:first.start-60,end:first.end-60});
    await send(g,'RENEW_P');
    assert.equal(g.ext.lc0001.authorizationStore.read().status,'pending');
    confirm(g,'64');
    const renewed=g.ext.lc0001.authorizationStore.read();
    assert.equal(renewed.code,first.code);
    assert.ok(renewed.end>first.end-60);
    assert.equal(renewed.status,'confirmed');
    g.ext.lc0001.authorizationAttempt.at-=46000;
    await send(g,'LOCK_P');
    assert.equal(g.adapter.frames.at(-1)[4].subarray(11,19).toString('ascii'),first.code);
    assert.ok(!JSON.stringify([...f.pub,...g.pub]).includes(first.code));
    assert.equal(decode('6505000731000003020001').decoded.events[0].known_refusal_shape,true);
});
test('pending persistent authorization cannot actuate or silently register again after restart',async t=>{
    const f=await fixture(t);
    f.entity.options.mfr7000_persistence_trial=true;
    await f.packet('mfr7000AuthorizationTrial',{ieeeAddr,networkAddress,action:'REGISTER_P'});
    const g=await fixture(t);
    g.ext.lc0001.authorizationStore.path=f.ext.lc0001.authorizationStore.path;
    g.entity.options.mfr7000_persistence_trial=true;
    for(const action of ['REGISTER_P','RENEW_P','UNLOCK_P','LOCK_P'])
        await assert.rejects(g.packet('mfr7000AuthorizationTrial',{ieeeAddr,networkAddress,action}),/outcome uncertain/);
    assert.equal(g.adapter.frames.length,0);
});

test('credential trial enrollment progress, immediate close, deletion restricted to observed test slot',async t=>{
    const f=await fixture(t);
    const args={ieeeAddr,networkAddress,kind:3,group:5};
    const send=(action,extra={},flags)=>f.packet('mfr7000CredentialTrial',{...args,action,...extra},flags);
    await assert.rejects(send('START'),/requires enabled option/);
    f.entity.options.mfr7000_credential_trial=true;
    await assert.rejects(send('START',{}, {cmd:'publish',retain:true,dup:false}));
    await assert.rejects(send('DELETE',{slot:4}),/restricted/);
    await send('START');
    assert.equal(f.adapter.frames[0][4].subarray(1).toString('hex'),'04000b36000007030001000503e7');
    f.rx('4105000d36000009030001000500040300');
    f.rx('4205000d3600000903fc01000500040101');
    await assert.rejects(send('START'),/close the previous/);
    f.rx('4305000d3600000903ff01000500040300');
    assert.ok(f.pub.some(x=>x.data.event==='test_credential_observed'&&x.data.slot_ref===4));
    await send('CLOSE');
    assert.equal(f.adapter.frames.length,1);
    assert.ok(f.pub.some(x=>x.data.event==='already_terminal_no_tx'));
    f.ext.lc0001.credentialAttempt.at-=46000;
    await assert.rejects(send('DELETE',{slot:5}),/restricted/);
    await send('DELETE',{slot:4});
    assert.equal(f.adapter.frames[1][4].subarray(1).toString('hex'),'04000c370000080300010005000401');
    f.rx('4505000d37000009030001000500040100');
    assert.equal(f.ext.lc0001.trialCredentials.size,1);
    f.rx('4605000d370000090300010005000401ff');
    assert.equal(f.ext.lc0001.trialCredentials.size,0);
    f.ext.lc0001.credentialAttempt.at-=46000;
    await assert.rejects(send('DELETE',{slot:4}),/restricted/);
    assert.equal(f.adapter.frames.length,2);
});

test('physical fd immediately releases session; delayed CLOSE is local-only; active CLOSE still requires echo',async t=>{
    const f=await fixture(t);
    f.entity.options.mfr7000_credential_trial=true;
    const args={ieeeAddr,networkAddress,kind:1,group:5};
    const send=(action,extra={})=>f.packet('mfr7000CredentialTrial',{...args,action,...extra});
    await send('START');
    f.rx('5105000d36000009010001000500020200');
    f.rx('5205000d3600000901fd01000500020001');
    assert.equal(f.ext.lc0001.credentialSession,null);
    f.ext.lc0001.credentialAttempt.at-=24000;
    await send('CLOSE');
    assert.equal(f.adapter.frames.length,1);
    f.ext.lc0001.credentialAttempt.at-=22000;
    await send('START');
    f.rx('5305000d36000009010001000500020200');
    await send('CLOSE');
    assert.equal(f.adapter.frames[2][4].subarray(1).toString('hex'),'04000b3600000701fe01000503e7');
    f.rx('5405000d3600000901fe01000503e70001');
    assert.equal(f.ext.lc0001.credentialSession,null);
    f.ext.lc0001.credentialAttempt.at-=46000;
    await send('START');
    f.rx('5505000d36000009010001000500020200');
    f.rx('5605000d3600000901fd01000500020000');
    assert.equal(f.ext.lc0001.credentialSession,null);
});
test('credential metadata survives restart and owner-confirmed legacy test adoption never sends radio',async t=>{
    const f=await fixture(t);
    f.entity.options.mfr7000_credential_trial=true;
    const args={ieeeAddr,networkAddress,kind:1,group:5};
    await f.packet('mfr7000CredentialTrial',{...args,action:'START'});
    f.rx('6105000d36000009010001000500010200');
    f.rx('6205000d3600000901ff01000500010100');
    const path=f.ext.lc0001.credentialStore.path;
    assert.equal((await stat(path)).mode&0o777,0o600);
    const g=await fixture(t);g.ext.lc0001.credentialStore.path=path;g.entity.options.mfr7000_credential_trial=true;
    const send=(action,extra={})=>g.packet('mfr7000CredentialTrial',{...args,action,...extra});
    await assert.rejects(send('DELETE',{slot:2}),/restricted/);
    await assert.rejects(send('ADOPT_TEST',{slot:2}),/invalid/);
    await send('ADOPT_TEST',{slot:2,confirm:'OWNER_VERIFIED_TEST_CREDENTIAL'});
    assert.equal(g.adapter.frames.length,0);
    assert.equal(g.ext.lc0001.credentialStore.read().length,2);
    await send('DELETE',{slot:1});
    g.rx('6305000d370000090100010005000101ff');
    assert.deepEqual(g.ext.lc0001.credentialStore.read().map(r=>r.slot),[2]);
    assert.equal(g.adapter.frames.length,1);
});
test('missing active close reply remains uncertain until explicit owner idle review',async t=>{
    const f=await fixture(t);f.entity.options.mfr7000_credential_trial=true;
    const args={ieeeAddr,networkAddress,kind:1,group:5};
    const send=(action,extra={})=>f.packet('mfr7000CredentialTrial',{...args,action,...extra});
    await send('START');await send('CLOSE');
    await assert.rejects(send('RESET_SESSION',{confirm:'OWNER_VERIFIED_IDLE'}),/45 seconds/);
    f.ext.lc0001.credentialAttempt.at-=46000;
    await assert.rejects(send('START'),/close the previous/);
    await send('RESET_SESSION',{confirm:'OWNER_VERIFIED_IDLE'});
    assert.equal(f.adapter.frames.length,2);
    assert.equal(f.ext.lc0001.credentialSession,null);
    await send('START');
    assert.equal(f.adapter.frames.length,3);
});

test('requested clock sync without saved timezone retains manual session compatibility',async t=>{
    const f=await fixture(t);
    f.rx('43240000');
    assert.equal(f.adapter.frames.length,0);
    f.entity.options.mfr7000_auto_clock_trial=true;
    f.rx('44240000');
    assert.equal(f.adapter.frames.length,0);
    assert.ok(f.pub.some(x=>x.data.event==='clock_request_skipped'));
    f.entity.options.mfr7000_clock_trial=true;
    await f.packet('mfr7000ClockTrial',{ieeeAddr,networkAddress,timeZone:'America/Sao_Paulo'});
    f.ext.lc0001.clockAttempt.at-=46000;
    f.rx('45240000');
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(f.adapter.frames.length,2);
    assert.equal(f.adapter.frames[1][4].subarray(1,4).toString('hex'),'240008');
    assert.equal(f.adapter.frames[1][4].readUInt32BE(4)-f.adapter.frames[1][4].readUInt32BE(8),10800);
    assert.ok(f.pub.some(x=>x.data.event==='automatic_clock_submitting'));
    f.rx('46240000');
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(f.adapter.frames.length,2);
    assert.ok(f.pub.some(x=>x.data.event==='clock_request_coalesced'));
});
test('active enrollment defers requested clock and missing application reply is reported without retransmission',async t=>{
    const f=await fixture(t);
    f.entity.options.mfr7000_credential_trial=true;
    f.entity.options.mfr7000_auto_clock_trial=true;
    f.entity.options.mfr7000_clock_trial=true;
    await f.packet('mfr7000ClockTrial',{ieeeAddr,networkAddress,timeZone:'America/Sao_Paulo'});
    f.entity.options.mfr7000_clock_trial=false;
    f.ext.lc0001.clockAttempt.at-=46000;
    assert.equal(f.ext.lc0001.autoClockZone,'America/Sao_Paulo');
    await f.packet('mfr7000CredentialTrial',{ieeeAddr,networkAddress,action:'START',group:5,kind:1});
    f.rx('47240000');
    assert.equal(f.adapter.frames.length,2);
    assert.ok(f.ext.lc0001.clockRequest,'valid request must remain pending during enrollment');
    f.ext.lc0001.credentialAttempt.at-=11000;
    f.ext.lc0001.checkCredentialReply();
    f.ext.lc0001.checkCredentialReply();
    assert.equal(f.pub.filter(x=>x.data.event==='application_reply_timeout').length,1);
    assert.ok(f.ext.lc0001.credentialSession);
    await f.ext.lc0001.pumpClockRequest();
    assert.equal(f.adapter.frames.length,2);
    f.rx('4805000d3600000901fd01000500010000');
    assert.equal(f.ext.lc0001.credentialSession,null);
    await f.ext.lc0001.pumpClockRequest();
    assert.equal(f.adapter.frames.length,3);
    assert.equal(f.adapter.frames[2][4][1],0x24);
});

test('temporary trial: captured OTP/create/delete and scheduled edit envelopes, local-only secret and bounded cleanup',async t=>{
    const f=await fixture(t);
    f.entity.options.mfr7000_temporary_trial=true;
    f.entity.options.mfr7000_clock_trial=true;
    await f.packet('mfr7000ClockTrial',{ieeeAddr,networkAddress,timeZone:'America/Sao_Paulo'});
    f.ext.lc0001.clockAttempt.at-=46000;
    const send=(action,params)=>f.packet('mfr7000TemporaryTrial',{ieeeAddr,networkAddress,action,...params});
    const confirm=(hex)=>{
        const [type,destination,frame,tag]=f.adapter.frames.at(-1);
        assert.equal(frame.options&0x40,0x40);
        f.confirm(0,type,destination,{...frame,sequence:1},tag);
        f.rx(hex);f.ext.lc0001.temporaryAttempt.at-=46000;
    };
    await assert.rejects(send('CREATE',{category:0,reference:4}),/requires/);
    await send('CREATE',{category:0,reference:4,confirm:'OWNER_VERIFIED_UNUSED_REFERENCE'});
    let raw=f.adapter.frames.at(-1)[4],row=f.ext.lc0001.temporaryStore.read();
    assert.equal(raw.length,35);assert.equal(raw.subarray(1,14).toString('hex'),'04001f1800001b000400010000');
    assert.equal(raw.readUInt32BE(18)-raw.readUInt32BE(14),86400);
    assert.equal(raw.subarray(22,29).toString('hex'),'00000000000001');
    assert.equal(raw.subarray(29).toString('ascii'),row.pin);
    assert.equal(row.status,'pending_create');
    assert.equal((await stat(f.ext.lc0001.temporaryStore.path)).mode&0o777,0o600);
    confirm('5105000b1800000700040001000101');
    assert.equal(f.ext.lc0001.temporaryStore.read().status,'confirmed');
    await send('DELETE',{category:0,reference:4});
    assert.equal(f.adapter.frames.at(-1)[4].subarray(1).toString('hex'),'04000a19000006000400010001');
    confirm('5205000b1900000700040001000101');
    assert.equal(f.ext.lc0001.temporaryStore.read(),null);
    await send('CREATE',{category:32,reference:4,confirm:'OWNER_VERIFIED_UNUSED_REFERENCE',startDelay:120,duration:600,days:127,from:0,to:1439});
    raw=f.adapter.frames.at(-1)[4];row=f.ext.lc0001.temporaryStore.read();
    assert.equal(raw.subarray(1,14).toString('hex'),'04001f1800001b200400010000');
    assert.equal(raw.subarray(22,29).toString('hex'),'027f0000173b00');
    confirm('5305000b1800000720040001000101');
    await assert.rejects(send('FORGET_INACTIVE',{category:32,reference:4,confirm:'OWNER_VERIFIED_INACTIVE_TEST_PIN'}),/permanent inactivity/);
    await send('EDIT',{category:32,reference:4,duration:900,days:127,from:0,to:1439});
    raw=f.adapter.frames.at(-1)[4];assert.equal(raw.subarray(1,14).toString('hex'),'04001f1a00001b200400010001');
    assert.equal(raw.subarray(29).toString('ascii'),row.pin);
    confirm('5405000b1a00000720040001000101');
    await send('DELETE',{category:32,reference:4});
    confirm('5505000b1900000720040001000101');
    assert.equal(f.ext.lc0001.temporaryStore.read(),null);
    assert.ok(!JSON.stringify(f.pub).includes(row.pin));
    await send('DELETE_EMPTY_GROUP',{group:5,confirm:'OWNER_VERIFIED_EMPTY_TEST_GROUP'});
    assert.equal(f.adapter.frames.at(-1)[4].subarray(1).toString('hex'),'04000c37000008000001000503e700');
    confirm('5605000d37000009000001000503e700ff');
    assert.ok(f.pub.some(x=>x.data.event==='group_deletion_observed'));
});
test('temporary timeout preserves pending record and refuses an automatic or second create',async t=>{
    const f=await fixture(t);f.entity.options.mfr7000_temporary_trial=true;
    f.entity.options.mfr7000_clock_trial=true;
    await f.packet('mfr7000ClockTrial',{ieeeAddr,networkAddress,timeZone:'America/Sao_Paulo'});
    f.ext.lc0001.clockAttempt.at-=46000;
    const args={ieeeAddr,networkAddress,action:'CREATE',category:0,reference:4,confirm:'OWNER_VERIFIED_UNUSED_REFERENCE'};
    await f.packet('mfr7000TemporaryTrial',args);
    f.ext.lc0001.temporaryAttempt.at-=46000;
    f.ext.lc0001.checkTemporaryReply();f.ext.lc0001.checkTemporaryReply();
    assert.equal(f.pub.filter(x=>x.topic==='intelbras_mfr/mfr7000_temporary_trial'&&x.data.event==='application_reply_timeout').length,1);
    assert.equal(f.ext.lc0001.temporaryStore.read().status,'pending_create');
    await assert.rejects(f.packet('mfr7000TemporaryTrial',args),/empty trial store/);
    assert.equal(f.adapter.frames.length,2);
});

test('requested clock defers during a temporary PIN write and never transmits a second administrative action',async t=>{
    const f=await fixture(t);
    f.entity.options.mfr7000_temporary_trial=true;f.entity.options.mfr7000_auto_clock_trial=true;f.entity.options.mfr7000_clock_trial=true;
    await f.packet('mfr7000ClockTrial',{ieeeAddr,networkAddress,timeZone:'America/Sao_Paulo'});
    f.ext.lc0001.clockAttempt.at-=46000;
    await f.packet('mfr7000TemporaryTrial',{ieeeAddr,networkAddress,action:'CREATE',category:0,reference:4,confirm:'OWNER_VERIFIED_UNUSED_REFERENCE'});
    f.rx('57240000');
    await f.ext.lc0001.pumpClockRequest();
    assert.equal(f.adapter.frames.length,2);
    assert.ok(f.ext.lc0001.clockRequest);
    f.ext.lc0001.temporaryAttempt.at-=11000;
    await f.ext.lc0001.pumpClockRequest();
    assert.equal(f.adapter.frames.length,3);
    assert.equal(f.adapter.frames[2][4][1],0x24);
    assert.equal(f.ext.lc0001.temporaryStore.read().status,'pending_create');
});

test('dynamic PIN C1 trial: fixed 5 minute expiry, no duplicate creation or deletion, confirmation and restart',async t=>{
    const f=await fixture(t),args={ieeeAddr,networkAddress,action:'CREATE',confirm:'OWNER_VERIFIED_NO_ACTIVE_DYNAMIC_PIN'};
    await assert.rejects(f.packet('mfr7000DynamicTrial',args),/requires enabled option/);
    f.entity.options.mfr7000_dynamic_trial=true;
    await assert.rejects(f.packet('mfr7000DynamicTrial',args),/manual clock/);
    f.entity.options.mfr7000_clock_trial=true;
    await f.packet('mfr7000ClockTrial',{ieeeAddr,networkAddress,timeZone:'America/Sao_Paulo'});
    f.ext.lc0001.clockAttempt.at-=46000;
    await assert.rejects(f.packet('mfr7000DynamicTrial',args,{cmd:'publish',retain:true,dup:false}));
    await f.packet('mfr7000DynamicTrial',args);
    const row=f.ext.lc0001.dynamicStore.read(),[type,destination,frame,tag,data]=f.adapter.frames.at(-1);
    assert.equal(data.length,16);assert.equal(data.subarray(1,4).toString('hex'),'c1000c');
    assert.equal(data.readUInt32BE(4),row.end);assert.equal(row.end-row.start,300);
    assert.equal(data.subarray(8).toString('ascii'),row.pin);
    assert.equal(frame.options&0x40,0x40);
    assert.equal((await stat(f.ext.lc0001.dynamicStore.path)).mode&0o777,0o600);
    f.rx('51c1000100');
    assert.equal(f.ext.lc0001.dynamicStore.read().status,'pending');
    f.confirm(0,type,destination,{...frame,sequence:1},tag);
    assert.equal(f.ext.lc0001.dynamicStore.read().status,'confirmed');
    assert.ok(f.pub.some(x=>x.data.event==='dynamic_pin_saved'));
    f.ext.lc0001.dynamicAttempt.at-=46000;
    await assert.rejects(f.packet('mfr7000DynamicTrial',args),/empty dynamic trial store/);
    await assert.rejects(f.packet('mfr7000DynamicTrial',{...args,action:'DELETE'}),/invalid/);
    const g=await fixture(t);
    g.ext.lc0001.dynamicStore.path=f.ext.lc0001.dynamicStore.path;g.entity.options.mfr7000_dynamic_trial=true;
    await assert.rejects(g.packet('mfr7000DynamicTrial',{...args,action:'FORGET_EXPIRED',confirm:'OWNER_VERIFIED_EXPIRED_TEST_PIN'}),/60 seconds/);
    assert.equal(g.adapter.frames.length,0);
    g.ext.lc0001.dynamicStore.write({...row,status:'confirmed',start:row.start-400,end:row.end-400});
    await g.packet('mfr7000DynamicTrial',{...args,action:'FORGET_EXPIRED',confirm:'OWNER_VERIFIED_EXPIRED_TEST_PIN'});
    assert.equal(g.ext.lc0001.dynamicStore.read(),null);
    assert.equal(g.adapter.frames.length,0);
    assert.ok(!JSON.stringify([...f.pub,...g.pub]).includes(row.pin));
});
test('dynamic missing reply retains pending record, shares clock arbitration, no retry',async t=>{
    const f=await fixture(t);
    f.entity.options.mfr7000_dynamic_trial=true;f.entity.options.mfr7000_clock_trial=true;f.entity.options.mfr7000_auto_clock_trial=true;
    await f.packet('mfr7000ClockTrial',{ieeeAddr,networkAddress,timeZone:'America/Sao_Paulo'});
    f.ext.lc0001.clockAttempt.at-=46000;
    const args={ieeeAddr,networkAddress,action:'CREATE',confirm:'OWNER_VERIFIED_NO_ACTIVE_DYNAMIC_PIN'};
    await f.packet('mfr7000DynamicTrial',args);
    f.rx('52240000');await f.ext.lc0001.pumpClockRequest();
    assert.equal(f.adapter.frames.length,2);
    assert.ok(f.ext.lc0001.clockRequest);
    f.ext.lc0001.dynamicAttempt.at-=11000;
    f.ext.lc0001.checkDynamicReply();f.ext.lc0001.checkDynamicReply();
    assert.equal(f.pub.filter(x=>x.topic==='intelbras_mfr/mfr7000_dynamic_trial'&&x.data.event==='application_reply_timeout').length,1);
    await f.ext.lc0001.pumpClockRequest();
    assert.equal(f.adapter.frames.length,3);
    assert.equal(f.adapter.frames[2][4][1],0x24);
    assert.equal(f.ext.lc0001.dynamicStore.read().status,'pending');
});

test('model catalog separates wire family from validation status; codec dispatch fails closed',()=>{
    assert.equal(MODEL_PROFILES.length,4);
    assert.equal(modelProfile('LC0001').wire,'plaintext');
    assert.equal(modelProfile('4UYLTLTE').wire,'cbc');
    assert.equal(modelProfile('gfj5esbz').validation,'unverified');
    assert.equal(modelProfile('unknown'),null);
    assert.ok(Object.isFrozen(MODEL_PROFILES)&&Object.isFrozen(modelProfile('LC0001')));
    const raw=Buffer.from(samples[0],'hex');
    assert.deepEqual(codec.decodeInboundDiagnostic({ieeeAddr,modelId:'LC0001',data:raw}),decodeMfr7000(raw));
    assert.equal(decodeCbcInbound({ieeeAddr,modelId:'LC0001',data:raw}).reason,'wrong_model');
    assert.equal(codec.decodeInboundDiagnostic({ieeeAddr,modelId:'unknown',data:raw}).reason,'wrong_model');
    assert.equal(codec.decodeInboundDiagnostic({ieeeAddr:'invalid',modelId:'LC0001',data:raw}).reason,'wrong_ieee');
    assert.throws(()=>cbcCodec.setVolume({ieeeAddr,modelId:'LC0001',volume:1}),/receive-only/);
});
test('CBC command bodies are unchanged by the protocol split; plaintext guards reject cross-operation frames',()=>{
    const modelId='4UYLTLTE';
    const key=createHash('sha256').update(Buffer.from(ieeeAddr.slice(2),'hex').reverse()).digest();
    const iv=createHash('sha256').update(Buffer.from(modelId,'ascii')).digest().subarray(0,16);
    function clear(data){
        const decipher=createDecipheriv('aes-256-cbc',key,iv);
        return Buffer.concat([decipher.update(data.subarray(1)),decipher.final()]).toString('hex');
    }
    assert.equal(clear(codec.setVolume({ieeeAddr,modelId,volume:5})),'040005d304000105');
    assert.equal(clear(codec.remoteControl({ieeeAddr,modelId,value:1})),'0400113100000d01000100000000000000000001');
    assert.equal(clear(codec.enrollBio({ieeeAddr,modelId,userId:5})),'04000b36000007030001000503e7');
    const data=encodeMfr7000Volume({ieeeAddr,volume:3,mode:'plaintext'});
    assert.equal(validateMfr7000Outbound(true,data),true);
    assert.equal(validateMfr7000Outbound('credential',data),false);
    assert.equal(validateMfr7000Outbound('unknown',data),false);
    assert.equal(validateMfr7000Outbound(true,Buffer.concat([data,Buffer.from([0])])),false);
    assert.equal(validateMfr7000Outbound(true,null),false);
});

test('LC0001 operation service resets volatile state on target change without touching stored records',async t=>{
    const f=await fixture(t);
    f.entity.options.mfr7000_clock_trial=true;
    await f.packet('mfr7000ClockTrial',{ieeeAddr,networkAddress,timeZone:'America/Sao_Paulo'});
    const ops=f.ext.lc0001;
    assert.equal(ops.autoClockZone,'America/Sao_Paulo');
    const record={ieeeAddr,pin:'12345678',start:1796635000,end:1796635300,status:'confirmed'};
    ops.dynamicStore.write(record);
    ops.reset();
    assert.equal(ops.autoClockZone,null);
    assert.equal(ops.clockAttempt,null);
    assert.equal(ops.dynamicAttempt,null);
    assert.equal(ops.trialCredentials.size,0);
    assert.deepEqual(ops.dynamicStore.read(),record);
    assert.equal(f.adapter.frames.length,1);
    assert.equal(ops.onConfirm({sourceEndpoint:0,transactionId:12345,outcome:'confirmed',detail:'unrelated'}),false);
});

test('model operations are explicit and CBC state does not bleed into LC0001',async t=>{
    const f=await fixture(t);
    const cbc=f.ext.mfr3000v,plain=f.ext.lc0001;
    assert.equal(modelProfile('4UYLTLTE').operations,'mfr3000v');
    assert.equal(modelProfile('LC0001').operations,'lc0001');
    assert.equal(f.ext.activeOperations(),plain);
    assert.equal(modelProfile('gfj5esbz').validation,'unverified');
    cbc.armedUntil=Date.now()+30000;
    cbc.lastTx={operation:'unlockRemote'};
    cbc.reset();
    assert.equal(cbc.armedUntil,0);
    assert.equal(cbc.lastTx,null);
    assert.equal(plain.clockAttempt,null);
    assert.equal(f.adapter.frames.length,0);
    assert.equal(f.ext.lastTx,undefined);
});

test('LC0001 uses common transport evidence and rejects duplicate delivery',async t=>{
    const f=await fixture(t);
    f.entity.options.mfr7000_volume_trial=true;
    await f.packet('mfr7000VolumeTrial',{ieeeAddr,networkAddress,volume:3,mode:'plaintext'});
    const [type,destination,frame,tag]=f.adapter.frames.at(-1);
    let [record]=f.ext.transactions.snapshot();
    assert.equal(record.operation,'volumeTrial');
    assert.equal(record.local,'accepted');
    assert.equal(record.delivery,null);
    f.confirm(0,type,destination,{...frame,sequence:1},tag);
    [record]=f.ext.transactions.snapshot();
    assert.equal(record.delivery,'confirmed');
    assert.equal(f.ext.transactions.acceptConfirmation({sourceEndpoint:0,transactionId:record.transactionId,outcome:'confirmed'}),false);
    assert.equal(f.ext.transactions.count(),0);
    assert.equal(f.ext.lc0001.writeInFlight,false);
});

test('v1 LC0001 volume preserves trial opt-in and publishes only transport evidence',async t=>{
    const f=await fixture(t);
    const request={version:1,operation_id:'a'.repeat(32),operation:'volume.set',
        target:{ieee_addr:ieeeAddr,model_id:'LC0001'},expires_at:Date.now()+10000,parameters:{level:3}};
    const args={ieeeAddr,networkAddress,value:JSON.stringify(request)};
    await assert.rejects(f.packet('executeOperationV1',args),/failed or uncertain/);
    assert.equal(f.adapter.frames.length,0);
    f.entity.options.mfr7000_volume_trial=true;
    request.operation_id='b'.repeat(32);args.value=JSON.stringify(request);
    assert.equal((await f.packet('executeOperationV1',args)).transportAccepted,true);
    assert.equal(f.adapter.frames.length,1);
    const [type,destination,frame,tag]=f.adapter.frames.at(-1);
    f.confirm(0,type,destination,{...frame,sequence:1},tag);
    const rows=f.pub.filter(x=>x.topic==='intelbras_mfr/operation_result_v1').map(x=>x.data);
    assert.equal(rows.at(-2).submission,'accepted');
    assert.equal(rows.at(-1).delivery,'confirmed');
    assert.equal(rows.at(-1).application_confirmed,false);
    assert.equal(rows.at(-1).physical_confirmed,false);
    await assert.rejects(f.packet('executeOperationV1',args),/duplicate v1/);
    assert.equal(f.adapter.frames.length,1);
});

function managedRequest(f,operation,parameters={},id='a'){
    const request={version:1,operation_id:id.repeat(32),operation,target:{ieee_addr:ieeeAddr,model_id:'LC0001'},
        expires_at:Date.now()+10000,parameters};
    return f.packet('executeOperationV1',{ieeeAddr,networkAddress,value:JSON.stringify(request)});
}
function managedAck(f){
    const [type,destination,frame,tag]=f.adapter.frames.at(-1);
    f.confirm(0,type,destination,{...frame,sequence:1},tag);
}
const replaceConsent={confirm:'OWNER_APPROVED_REPLACE_REMOTE_AUTHORIZATION'};
test('managed authorization persists pending before confirmation, survives restart, renews same code and handles refusal',async t=>{
    const f=await fixture(t),m=f.ext.lc0001.managedAuthorization;
    await assert.rejects(managedRequest(f,'authorization.register',replaceConsent),/failed or uncertain/);
    assert.equal(f.adapter.frames.length,0);
    f.entity.options.mfr7000_managed_remote=true;
    await managedRequest(f,'authorization.register',replaceConsent,'b');
    const pending=m.store.read();
    assert.equal(pending.status,'pending');
    assert.equal(pending.end-pending.start,365*86400);
    assert.equal(f.adapter.frames.at(-1)[4].readUInt32BE(15)-f.adapter.frames.at(-1)[4].readUInt32BE(11),365*86400);
    assert.equal((await stat(m.store.path)).mode&0o777,0o600);
    assert.equal(f.adapter.frames.at(-1)[4][4],0x30);
    f.rx('4105000730000003000001');
    assert.equal(m.store.read().status,'pending');
    managedAck(f);
    assert.equal(m.store.read().status,'confirmed');
    assert.ok(f.pub.some(x=>x.data.event==='registration_confirmed'));
    const g=await fixture(t),gm=g.ext.lc0001.managedAuthorization;
    gm.store.path=m.store.path;
    g.entity.options.mfr7000_managed_remote=true;
    assert.equal(g.adapter.frames.length,0);
    await managedRequest(g,'authorization.inspect',{},'c');
    assert.equal(g.adapter.frames.length,0);
    assert.ok(g.pub.some(x=>x.data.submission==='not_sent'));
    // Only advance the stored window for the renewal test; no real waiting.
    // An existing short managed registration remains readable and renewable.
    gm.store.write({...pending,status:'confirmed',start:pending.start-60,end:pending.start-60+1800});
    await assert.rejects(managedRequest(g,'authorization.renew',{expected_operation_id:'f'.repeat(32)},'9'),/failed or uncertain/);
    assert.equal(g.adapter.frames.length,0);
    await managedRequest(g,'authorization.renew',{expected_operation_id:pending.operationId},'d');
    assert.equal(gm.store.read().code,pending.code);
    assert.equal(gm.store.read().end-gm.store.read().start,365*86400);
    managedAck(g);g.rx('4205000730000003000001');
    assert.equal(gm.store.read().status,'confirmed');
    gm.attempt.at-=46000;
    await managedRequest(g,'remote.lock',{},'e');
    assert.equal(g.adapter.frames.at(-1)[4][4],0x31);
    managedAck(g);g.rx('4305000731000003020001');
    assert.equal(gm.store.read().status,'review_required');
    gm.attempt.at-=46000;
    await assert.rejects(managedRequest(g,'remote.unlock',{},'f'),/failed or uncertain/);
    assert.equal(g.adapter.frames.length,2);
    g.entity.options.mfr7000_managed_remote=false;
    g.entity.options.mfr7000_persistence_trial=true;
    await assert.rejects(g.packet('mfr7000AuthorizationTrial',{ieeeAddr,networkAddress,action:'REGISTER_P'}),/legacy authorization trial disabled/);
    assert.ok(!JSON.stringify([...f.pub,...g.pub]).includes(pending.code));
});
test('pending managed registration remains blocked after restart; recovery is explicit and bound to original record',async t=>{
    const f=await fixture(t),m=f.ext.lc0001.managedAuthorization;
    f.entity.options.mfr7000_managed_remote=true;
    await managedRequest(f,'authorization.register',replaceConsent);
    const old=m.store.read();
    m.attempt.at-=11000;m.poll();m.poll();
    assert.equal(f.pub.filter(x=>x.data.event==='confirmation_incomplete').length,1);
    const g=await fixture(t),gm=g.ext.lc0001.managedAuthorization;
    gm.store.path=m.store.path;g.entity.options.mfr7000_managed_remote=true;
    await assert.rejects(managedRequest(g,'remote.unlock',{},'b'),/failed or uncertain/);
    await assert.rejects(managedRequest(g,'authorization.register',replaceConsent,'c'),/failed or uncertain/);
    await assert.rejects(managedRequest(g,'authorization.recover',{...replaceConsent,expected_operation_id:old.operationId},'d'),/failed or uncertain/);
    assert.equal(g.adapter.frames.length,0);
    gm.store.write({...old,updatedAt:old.updatedAt-60});
    await managedRequest(g,'authorization.recover',{...replaceConsent,expected_operation_id:old.operationId},'e');
    assert.equal(g.adapter.frames.length,1);
    assert.equal(gm.store.read().status,'pending');
    assert.equal(gm.store.read().operationId,'e'.repeat(32));
});
test('explicit adoption of confirmed legacy record is local only and blocks legacy writers',async t=>{
    const f=await fixture(t),m=f.ext.lc0001.managedAuthorization,now=Math.floor(Date.now()/1000);
    f.ext.lc0001.authorizationStore.write({version:1,model:'LC0001',ieeeAddr,code:'12345678',start:now-60,end:now+1740,status:'confirmed'});
    f.entity.options.mfr7000_managed_remote=true;
    await managedRequest(f,'authorization.adopt',{confirm:'OWNER_VERIFIED_LEGACY_AUTHORIZATION'});
    assert.equal(m.store.read().status,'confirmed');
    assert.equal(m.store.read().code,'12345678');
    assert.equal(f.adapter.frames.length,0);
    assert.ok(!JSON.stringify(f.pub).includes('12345678'));
});

test('uncertain managed control survives restart and explicit local review does not resend',async t=>{
    const f=await fixture(t),m=f.ext.lc0001.managedAuthorization,now=Math.floor(Date.now()/1000);
    m.store.write({version:2,model:'LC0001',ieeeAddr,code:'12345678',start:now-60,end:now+1740,
        operationId:'a'.repeat(32),controlOperationId:null,updatedAt:now-60,status:'confirmed'});
    f.entity.options.mfr7000_managed_remote=true;
    await managedRequest(f,'remote.lock',{},'b');
    assert.equal(m.store.read().status,'control_pending');
    const g=await fixture(t),gm=g.ext.lc0001.managedAuthorization;
    gm.store.path=m.store.path;g.entity.options.mfr7000_managed_remote=true;
    await assert.rejects(managedRequest(g,'remote.unlock',{},'c'),/failed or uncertain/);
    const consent={confirm:'OWNER_VERIFIED_CONTROL_IDLE',expected_operation_id:'b'.repeat(32)};
    await assert.rejects(managedRequest(g,'authorization.resume',consent,'d'),/failed or uncertain/);
    const pending=gm.store.read();gm.store.write({...pending,updatedAt:pending.updatedAt-60});
    await assert.rejects(managedRequest(g,'authorization.resume',{...consent,expected_operation_id:'f'.repeat(32)},'e'),/failed or uncertain/);
    await managedRequest(g,'authorization.resume',consent,'f');
    assert.equal(gm.store.read().status,'confirmed');assert.equal(g.adapter.frames.length,0);
    await assert.rejects(managedRequest(g,'remote.lock',{},'b'),/failed or uncertain/);
    await managedRequest(g,'remote.lock',{},'1');
    managedAck(g);g.rx('5105000731000003000001');
    assert.equal(gm.store.read().status,'confirmed');assert.equal(gm.store.read().controlOperationId,'1'.repeat(32));
    assert.equal(g.adapter.frames.length,1);
});

test('saved device timezone works after restart without manual clock command or startup TX',async t=>{
    const f=await fixture(t);
    Object.assign(f.entity.options,{mfr_time_zone:'America/Sao_Paulo',mfr7000_auto_clock_trial:true});
    f.ext.lc0001.reset();
    assert.equal(f.adapter.frames.length,0);
    assert.equal(f.ext.lc0001.autoClockZone,null);
    assert.equal(f.ext.lc0001.clockInitialized(ieeeAddr),false);
    f.rx('61240000');
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(f.adapter.frames.length,1);
    const data=f.adapter.frames[0][4];
    assert.equal(data.subarray(1,4).toString('hex'),'240008');
    assert.equal(data.readUInt32BE(4)-data.readUInt32BE(8),10800);
    assert.equal(f.ext.lc0001.clockInitialized(ieeeAddr),true);
    assert.equal(f.ext.lc0001.autoClockZone,null);
    const g=await fixture(t);
    Object.assign(g.entity.options,f.entity.options);
    assert.equal(g.adapter.frames.length,0);
    assert.equal(g.ext.lc0001.clockInitialized(ieeeAddr),false);
    g.rx('62240000');
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(g.adapter.frames.length,1);
    assert.equal(g.ext.lc0001.clockInitialized(ieeeAddr),true);
});
test('invalid configured timezone never falls back; manual mismatch is refused',async t=>{
    const f=await fixture(t);
    Object.assign(f.entity.options,{mfr7000_clock_trial:true,mfr7000_auto_clock_trial:true});
    await f.packet('mfr7000ClockTrial',{ieeeAddr,networkAddress,timeZone:'America/Sao_Paulo'});
    f.ext.lc0001.clockAttempt.at-=46000;
    f.entity.options.mfr_time_zone='Invalid/Zone';
    f.rx('63240000');
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(f.adapter.frames.length,1);
    assert.equal(f.ext.lc0001.clockInitialized(ieeeAddr),false);
    await assert.rejects(f.packet('mfr7000ClockTrial',{ieeeAddr,networkAddress,timeZone:'America/Sao_Paulo'}),/configured device timezone/);
    f.entity.options.mfr_time_zone='Europe/Lisbon';
    await assert.rejects(f.packet('mfr7000ClockTrial',{ieeeAddr,networkAddress,timeZone:'America/Sao_Paulo'}),/configured device timezone/);
    assert.equal(f.adapter.frames.length,1);
});
test('timezone change while requested clock waits in adapter queue cancels stale TX',async t=>{
    const f=await fixture(t);
    Object.assign(f.entity.options,{mfr_time_zone:'America/Sao_Paulo',mfr7000_auto_clock_trial:true});
    let release;
    const gate=new Promise(resolve=>{release=resolve});
    f.adapter.queue.execute=fn=>gate.then(fn);
    f.rx('64240000');
    assert.equal(f.ext.transactions.count('lc0001'),1);
    f.entity.options.mfr_time_zone='Asia/Tokyo';
    release();
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(f.adapter.frames.length,0);
    assert.ok(f.pub.some(x=>x.data.event==='clock_request_skipped'));
    assert.equal(f.ext.lc0001.clockInitialized(ieeeAddr),false);
    assert.equal(f.ext.transactions.count(),0);
});
test('saved timezone alone cannot authorize temporary or dynamic PIN creation',async t=>{
    const f=await fixture(t);
    Object.assign(f.entity.options,{mfr_time_zone:'America/Sao_Paulo',mfr7000_temporary_trial:true,mfr7000_dynamic_trial:true});
    await assert.rejects(f.packet('mfr7000TemporaryTrial',{ieeeAddr,networkAddress,action:'CREATE',category:0,reference:4,confirm:'OWNER_VERIFIED_UNUSED_REFERENCE'}),/clock initialization/);
    await assert.rejects(f.packet('mfr7000DynamicTrial',{ieeeAddr,networkAddress,action:'CREATE',confirm:'OWNER_VERIFIED_NO_ACTIVE_DYNAMIC_PIN'}),/clock initialization/);
    assert.equal(f.adapter.frames.length,0);
});

function credentialV1(f,operation,parameters,id='a',flags){
    const request={version:1,operation_id:id.repeat(32),operation,
        target:{ieee_addr:ieeeAddr,model_id:'LC0001'},expires_at:Date.now()+10000,parameters};
    return f.packet('executeOperationV1',{ieeeAddr,networkAddress,value:JSON.stringify(request)},flags);
}
test('managed enrollment evidence requires stage 0, matching FF, APS and durable mailbox; restart replays no RF',async t=>{
    const f=await fixture(t),m=f.ext.lc0001.managedCredentials;
    const params={generation:0,group_id:5,kind:'bio'};
    await assert.rejects(credentialV1(f,'credential.enroll',params),/failed or uncertain/);
    f.entity.options.mfr7000_managed_credentials=true;
    await credentialV1(f,'credential.enroll',params,'b');
    assert.equal(m.store.read().state,'pending');
    assert.equal(f.adapter.frames.length,1);
    f.rx('4305000d3600000903ff01000500040300');
    assert.equal(m.store.read().state,'pending');
    f.rx('4105000d36000009030001000500040300');
    f.rx('4405000d3600000903ff01000600040300');
    f.rx('4505000d3600000903ff01000500040300');
    assert.equal(m.store.read().state,'pending');
    managedAck(f);
    assert.equal(m.store.read().state,'confirmed');
    const result=f.pub.filter(x=>x.topic==='intelbras_mfr/credential_evidence_v1');
    assert.equal(result.length,1);
    assert.equal(result[0].data.operation_id,'b'.repeat(32));
    assert.equal(result[0].data.slot,4);
    assert.equal(result[0].data.application_confirmed,true);
    assert.equal(result[0].options.clientOptions.retain,false);
    const g=await fixture(t),gm=g.ext.lc0001.managedCredentials;
    gm.store.path=m.store.path;g.entity.options.mfr7000_managed_credentials=true;
    await credentialV1(g,'credential.result',{generation:0,expected_operation_id:'b'.repeat(32)},'c');
    assert.deepEqual(g.pub.find(x=>x.topic==='intelbras_mfr/credential_evidence_v1').data,result[0].data);
    assert.equal(g.adapter.frames.length,0);
    await credentialV1(g,'credential.ack',{generation:0,expected_operation_id:'b'.repeat(32)},'d');
    assert.equal(gm.store.read().state,'acknowledged');
    gm.store.write({...gm.store.read(),started_at:Date.now()-121000});
    await credentialV1(g,'credential.delete',{...params,slot:4,confirm:'OWNER_APPROVED_CREDENTIAL_DELETE'},'e');
    managedAck(g);g.rx('4605000d37000009030001000500040100');
    assert.equal(gm.store.read().state,'pending');
    assert.equal(g.pub.filter(x=>x.topic==='intelbras_mfr/credential_evidence_v1').length,1);
    assert.equal(g.adapter.frames.length,1);
});
test('managed delete and group delete exact success and no legacy conflict',async t=>{
    const f=await fixture(t),m=f.ext.lc0001.managedCredentials;
    f.entity.options.mfr7000_managed_credentials=true;
    f.entity.options.mfr7000_credential_trial=true;
    await assert.rejects(f.packet('mfr7000CredentialTrial',{ieeeAddr,networkAddress,action:'START',kind:1,group:5}),/legacy credential trial disabled/);
    await credentialV1(f,'credential.delete',{generation:0,group_id:5,kind:'bio',slot:4,confirm:'OWNER_APPROVED_CREDENTIAL_DELETE'});
    managedAck(f);
    f.rx('4605000d370000090300010005000501ff');
    assert.equal(m.store.read().state,'pending');
    f.rx('4705000d370000090300010005000401ff');
    assert.equal(m.store.read().state,'confirmed');
    await credentialV1(f,'credential.ack',{generation:0,expected_operation_id:'a'.repeat(32)},'b');
    m.store.write({...m.store.read(),started_at:Date.now()-121000});
    await credentialV1(f,'group.delete',{generation:0,group_id:5,confirm:'OWNER_VERIFIED_EMPTY_GROUP'},'c');
    managedAck(f);f.rx('4805000d37000009000001000503e700ff');
    assert.equal(m.store.read().state,'confirmed');
    assert.equal(f.pub.filter(x=>x.topic==='intelbras_mfr/credential_evidence_v1').at(-1).data.slot,999);
});
test('pending credential mailbox blocks restart, retained messages and premature review',async t=>{
    const f=await fixture(t),m=f.ext.lc0001.managedCredentials;
    f.entity.options.mfr7000_managed_credentials=true;
    const params={generation:0,group_id:5,kind:'pin'};
    await assert.rejects(credentialV1(f,'credential.enroll',params,'a',{cmd:'publish',retain:true,dup:false}),/fresh non-retained/);
    assert.equal(m.store.read(),null);
    await credentialV1(f,'credential.enroll',params,'b');
    const g=await fixture(t),gm=g.ext.lc0001.managedCredentials;gm.store.path=m.store.path;
    g.entity.options.mfr7000_managed_credentials=true;
    await assert.rejects(credentialV1(g,'credential.enroll',params,'c'),/failed or uncertain/);
    const review={generation:0,expected_operation_id:'b'.repeat(32),confirm:'OWNER_VERIFIED_NO_EFFECT'};
    await assert.rejects(credentialV1(g,'credential.review',review,'d'),/failed or uncertain/);
    gm.store.write({...gm.store.read(),started_at:Date.now()-121000});
    await credentialV1(g,'credential.review',review,'e');
    assert.equal(gm.store.read().state,'reviewed_no_effect');
    assert.equal(g.adapter.frames.length,0);
    await assert.rejects(credentialV1(g,'credential.enroll',{...params,generation:1},'f'),/failed or uncertain/);
});

test('managed temporal profile is exact and PIN vault updates only after application evidence',async t=>{
    const f=await fixture(t),m=f.ext.lc0001.managedCredentials;
    Object.assign(f.entity.options,{mfr7000_managed_credentials:true,mfr7000_clock_trial:true});
    await f.packet('mfr7000ClockTrial',{ieeeAddr,networkAddress,timeZone:'America/Sao_Paulo'});
    f.ext.lc0001.clockAttempt.at-=46000;
    const now=Math.floor(Date.now()/1000),profile={category:32,reference:3,start:now+120,end:now+720,days:127,from:60,to:120};
    const params={generation:0,kind:'temporary',profile,confirm:'OWNER_VERIFIED_UNUSED_TEMPORAL_IDENTITY'};
    await credentialV1(f,'temporal.create',params,'a');
    const pending=m.store.read(),pin=pending.pending_pin;
    assert.match(pin,/^[0-9]{6}$/);
    assert.equal(pending.vault.length,0);
    assert.equal(f.adapter.frames.at(-1)[4].readUInt32BE(14),profile.start);
    f.rx('4105000b1800000720030001000101');
    assert.equal(m.store.read().state,'pending');
    managedAck(f);
    assert.equal(m.store.read().state,'confirmed');
    assert.equal(m.store.read().vault[0].pin,pin);
    assert.equal(m.store.read().pending_pin,null);
    await credentialV1(f,'credential.ack',{generation:0,expected_operation_id:'a'.repeat(32)},'b');
    m.store.write({...m.store.read(),started_at:Date.now()-121000});
    const edited={...profile,end:profile.end+300};
    await credentialV1(f,'temporal.edit',{generation:0,kind:'temporary',profile:edited,slot:1},'c');
    assert.equal(m.store.read().vault[0].profile.end,profile.end);
    managedAck(f);f.rx('4205000b1a00000720030001000101');
    assert.equal(m.store.read().vault[0].pin,pin);
    assert.equal(m.store.read().vault[0].profile.end,edited.end);
    await credentialV1(f,'credential.ack',{generation:0,expected_operation_id:'c'.repeat(32)},'d');
    m.store.write({...m.store.read(),started_at:Date.now()-121000});
    await credentialV1(f,'temporal.delete',{generation:0,kind:'temporary',profile:edited,slot:1,confirm:'OWNER_APPROVED_CREDENTIAL_DELETE'},'e');
    managedAck(f);f.rx('4305000b1900000720030001000101');
    assert.equal(m.store.read().vault.length,0);
    assert.equal(m.store.read().state,'confirmed');
    assert.ok(!JSON.stringify(f.pub).includes(pin));
});
test('managed dynamic creation and replay keep secret private; no dynamic deletion',async t=>{
    const f=await fixture(t),m=f.ext.lc0001.managedCredentials;
    Object.assign(f.entity.options,{mfr7000_managed_credentials:true,mfr7000_clock_trial:true});
    await f.packet('mfr7000ClockTrial',{ieeeAddr,networkAddress,timeZone:'America/Sao_Paulo'});
    f.ext.lc0001.clockAttempt.at-=46000;
    const now=Math.floor(Date.now()/1000),profile={category:null,reference:null,start:now,end:now+300,days:null,from:null,to:null};
    await credentialV1(f,'temporal.create',{generation:0,kind:'dynamic',profile,confirm:'OWNER_VERIFIED_UNUSED_TEMPORAL_IDENTITY'},'a');
    const pin=m.store.read().pending_pin;
    managedAck(f);f.rx('51c1000100');
    assert.equal(m.store.read().state,'confirmed');
    assert.equal(m.store.read().vault[0].pin,pin);
    const g=await fixture(t),gm=g.ext.lc0001.managedCredentials;
    gm.store.path=m.store.path;g.entity.options.mfr7000_managed_credentials=true;
    await credentialV1(g,'credential.result',{generation:0,expected_operation_id:'a'.repeat(32)},'b');
    assert.equal(g.adapter.frames.length,0);
    assert.equal(g.pub.find(x=>x.topic==='intelbras_mfr/credential_evidence_v1').data.slot,null);
    assert.ok(!JSON.stringify([...f.pub,...g.pub]).includes(pin));
    await assert.rejects(credentialV1(g,'temporal.delete',{generation:0,kind:'dynamic',profile,slot:null,confirm:'OWNER_APPROVED_CREDENTIAL_DELETE'},'c'),/invalid temporal operation/);
});

test('managed enrollment cancellation correlates FE without claiming no effect, permits racing FF',async t=>{
    const f=await fixture(t),m=f.ext.lc0001.managedCredentials;
    f.entity.options.mfr7000_managed_credentials=true;
    await credentialV1(f,'credential.enroll',{generation:0,group_id:5,kind:'bio'},'a');
    const params={generation:0,expected_operation_id:'a'.repeat(32)};
    await assert.rejects(credentialV1(f,'credential.cancel',params,'b'),/failed or uncertain/);
    managedAck(f);f.rx('4105000d36000009030001000500040300');
    await credentialV1(f,'credential.cancel',params,'c');
    assert.equal(m.store.read().cancel_id,'c'.repeat(32));
    assert.equal(f.adapter.frames.length,2);
    assert.equal(f.adapter.frames.at(-1)[4][9],0xfe);
    await assert.rejects(credentialV1(f,'credential.cancel',params,'d'),/failed or uncertain/);
    managedAck(f);
    f.rx('4205000d3600000903fe01000603e70001');
    assert.ok(!f.pub.some(x=>x.data.event==='cancel_reply_correlated'));
    f.rx('4305000d3600000903fe01000503e70001');
    assert.ok(f.pub.some(x=>x.data.event==='cancel_reply_correlated'));
    assert.equal(m.store.read().state,'pending');
    f.rx('4405000d3600000903ff01000500040300');
    assert.equal(m.store.read().state,'confirmed');
    assert.equal(f.pub.filter(x=>x.topic==='intelbras_mfr/credential_evidence_v1').length,1);
});
test('physical enrollment cancel and restart do not send another CLOSE',async t=>{
    const f=await fixture(t),m=f.ext.lc0001.managedCredentials;
    f.entity.options.mfr7000_managed_credentials=true;
    await credentialV1(f,'credential.enroll',{generation:0,group_id:5,kind:'pin'},'a');
    managedAck(f);f.rx('5105000d36000009010001000500010200');f.rx('5205000d3600000901fd01000500010001');
    const params={generation:0,expected_operation_id:'a'.repeat(32)};
    await assert.rejects(credentialV1(f,'credential.cancel',params,'b'),/failed or uncertain/);
    const g=await fixture(t),gm=g.ext.lc0001.managedCredentials;gm.store.path=m.store.path;g.entity.options.mfr7000_managed_credentials=true;
    await assert.rejects(credentialV1(g,'credential.cancel',params,'c'),/failed or uncertain/);
    gm.store.write({...gm.store.read(),started_at:Date.now()-121000});
    await credentialV1(g,'credential.review',{...params,confirm:'OWNER_VERIFIED_NO_EFFECT'},'d');
    await credentialV1(g,'credential.review',{...params,confirm:'OWNER_VERIFIED_NO_EFFECT'},'e');
    assert.equal(gm.store.read().state,'reviewed_no_effect');
    assert.equal(g.adapter.frames.length,0);
});
test('expired pending edit review waits for both profiles and deletes only matching private material',async t=>{
    const f=await fixture(t),m=f.ext.lc0001.managedCredentials;
    f.entity.options.mfr7000_managed_credentials=true;
    const now=Math.floor(Date.now()/1000),profile={category:32,reference:3,start:now-800,end:now-200,days:127,from:60,to:120};
    const edited={...profile,end:now+100};
    m.store.write({version:1,ieee_addr:ieeeAddr,generation:0,operation_id:'a'.repeat(32),
        action:'temporal_edit',group_id:null,kind:'temporary',slot:1,profile:edited,pending_pin:null,
        started_at:Date.now()-121000,state:'pending',vault:[{kind:'temporary',profile,slot:1,pin:'123456'}]});
    const params={generation:0,expected_operation_id:'a'.repeat(32),confirm:'OWNER_VERIFIED_INACTIVE_CREDENTIAL'};
    await assert.rejects(credentialV1(f,'credential.review_expired',params,'b'),/failed or uncertain/);
    assert.equal(m.store.read().vault.length,1);
    m.store.write({...m.store.read(),profile:{...edited,end:now-100}});
    await credentialV1(f,'credential.review_expired',params,'c');
    assert.equal(m.store.read().state,'reviewed_inactive');
    assert.equal(m.store.read().vault.length,0);
    await credentialV1(f,'credential.review_expired',params,'d');
    assert.equal(f.adapter.frames.length,0);
});

test('sealed PIN reveal requires explicit option and exact creation identity, sends no RF',async t=>{
    const {generateKeyPairSync,privateDecrypt,constants}=await import('node:crypto');
    const {revealLabel}=await import('../zigbee2mqtt/external_extensions/intelbras_mfr/pin-reveal.mjs');
    const f=await fixture(t),m=f.ext.lc0001.managedCredentials;
    f.entity.options.mfr7000_managed_credentials=true;
    const now=Math.floor(Date.now()/1000),profile={category:null,reference:null,start:now,end:now+300,days:null,from:null,to:null};
    const creation_id='a'.repeat(32),pin='12345678';
    m.store.write({version:1,ieee_addr:ieeeAddr,generation:0,operation_id:creation_id,action:'temporal_create',
        group_id:null,kind:'dynamic',slot:null,profile,pending_pin:null,started_at:Date.now(),state:'confirmed',
        vault:[{kind:'dynamic',profile,slot:null,pin,creation_id}]});
    const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:2048,publicExponent:65537});
    const params={generation:0,creation_id,kind:'dynamic',profile,slot:null,confirm:'OWNER_APPROVED_PIN_REVEAL',
        public_key:publicKey.export({type:'spki',format:'der'}).toString('base64')};
    await assert.rejects(credentialV1(f,'credential.reveal',params,'b'),/failed or uncertain/);
    f.entity.options.mfr7000_pin_reveal=true;
    await assert.rejects(credentialV1(f,'credential.reveal',{...params,creation_id:'c'.repeat(32)},'c'),/failed or uncertain/);
    const request={version:1,operation_id:'d'.repeat(32),operation:'credential.reveal',target:{ieee_addr:ieeeAddr,model_id:'LC0001'},
        expires_at:Date.now()+10000,parameters:params};
    await f.packet('executeOperationV1',{ieeeAddr,networkAddress,value:JSON.stringify(request)});
    const out=f.pub.find(x=>x.topic==='intelbras_mfr/pin_sealed_v1');
    assert.equal(privateDecrypt({key:privateKey,padding:constants.RSA_PKCS1_OAEP_PADDING,oaepHash:'sha256',
        oaepLabel:revealLabel(request)},Buffer.from(out.data.ciphertext,'base64')).toString('ascii'),pin);
    assert.equal(out.options.clientOptions.retain,false);
    assert.equal(out.options.clientOptions.qos,0);
    assert.equal(f.adapter.frames.length,0);
    assert.ok(!JSON.stringify(f.pub).includes(pin));
    await assert.rejects(f.packet('executeOperationV1',{ieeeAddr,networkAddress,value:JSON.stringify(request)}),/duplicate v1/);
    m.store.write({...m.store.read(),state:'pending',pending_pin:pin,slot:null,vault:[]});
    await assert.rejects(credentialV1(f,'credential.reveal',params,'e'),/failed or uncertain/);
    assert.equal(f.pub.filter(x=>x.topic==='intelbras_mfr/pin_sealed_v1').length,1);
});

test('reset reconciliation clears private state, persists generation and never transmits',async t=>{
    const f=await fixture(t),l=f.ext.lc0001,now=Math.floor(Date.now()/1000);
    Object.assign(f.entity.options,{mfr7000_managed_credentials:true,mfr7000_managed_remote:true,mfr7000_persistence_trial:true});
    l.authorizationStore.write({version:1,model:'LC0001',ieeeAddr,code:'12345678',start:now,end:now+1800,status:'confirmed'});
    l.managedAuthorization.store.write({version:2,model:'LC0001',ieeeAddr,code:'87654321',start:now,end:now+1800,
        operationId:'a'.repeat(32),controlOperationId:null,updatedAt:now,status:'confirmed'});
    const profile={category:null,reference:null,start:now,end:now+300,days:null,from:null,to:null};
    l.managedCredentials.store.write({version:1,ieee_addr:ieeeAddr,generation:0,operation_id:'b'.repeat(32),
        action:'temporal_create',group_id:null,kind:'dynamic',slot:null,profile,pending_pin:null,started_at:Date.now(),
        state:'confirmed',vault:[{kind:'dynamic',profile,slot:null,pin:'12345678',creation_id:'b'.repeat(32)}]});
    l.credentialStore.write([{ieeeAddr,group:5,kind:1,slot:1}]);
    l.dynamicStore.write({ieeeAddr,pin:'12345678',start:now,end:now+300,status:'confirmed'});
    const params={old_generation:0,new_generation:1,reset_id:'c'.repeat(32)};
    await credentialV1(f,'registry.reset_reconcile',{...params,confirm:'OWNER_VERIFIED_FACTORY_RESET'},'d');
    assert.equal(l.resetReconciliation.store.read().phase,'applied');
    for(const store of [l.authorizationStore,l.managedAuthorization.store,l.managedCredentials.store,l.dynamicStore,l.temporaryStore])assert.equal(store.read(),null);
    assert.deepEqual(l.credentialStore.read(),[]);
    assert.equal(f.adapter.frames.length,0);
    await credentialV1(f,'registry.reset_result',params,'e');
    assert.equal(f.pub.filter(x=>x.topic==='intelbras_mfr/registry_reset_evidence_v1').length,2);
    await assert.rejects(credentialV1(f,'authorization.register',{confirm:'OWNER_APPROVED_REPLACE_REMOTE_AUTHORIZATION'},'f'),/failed or uncertain/);
    l.resetReconciliation.store.write({...l.resetReconciliation.store.read(),applied_at:Date.now()-16000});
    await assert.rejects(f.packet('mfr7000AuthorizationTrial',{ieeeAddr,networkAddress,action:'REGISTER_P'}),/legacy writer blocked/);
    await assert.rejects(credentialV1(f,'credential.enroll',{generation:0,group_id:5,kind:'bio'},'1'),/failed or uncertain/);
    await credentialV1(f,'credential.enroll',{generation:1,group_id:5,kind:'bio'},'2');
    assert.equal(f.adapter.frames.length,1);
    assert.equal(l.managedCredentials.store.read().generation,1);
    // Replaying old reset evidence must never clear the new generation.
    await credentialV1(f,'registry.reset_reconcile',{...params,confirm:'OWNER_VERIFIED_FACTORY_RESET'},'3');
    assert.equal(l.managedCredentials.store.read().generation,1);
});
test('partial reset fails closed across restart and resumes only exact reset',async t=>{
    const f=await fixture(t),l=f.ext.lc0001,now=Math.floor(Date.now()/1000);
    f.entity.options.mfr7000_managed_credentials=true;
    l.authorizationStore.write({version:1,model:'LC0001',ieeeAddr,code:'12345678',start:now,end:now+1800,status:'confirmed'});
    l.dynamicStore.write({ieeeAddr,pin:'12345678',start:now,end:now+300,status:'confirmed'});
    const params={old_generation:0,new_generation:1,reset_id:'a'.repeat(32),confirm:'OWNER_VERIFIED_FACTORY_RESET'};
    l.dynamicStore.write=()=>{throw Error('synthetic clear failure');};
    await assert.rejects(credentialV1(f,'registry.reset_reconcile',params,'b'),/failed or uncertain/);
    assert.equal(l.resetReconciliation.store.read().phase,'pending');
    assert.equal(l.authorizationStore.read(),null);
    const g=await fixture(t),m=g.ext.lc0001;g.entity.options.mfr7000_managed_credentials=true;
    m.resetReconciliation.store.path=l.resetReconciliation.store.path;
    m.dynamicStore.path=l.dynamicStore.path;
    await assert.rejects(credentialV1(g,'credential.enroll',{generation:0,group_id:5,kind:'bio'},'c'),/failed or uncertain/);
    await assert.rejects(credentialV1(g,'registry.reset_reconcile',{...params,reset_id:'f'.repeat(32)},'d'),/failed or uncertain/);
    await credentialV1(g,'registry.reset_reconcile',params,'e');
    assert.equal(m.resetReconciliation.store.read().phase,'applied');
    assert.equal(m.dynamicStore.read(),null);
    assert.equal(g.adapter.frames.length,0);
});
test('reset refuses private records for another IEEE before writing fence',async t=>{
    const f=await fixture(t),l=f.ext.lc0001,now=Math.floor(Date.now()/1000);
    f.entity.options.mfr7000_managed_credentials=true;
    l.authorizationStore.write({version:1,model:'LC0001',ieeeAddr:'0x0011223344556678',code:'12345678',start:now,end:now+1800,status:'confirmed'});
    await assert.rejects(credentialV1(f,'registry.reset_reconcile',{old_generation:0,new_generation:1,reset_id:'a'.repeat(32),confirm:'OWNER_VERIFIED_FACTORY_RESET'},'b'),/failed or uncertain/);
    assert.equal(l.resetReconciliation.store.read(),null);
    assert.ok(l.authorizationStore.read());
    assert.equal(f.adapter.frames.length,0);
});


test('inactive cleanup atomically removes PIN and persists identity-bound receipt across restart',async t=>{
    const f=await fixture(t),m=f.ext.lc0001.managedCredentials;
    f.entity.options.mfr7000_managed_credentials=true;
    const now=Math.floor(Date.now()/1000),profile={category:null,reference:null,start:now-400,end:now-100,days:null,from:null,to:null};
    const creation='a'.repeat(32),review='b'.repeat(32),pin='12345678';
    const row={version:1,ieee_addr:ieeeAddr,generation:0,operation_id:creation,
        action:'temporal_create',group_id:null,kind:'dynamic',slot:null,profile,pending_pin:null,
        started_at:Date.now()-401000,state:'acknowledged',vault:[{creation_id:creation,kind:'dynamic',slot:null,profile,pin}]};
    m.store.write(row);
    const params={generation:0,kind:'dynamic',profile,slot:null,creation_id:creation,review_id:review,
        confirm:'OWNER_VERIFIED_INACTIVE_CREDENTIAL'};
    await assert.rejects(credentialV1(f,'credential.inactive',{...params,creation_id:'f'.repeat(32)},'c'),/failed or uncertain/);
    assert.equal(m.store.read().vault.length,1);
    await credentialV1(f,'credential.inactive',params,'d');
    assert.equal(m.store.read().vault.length,0);
    assert.equal(m.store.read().inactive_receipt.review_id,review);
    assert.equal(f.adapter.frames.length,0);
    const g=await fixture(t),gm=g.ext.lc0001.managedCredentials;
    gm.store.path=m.store.path;g.entity.options.mfr7000_managed_credentials=true;
    await credentialV1(g,'credential.inactive',params,'e');
    await assert.rejects(credentialV1(g,'credential.inactive',{...params,review_id:'f'.repeat(32)},'f'),/failed or uncertain/);
    assert.equal(g.adapter.frames.length,0);
    assert.ok(!JSON.stringify([...f.pub,...g.pub]).includes(pin));
    // A newer creation replaces the old tombstone and cannot be removed by
    // a delayed request for the old creation, even with the same wire profile.
    gm.store.write({...row,operation_id:'1'.repeat(32),vault:[{...row.vault[0],creation_id:'1'.repeat(32)}]});
    await assert.rejects(credentialV1(g,'credential.inactive',params,'2'),/failed or uncertain/);
    assert.equal(gm.store.read().vault.length,1);
});


test('explicit missing-mailbox review preserves predecessor continuity and never transmits',async t=>{
    const f=await fixture(t),m=f.ext.lc0001.managedCredentials;
    f.entity.options.mfr7000_managed_credentials=true;
    const first='a'.repeat(32),second='b'.repeat(32);
    const params={generation:0,expected_operation_id:first,previous_operation_id:null,confirm:'OWNER_VERIFIED_NO_MAILBOX_EFFECT'};
    await assert.rejects(credentialV1(f,'credential.review',{...params,previous_operation_id:second},'c'),/failed or uncertain/);
    assert.equal(m.store.read(),null);
    await credentialV1(f,'credential.review',params,'d');
    assert.equal(m.store.read().operation_id,first);
    assert.equal(m.store.read().action,'review_absent');
    const g=await fixture(t),gm=g.ext.lc0001.managedCredentials;
    gm.store.path=m.store.path;g.entity.options.mfr7000_managed_credentials=true;
    await credentialV1(g,'credential.review',params,'e');
    await assert.rejects(credentialV1(g,'credential.review',{...params,previous_operation_id:'f'.repeat(32)},'3'),/failed or uncertain/);
    const next={...params,expected_operation_id:second,previous_operation_id:first};
    await assert.rejects(credentialV1(g,'credential.review',{...next,previous_operation_id:null},'f'),/failed or uncertain/);
    await credentialV1(g,'credential.review',next,'1');
    assert.equal(gm.store.read().operation_id,second);
    await assert.rejects(credentialV1(g,'credential.review',params,'2'),/failed or uncertain/);
    assert.equal(gm.store.read().operation_id,second);
    assert.equal(f.adapter.frames.length+g.adapter.frames.length,0);
});


test('missing-mailbox recovery preserves existing confirmed PIN vault and rejects unresolved predecessor',async t=>{
    const f=await fixture(t),m=f.ext.lc0001.managedCredentials;
    f.entity.options.mfr7000_managed_credentials=true;
    const now=Math.floor(Date.now()/1000),profile={category:null,reference:null,start:now-400,end:now-100,days:null,from:null,to:null};
    const creation='a'.repeat(32),review='b'.repeat(32),pin='12345678';
    const vault=[{creation_id:creation,kind:'dynamic',slot:null,profile,pin}];
    const row={version:1,ieee_addr:ieeeAddr,generation:0,operation_id:creation,
        action:'temporal_create',group_id:null,kind:'dynamic',slot:null,profile,pending_pin:null,
        started_at:Date.now()-401000,state:'confirmed',vault};
    m.store.write(row);
    const params={generation:0,expected_operation_id:review,previous_operation_id:creation,
        confirm:'OWNER_VERIFIED_NO_MAILBOX_EFFECT'};
    await assert.rejects(credentialV1(f,'credential.review',params,'c'),/failed or uncertain/);
    assert.deepEqual(m.store.read(),row);
    m.store.write({...row,state:'acknowledged'});
    await credentialV1(f,'credential.review',params,'d');
    assert.deepEqual(m.store.read().vault,vault);
    assert.equal(m.store.read().previous_operation_id,creation);
    assert.equal(f.adapter.frames.length,0);
    assert.ok(!JSON.stringify(f.pub).includes(pin));
});


test('physically corroborated temporal methods are live access, not credential identity',async t=>{
    const f=await fixture(t);
    for(const [hex,method] of [
        ['2823000d006b1468ae0302000400000001','temporary_pin'],
        ['6a23000d006b146c1f0302000400000001','temporary_pin'],
        ['7d23000d006b1474890402000400000001','dynamic_pin'],
        ['0a23000d006b1475b90402000400000001','dynamic_pin'],
    ]){
        const d=decode(hex).decoded;
        assert.deepEqual(d.events,[{event:'access',method,access_ref_be32:1}]);
        f.ext.publishHaEvents(d,new Date().toISOString());
    }
    const accesses=f.pub.filter(x=>x.topic==='intelbras_mfr/events'&&x.data.event==='access');
    assert.deepEqual(accesses.map(x=>x.data.method),['temporary_pin','temporary_pin','dynamic_pin','dynamic_pin']);
    assert.ok(accesses.every(x=>x.data.access_ref_be32===1&&x.options.clientOptions.retain===false&&
        !Object.hasOwn(x.data,'credential_id')));
    for(const dp of ['03','04','29']){
        const d=decode('1123000d0000000000'+dp+'02000400000002').decoded;
        assert.equal(d.events[0].event,'access_candidate');
    }
    assert.equal(decode('1123000d00000000002902000400000001').decoded.events[0].event,'access_candidate');
    assert.equal(f.adapter.frames.length,0);
});


test('managed remote access requires accepted unlock, DP29 and DP08, never lock',async t=>{
    const scenarios=[
        {op:'remote.unlock',reply:'00',ack:true,dp:true,position:'01',expected:1},
        {op:'remote.lock',reply:'00',ack:true,dp:true,position:'00',expected:0},
        {op:'remote.unlock',reply:'03',ack:true,dp:true,position:'01',expected:0},
        {op:'remote.unlock',reply:'00',ack:false,dp:true,position:'01',expected:0},
        {op:'remote.unlock',reply:'00',ack:true,dp:false,position:'01',expected:0},
        {op:'remote.unlock',reply:'00',ack:true,dp:true,position:'00',expected:0},
        {op:'remote.unlock',reply:'00',ack:true,dp:true,position:'01',conflict:true,expected:0},
        {op:'remote.unlock',reply:'00',ack:true,dp:true,position:'01',late:true,expected:0},
        {op:'remote.unlock',reply:'00',ack:true,dp:true,position:'01',ackLast:true,expected:1},
    ];
    for(const scenario of scenarios){
        const f=await fixture(t),m=f.ext.lc0001.managedAuthorization,now=Math.floor(Date.now()/1000);
        m.store.write({version:2,model:'LC0001',ieeeAddr,code:'12345678',start:now-60,end:now+1740,
            operationId:'a'.repeat(32),controlOperationId:null,updatedAt:now-60,status:'confirmed'});
        f.entity.options.mfr7000_managed_remote=true;
        await managedRequest(f,scenario.op,{},'b');
        if(scenario.ack&&!scenario.ackLast)managedAck(f);
        f.rx('4105000731000003'+scenario.reply+'0001');
        if(scenario.dp)f.rx('4223000d00000000002902000400000001');
        if(scenario.conflict)f.rx('4323000d00000000000202000400000002');
        if(scenario.late)m.attempt.replyAt-=11000;
        f.rx('4423000a000000000008010001'+scenario.position);
        if(scenario.ackLast)managedAck(f);
        // Repeated evidence is only a duplicate if the scenario supplied it.
        if(scenario.dp)f.rx('4523000d00000000002902000400000001');
        f.rx('4623000a000000000008010001'+scenario.position);
        const access=f.pub.filter(x=>x.topic==='intelbras_mfr/events'&&x.data.event==='access'&&x.data.method==='remote');
        assert.equal(access.length,scenario.expected,JSON.stringify(scenario));
        for(const x of access){
            assert.equal(x.data.remote_operation_id,'b'.repeat(32));
            assert.equal(x.options.clientOptions.retain,false);
            assert.ok(!Object.hasOwn(x.data,'access_ref_be32'));
            assert.ok(!JSON.stringify(x.data).includes('12345678'));
        }
        assert.equal(f.adapter.frames.length,1);
    }
});


test('LC0001 shared outbox preserves offline access across restart and exact ACK',async t=>{
    const f=await fixture(t),stamp=new Date(Date.now()-15000).toISOString();
    const base={ieee_addr:ieeeAddr,event:'access',observed_at:stamp};
    const rows=[
        {...base,method:'pin',access_ref_be32:1},
        {...base,method:'pin',access_ref_be32:2},
        {...base,method:'rfid',access_ref_be32:1},
        {...base,method:'temporary_pin',access_ref_be32:1},
        {...base,method:'dynamic_pin',access_ref_be32:1},
        {...base,method:'inside'},
        {...base,method:'remote',remote_operation_id:'a'.repeat(32)},
    ];
    // Force discovery before the direct test of the shared publisher.
    assert.equal(f.ext.targetIeee,ieeeAddr);
    for(const row of rows)f.ext.publishAccess(row);
    assert.equal(f.ext.accessOutbox.rows.size,rows.length);
    assert.equal(f.ext.accessOutbox.add({...rows[0],pin:'123456'},modelId,'trial'),false);
    assert.equal(f.ext.accessOutbox.add({...rows[4],access_ref_be32:2},modelId,'trial'),false);
    assert.equal(f.ext.accessOutbox.add({...rows[6],observed_at:new Date().toISOString()},modelId,'trial'),true);
    assert.equal(f.ext.accessOutbox.rows.size,rows.length);
    const g=await fixture(t);
    g.ext.accessOutbox.path=f.ext.accessOutbox.path;
    g.ext.accessOutbox.load();
    g.ext.recoverAccesses();
    const recovered=g.pub.filter(x=>x.topic==='intelbras_mfr/access_recovery');
    assert.equal(recovered.length,rows.length);
    assert.ok(recovered.every(x=>x.data.model_id===modelId&&x.options.clientOptions.qos===1&&x.options.clientOptions.retain===false));
    const ack=data=>({topic:'trial/intelbras_mfr/access_ack',message:JSON.stringify(data)});
    g.ext.onAccessAck(ack(recovered[0].data)); // no fresh packet context
    assert.equal(g.ext.accessOutbox.rows.size,rows.length);
    const send=data=>g.ext.basicMqttContext.run({blocked:false},()=>g.ext.onAccessAck(ack(data)));
    send({...recovered[0].data,model_id:'4UYLTLTE'});
    send({...recovered[0].data,event:{...recovered[0].data.event,access_ref_be32:99}});
    assert.equal(g.ext.accessOutbox.rows.size,rows.length);
    for(const x of recovered)send(x.data);
    assert.equal(g.ext.accessOutbox.rows.size,0);
    assert.equal(f.adapter.frames.length+g.adapter.frames.length,0);
});


test('application protocol selection is explicit, independent of wire encoding and coordinator',()=>{
    const lc=protocolForProfile(modelProfile('LC0001')),cbc=protocolForProfile(modelProfile('4UYLTLTE'));
    assert.equal(lc.wire,'plaintext');assert.equal(cbc.wire,'cbc');
    assert.notEqual(lc,cbc);
    assert.equal(protocolForProfile(modelProfile('gfj5esbz')),cbc);
    for(const wire of ['plaintext','cbc']){
        assert.equal(protocolForProfile({id:'FUTURE',wire}),null);
        assert.equal(protocolForProfile({id:'FUTURE',wire,operations:'unknown_family'}),null);
        assert.equal(protocolForProfile({id:'FUTURE',wire,operations:'constructor'}),null);
    }
    assert.equal(protocolForProfile({id:'FUTURE',wire:'plaintext',operations:'mfr3000v'}),null);
    assert.equal(protocolForProfile({id:'FUTURE',wire:'cbc',operations:'lc0001'}),null);
    // Explicitly sharing a proven family is possible; no model is actually admitted here.
    assert.equal(protocolForProfile({id:'FUTURE',wire:'plaintext',operations:'lc0001'}),lc);
    assert.equal(protocolForProfile(null),null);
    const data=encodeMfr7000Volume({ieeeAddr,volume:3,mode:'plaintext'});
    assert.throws(()=>lc.validateOutbound({sourceEndpoint:0,requestAck:true,data}),/receive-only/);
    assert.throws(()=>cbc.validateOutbound({sourceEndpoint:0,requestAck:true,data,frameKind:true}),/invalid CBC/);
    assert.doesNotThrow(()=>lc.validateOutbound({sourceEndpoint:0,requestAck:true,data,frameKind:true}));
    assert.throws(()=>lc.validateOutbound({sourceEndpoint:0,requestAck:true,data,frameKind:'credential'}),/invalid LC0001/);
});

test('LC0001 DP02 reference zero is administrator PIN, not a personal slot',()=>{
    const d=codec.decodeInboundDiagnostic({ieeeAddr,modelId:'LC0001',data:Buffer.from('0723000d00000000000202000400000000','hex')});
    assert.deepEqual(d.decoded.events,[{event:'access',method:'administrator_pin'}]);
    const personal=codec.decodeInboundDiagnostic({ieeeAddr,modelId:'LC0001',data:Buffer.from('0723000d00000000000202000400000001','hex')});
    assert.deepEqual(personal.decoded.events,[{event:'access',method:'pin',access_ref_be32:1}]);
});
