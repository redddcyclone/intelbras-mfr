import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash,createDecipheriv,createCipheriv} from 'node:crypto';
import {codec,encodeMfr1001VolumeProbe,encodeMfr1001ClockProbe} from '../zigbee2mqtt/external_extensions/intelbras_mfr/codec.mjs';
import MFR from '../zigbee2mqtt/external_extensions/intelbras_mfr/main.mjs';

// No broker, serial port, radio, real device identity or production storage.
// Real extension, codec, MQTT listener guard, bridge and ZStack transport.
// The Z2M MQTT-to-converter dispatch and the adapter queue/ZNP are simulated.
const ieeeAddr='0x0011223344556677', networkAddress=0x1234;
const normal={cmd:'publish',retain:false,dup:false};
const state=value=>({ieeeAddr,networkAddress,key:'state',value});
const volume=value=>({ieeeAddr,networkAddress,key:'mfr_volume_reported',value});
const arm=()=>({ieeeAddr});
const remote=()=>({ieeeAddr,networkAddress});
const deferred=()=>{let resolve; const promise=new Promise(r=>{resolve=r;}); return {promise,resolve};};

class ZStackAdapter {
    constructor() {
        this.frames=[];
        this.tail=Promise.resolve();
        this.gate=null;
        this.id=0;
        this.znp=new EventEmitter();
        this.znp.transport=new EventEmitter();
        this.znp.request=async (_subsystem, command, payload)=>{
            if(command==='dataRequest') this.frames.push(payload);
            return {payload:{status:0}};
        };
        this.queue={execute:fn=>{
            const gate=this.gate;
            const work=this.tail.then(async()=>{if(gate)await gate.promise;return fn();});
            this.tail=work.catch(()=>{});
            return work;
        }};
    }
    nextTransactionID(){return ++this.id;}
    checkInterpanLock(){}
    pause(){assert.equal(this.gate,null);this.gate=deferred();}
    resume(){const gate=this.gate;this.gate=null;gate?.resolve();}
}

async function fixture(t,modelID='4UYLTLTE') {
    const dir=await mkdtemp(join(tmpdir(),'mfr-guard-test-'));
    const adapter=new ZStackAdapter(), client=new EventEmitter();
    const dev={ieeeAddr,networkAddress,modelID,manufacturerName:'REXENSE'};
    const entity={options:{mfr_basic_controls:true}};
    let devices=[dev], ext, lastRequest;
    const controller={adapter,getDevices:()=>devices,
        getDeviceByIeeeAddr:addr=>devices.find(d=>d.ieeeAddr===addr)};
    const zigbee={zhController:controller,resolveEntity:()=>entity};
    const publications=[], logs=[];
    const mqtt={client,publish(topic,payload){publications.push({topic,payload});},isConnected:()=>true,
        // Match the async boundary where Z2M passes the request to a converter.
        onMessage(_topic,payload){
            lastRequest=Promise.resolve().then(async()=>{
                const req=JSON.parse(payload.toString());
                return ext.bridge[req.method](req.args);
            });
            return lastRequest;
        }};
    client.on('message',mqtt.onMessage);
    ext=new MFR(zigbee,mqtt,null,null,null,null,null,null,
        {get:()=>({mqtt:{base_topic:'test'}})},{debug(x){logs.push(x);},info(x){logs.push(x);},warn(x){logs.push(x);}});
    ext.confirmationOutbox.path=join(dir,'confirmations.json');
    ext.accessOutbox.path=join(dir,'access.json');
    t.after(async()=>{adapter.resume();await adapter.tail;await ext.stop();await rm(dir,{recursive:true,force:true});});
    await ext.start();
    assert.equal(ext.basicMqttGuardReady(),true);
    const encode=(method,args)=>Buffer.from(JSON.stringify({method,args}));
    const packet=(method,args,flags=normal)=>{
        client.emit('message','test/lock/set',encode(method,args),flags);
        return lastRequest;
    };
    // Missing packet is distinct from omitting the default parameter above.
    const missing=(method,args)=>{
        client.emit('message','test/lock/set',encode(method,args));
        return lastRequest;
    };
    return {ext,adapter,client,mqtt,dev,entity,packet,missing,publications,logs,
        native:(args,flags=normal)=>packet('sendBasic',args,flags),
        frontend:args=>mqtt.onMessage('test/lock/set',encode('sendBasic',args)),
        setDevices:rows=>{devices=rows;}};
}

function assertNoTx(f){assert.equal(f.adapter.frames.length,0);}
function assertAccepted(result){assert.deepEqual(result,{transportAccepted:true,applicationConfirmed:false});}
function assertOneTx(f,op){
    assert.equal(f.adapter.frames.length,1);
    assert.equal(f.ext.lastTx.operation,op);
    assert.equal(f.ext.explicitTxInFlight,0);
    assert.equal(f.ext.basicInFlight,false);
}

test('ordinary MQTT publish reaches actual transport once, never claims physical confirmation',async t=>{
    const f=await fixture(t);
    assertAccepted(await f.native(state('LOCK')));
    assertOneTx(f,'lockRemote');
    assert.equal(f.ext.haReadModel.lock_state,null);
    assert.equal(f.adapter.frames[0].dstaddr,networkAddress);
});

for(const [name,flags] of [
    ['retained delivery',{...normal,retain:true}],
    ['duplicate delivery',{...normal,dup:true}],
    ['retained duplicate',{...normal,retain:true,dup:true}],
    ['missing retain flag',{cmd:'publish',dup:false}],
    ['missing duplicate flag',{cmd:'publish',retain:false}],
    ['unexpected command',{...normal,cmd:'puback'}],
    ['null packet',null],
]){
    test(name+' rejects native control before transmission',async t=>{
        const f=await fixture(t);
        await assert.rejects(f.native(volume(3),flags),/retained, duplicate or unknown MQTT delivery refused/);
        assertNoTx(f);
    });
}
test('missing MQTT packet rejects before transmission',async t=>{
    const f=await fixture(t);
    await assert.rejects(f.missing('sendBasic',state('LOCK')),/retained, duplicate or unknown MQTT delivery refused/);
    assertNoTx(f);
});
test('blocked packet context does not leak into a subsequent frontend request',async t=>{
    const f=await fixture(t);
    await assert.rejects(f.native(volume(3),{...normal,retain:true}),/delivery refused/);
    // The real frontend calls onMessage directly without packet metadata.
    assertAccepted(await f.frontend(volume(2)));
    assertOneTx(f,'setVolume');
    assert.equal(f.ext.lastTx.volume,2);
});
test('blocked and valid MQTT requests concurrently retain their own packet context',async t=>{
    const f=await fixture(t);
    const [bad,good]=await Promise.allSettled([
        f.native(volume(3),{...normal,dup:true}),
        f.native(state('LOCK')),
    ]);
    assert.equal(bad.status,'rejected');
    assert.match(bad.reason.message,/delivery refused/);
    assert.equal(good.status,'fulfilled');
    assertAccepted(good.value);
    assertOneTx(f,'lockRemote');
});
test('missing guard rejects even frontend requests',async t=>{
    const f=await fixture(t);
    f.ext.stopBasicMqttGuard();
    await assert.rejects(f.frontend(volume(2)),/require the MQTT packet guard/);
    assertNoTx(f);
});
test('changed MQTT listener order fails closed',async t=>{
    const f=await fixture(t);
    const extra=()=>{};
    f.client.prependListener('message',extra);
    await assert.rejects(f.native(volume(2)),/require the MQTT packet guard/);
    assertNoTx(f);
    f.client.removeListener('message',extra);
    assertAccepted(await f.native(volume(2)));
    assertOneTx(f,'setVolume');
});
test('two overlapping native commands: only first reaches adapter',async t=>{
    const f=await fixture(t);
    f.adapter.pause();
    const first=f.native(state('LOCK'));
    await Promise.resolve();
    assert.equal(f.ext.basicInFlight,true);
    assert.equal(f.ext.explicitTxInFlight,1);
    await assert.rejects(f.native(state('UNLOCK')),/another explicit operation/);
    assertNoTx(f);
    f.adapter.resume();
    assertAccepted(await first);
    assertOneTx(f,'lockRemote');
});
test('native command in progress blocks HA arm and explicit command',async t=>{
    const f=await fixture(t);
    f.adapter.pause();
    const first=f.native(state('LOCK'));
    await Promise.resolve();
    await assert.rejects(f.packet('arm',arm()),/native control in progress/);
    await assert.rejects(f.packet('remoteUnlock',remote()),/native control in progress/);
    assertNoTx(f);
    f.adapter.resume();
    assertAccepted(await first);
    assertOneTx(f,'lockRemote');
    assert.equal(f.ext.armedUntil,0);
});
test('HA arm and overlapping HA lock each prevent native command',async t=>{
    const f=await fixture(t);
    await f.packet('arm',arm());
    await assert.rejects(f.native(state('UNLOCK')),/another explicit operation/);
    assertNoTx(f);
    f.adapter.pause();
    const first=f.packet('remoteLock',remote());
    await Promise.resolve();
    assert.equal(f.ext.explicitTxInFlight,1);
    await assert.rejects(f.native(state('UNLOCK')),/another explicit operation/);
    assertNoTx(f);
    f.adapter.resume();
    assertAccepted(await first);
    assertOneTx(f,'lockRemote');
});
test('native volume blocked during administrative transmission and its protection window',async t=>{
    const f=await fixture(t);
    await f.packet('arm',arm());
    f.adapter.pause();
    const first=f.packet('deleteUser',{...remote(),userId:8});
    // sendCoded awaits codec before entering sendRaw.
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(f.ext.explicitTxInFlight,1);
    await assert.rejects(f.native(volume(2)),/another explicit operation/);
    assertNoTx(f);
    f.adapter.resume();
    assertAccepted(await first);
    assertOneTx(f,'deleteUser');
    await assert.rejects(f.native(volume(2)),/recent administrative operation/);
    assert.equal(f.adapter.frames.length,1);
    assert.equal(f.ext.lastTx.operation,'deleteUser');
    // Model passage of the 120-second protection window without real delays.
    f.ext.lastTx.at=Date.now()-120001;
    assertAccepted(await f.native(volume(2)));
    assert.equal(f.adapter.frames.length,2);
    assert.equal(f.ext.lastTx.operation,'setVolume');
});
test('disabled native controls do not disable authorized HA controls',async t=>{
    const f=await fixture(t);
    f.entity.options.mfr_basic_controls=false;
    await assert.rejects(f.native(volume(2)),/enabled, uniquely matched lock/);
    assertNoTx(f);
    await f.packet('arm',arm());
    assertAccepted(await f.packet('remoteLock',remote()));
    assertOneTx(f,'lockRemote');
});
for(const [name,change,reason] of [
    ['opt-in removed',f=>{f.entity.options.mfr_basic_controls=false;},/native controls disabled or MQTT packet guard unavailable/],
    ['guard removed',f=>f.ext.stopBasicMqttGuard(),/native controls disabled or MQTT packet guard unavailable/],
    ['short address changed',f=>{f.dev.networkAddress++;},/target changed while awaiting transport/],
    ['second compatible device added',f=>f.setDevices([f.dev,{...f.dev,ieeeAddr:'0x0011223344556688'}]),/target changed while awaiting transport/],
]){
    test(name+' while queued rejects before adapter transmission',async t=>{
        const f=await fixture(t);
        f.adapter.pause();
        const pending=f.native(volume(2));
        await Promise.resolve();
        assert.equal(f.ext.basicInFlight,true);
        change(f);
        f.adapter.resume();
        await assert.rejects(pending,reason);
        assertNoTx(f);
        assert.equal(f.ext.explicitTxInFlight,0);
        assert.equal(f.ext.basicInFlight,false);
    });
}
test('native authorization expires while waiting in transport queue',async t=>{
    const f=await fixture(t);
    const now=Date.now();
    const clock=t.mock.method(Date,'now',()=>now);
    f.adapter.pause();
    const pending=f.native(volume(2));
    await Promise.resolve();
    assert.equal(f.ext.basicInFlight,true);
    clock.mock.mockImplementation(()=>now+30001);
    f.adapter.resume();
    await assert.rejects(pending,/authorization expired while awaiting transport/);
    assertNoTx(f);
    assert.equal(f.ext.basicInFlight,false);
});


// MFR 1001 experimental diagnostics, synthetic frames only.
import {ZStackTransport} from '../zigbee2mqtt/external_extensions/intelbras_mfr/zstack.mjs';
function syntheticInbound(modelId,clear) {
    const key=createHash('sha256').update(Buffer.from(ieeeAddr.slice(2),'hex').reverse()).digest();
    const iv=createHash('sha256').update(modelId,'ascii').digest().subarray(0,16);
    const cipher=createCipheriv('aes-256-cbc',key,iv);
    return Buffer.concat([Buffer.from([1]),cipher.update(clear),cipher.final()]);
}
function syntheticDecode(modelId,clear) {
    return codec.decodeInboundDiagnostic({ieeeAddr,modelId,data:syntheticInbound(modelId,clear)});
}
test('MFR1001 RX05 without trailer is accepted only for experimental model',()=>{
    const clear=Buffer.from([5,0,5,0x2f,4,0,1,1]);
    assert.equal(syntheticDecode('gfj5esbz',clear).decoded?.type,0x2f);
    assert.equal(syntheticDecode('4UYLTLTE',clear).decoded,null);
    const withTrailer=Buffer.concat([clear,Buffer.alloc(9)]);
    assert.equal(syntheticDecode('4UYLTLTE',withTrailer).decoded?.type,0x2f);
    assert.equal(syntheticDecode('gfj5esbz',withTrailer).decoded,null);
});
test('MFR1001 RX23 without trailer is model-specific',()=>{
    const clear=Buffer.from([0x23,0,10,0,0,0,0,0,8,0,0,1,0]);
    assert.equal(syntheticDecode('gfj5esbz',clear).decoded?.events[0].lock_state,'locked');
    assert.equal(syntheticDecode('4UYLTLTE',clear).decoded,null);
    assert.equal(syntheticDecode('4UYLTLTE',Buffer.concat([clear,Buffer.alloc(9)])).decoded?.events[0].lock_state,'locked');
});
test('short frames remain rejected and only bounded header metadata is returned for MFR1001',()=>{
    const result=syntheticDecode('gfj5esbz',Buffer.from([0x24,0,2,0xab,0xcd]));
    assert.deepEqual(result,{decoded:null,reason:'clear_frame_too_short',diagnostic:{clear_bytes:5,header_candidate:0x24}});
    assert.deepEqual(syntheticDecode('4UYLTLTE',Buffer.from([0x24,0,2,0xab,0xcd])),{decoded:null,reason:'clear_frame_too_short'});
    assert.equal(syntheticDecode('gfj5esbz',Buffer.from([1,2])).diagnostic.header_candidate,null);
});
test('ZStack UART confirm diagnostics are observational, scoped to tracked IDs, and not delivery callbacks',async()=>{
    const adapter=new ZStackAdapter(), logs=[], confirmations=[];
    const tr=new ZStackTransport(adapter,{debug:x=>logs.push(x)},{isLive:()=>true,acceptsSource:()=>true,onRx(){},onConfirm:x=>confirmations.push(x)});
    await tr.start();
    try {
        await tr.sendFrame({destination:networkAddress,sourceEndpoint:1,transactionId:7,data:Buffer.alloc(5),requestAck:true,diagnostic:true});
        const raw=Buffer.from([0xfe,3,0x44,0x80,0,1,7,0]);raw[7]=raw.subarray(1,7).reduce((a,b)=>a^b,0);
        adapter.znp.transport.emit('data',raw.subarray(0,4));
        adapter.znp.transport.emit('data',raw.subarray(4));
        assert.ok(logs.some(x=>x.includes('origin=uart txId=7')));
        assert.equal(confirmations.length,0);
        adapter.znp.emit('received',{subsystem:4,command:{name:'dataConfirm'},payload:{endpoint:1,transid:7,status:0}});
        assert.ok(logs.some(x=>x.includes('origin=parsed txId=7')));
        assert.equal(confirmations.length,1);
        await tr.sendFrame({destination:networkAddress,sourceEndpoint:1,transactionId:7,data:Buffer.alloc(5),requestAck:true});
        const n=logs.length;
        adapter.znp.transport.emit('data',raw);
        assert.equal(logs.length,n);
    } finally {await tr.stop();}
});


// Synthetic, no physical lock or production identity.
const probeArgs={ieeeAddr,networkAddress,volume:2};
const key1001=createHash('sha256').update(Buffer.from(ieeeAddr.slice(2),'hex').reverse()).digest();
const iv1001=createHash('sha256').update('gfj5esbz','ascii').digest().subarray(0,16);
function clear1001(data){const c=createDecipheriv('aes-256-cbc',key1001,iv1001);return Buffer.concat([c.update(data.subarray(1)),c.final()]);}
function wrap1001(hex){const c=createCipheriv('aes-256-cbc',key1001,iv1001);return Buffer.concat([Buffer.from([1]),c.update(Buffer.from(hex,'hex')),c.final()]);}
test('MFR1001 conventional grammar probe retains CBC envelope and rejects out-of-range level',()=>{
    const frame=encodeMfr1001VolumeProbe(probeArgs);
    assert.equal(clear1001(frame).toString('hex'),'0400051304000102');
    assert.throws(()=>encodeMfr1001VolumeProbe({...probeArgs,volume:4}));
    const short=codec.decodeInboundDiagnostic({ieeeAddr,modelId:'gfj5esbz',data:wrap1001('240000')});
    assert.equal(short.decoded,null);assert.equal(short.diagnostic.family_candidate.clock_request_candidate,true);
    const echo=codec.decodeInboundDiagnostic({ieeeAddr,modelId:'gfj5esbz',data:wrap1001('0500051304000102')});
    assert.equal(echo.diagnostic.family_candidate.volume_candidate,2);
    assert.equal(echo.decoded.volumeReported,2);
    assert.deepEqual(echo.decoded.events,[{event:"volume_report",volume:2}]);
});
test('MFR1001 probe requires opt-in and fresh packet, legacy writes blocked even with stale native option',async t=>{
    const f=await fixture(t,'gfj5esbz');
    await assert.rejects(f.packet('arm',arm()),/legacy writers disabled/);
    await assert.rejects(f.native(state('UNLOCK')));
    await assert.rejects(f.packet('mfr1001VolumeProbe',probeArgs),/opt-in/);
    f.entity.options.mfr1001_volume_probe=true;
    await assert.rejects(f.packet('mfr1001VolumeProbe',probeArgs,{...normal,retain:true}),/fresh MQTT/);
    await assert.rejects(f.packet('mfr1001VolumeProbe',probeArgs,{...normal,dup:true}),/fresh MQTT/);
    assertNoTx(f);
    assertAccepted(await f.packet('mfr1001VolumeProbe',probeArgs));
    assert.equal(f.adapter.frames.length,1);
    assert.equal(f.adapter.frames[0].options,0x10);
    assert.equal(clear1001(f.adapter.frames[0].data).toString('hex'),'0400051304000102');
    await assert.rejects(f.packet('mfr1001VolumeProbe',probeArgs),/45 seconds/);
    assert.equal(f.adapter.frames.length,1);
});
test('MFR1001 probe rechecks opt-in inside adapter queue',async t=>{
    const f=await fixture(t,'gfj5esbz');f.entity.options.mfr1001_volume_probe=true;
    f.adapter.pause();const work=f.packet('mfr1001VolumeProbe',probeArgs);
    const rejection=assert.rejects(work,/permission changed|opt-in/);
    await Promise.resolve();f.entity.options.mfr1001_volume_probe=false;f.adapter.resume();
    await rejection;assertNoTx(f);
});
test('MFR1001 trial cannot target CBC 3000 V',async t=>{
    const f=await fixture(t);f.entity.options.mfr1001_volume_probe=true;
    await assert.rejects(f.packet('mfr1001VolumeProbe',probeArgs),/opt-in/);assertNoTx(f);
});


const clockArgs={ieeeAddr,networkAddress,mode:'manual',timeZone:'America/Sao_Paulo'};
const armClock={...clockArgs,mode:'next_request'};
const emit1001=(f,clear)=>f.ext.emitDecodedRx('test',networkAddress,wrap1001(clear));
test('MFR1001 exact volume report publishes telemetry; malformed or legacy 0xd3 does not',async t=>{
    const f=await fixture(t,'gfj5esbz');
    for(const hex of ['0500051301000102','0500051304000104','050005d304000102'])emit1001(f,hex);
    assert.equal(f.publications.filter(x=>x.topic.endsWith('/volume_reported')).length,0);
    emit1001(f,'0500051304000102');
    const actual=f.publications.filter(x=>x.topic.endsWith('/volume_reported'));
    assert.equal(actual.length,1);assert.equal(JSON.parse(actual[0].payload).volume,2);
    assertNoTx(f);
});
test('MFR1001 clock encoder preserves model CBC and UTC/local fields, rejects invalid timezone',()=>{
    const nowMs=Date.UTC(2026,11,18,12);
    const clear=clear1001(encodeMfr1001ClockProbe({...clockArgs,nowMs}));
    assert.equal(clear.subarray(0,3).toString('hex'),'240008');
    assert.equal(clear.readUInt32BE(3),nowMs/1000);
    assert.equal(clear.readUInt32BE(7),nowMs/1000-10800);
    assert.throws(()=>encodeMfr1001ClockProbe({...clockArgs,timeZone:'not/a/zone',nowMs}));
});
test('MFR1001 manual clock is fresh MQTT-only, shares cooldown with volume, and does not claim RTC success',async t=>{
    const f=await fixture(t,'gfj5esbz');
    await assert.rejects(f.packet('mfr1001ClockProbe',clockArgs),/opt-in/);
    f.entity.options.mfr1001_clock_probe_enabled=true;
    await assert.rejects(f.packet('mfr1001ClockProbe',clockArgs,{...normal,retain:true}),/fresh MQTT/);
    await assert.rejects(f.packet('mfr1001ClockProbe',clockArgs,{...normal,dup:true}),/fresh MQTT/);
    await assert.rejects(f.missing('mfr1001ClockProbe',clockArgs),/fresh MQTT/);
    assertNoTx(f);
    assertAccepted(await f.packet('mfr1001ClockProbe',clockArgs));
    assert.equal(f.adapter.frames.length,1);
    assert.equal(clear1001(f.adapter.frames[0].data).subarray(0,3).toString('hex'),'240008');
    assert.equal(f.ext.clockLastSentAt,null);
    f.entity.options.mfr1001_volume_probe=true;
    await assert.rejects(f.packet('mfr1001VolumeProbe',probeArgs),/45 seconds/);
    assert.equal(f.adapter.frames.length,1);
});
test('MFR1001 one-shot clock request requires an exact candidate and explicit fresh arm; duplicate does not transmit again',async t=>{
    const f=await fixture(t,'gfj5esbz');
    f.entity.options.mfr1001_clock_probe_enabled=true;
    emit1001(f,'240000');assertNoTx(f);
    assert.deepEqual(await f.packet('mfr1001ClockProbe',armClock),{armed:true});
    emit1001(f,'24000100');assertNoTx(f);
    emit1001(f,'240000');emit1001(f,'240000');
    await f.adapter.tail;
    assert.equal(f.adapter.frames.length,1);
    assert.equal(f.ext.mfr1001ClockArm,null);
    emit1001(f,'240000');
    await f.adapter.tail;assert.equal(f.adapter.frames.length,1);
});
test('MFR1001 disabled, expired, or cancelled clock arm does not transmit',async t=>{
    const f=await fixture(t,'gfj5esbz');
    f.entity.options.mfr1001_clock_probe_enabled=true;
    await f.packet('mfr1001ClockProbe',armClock);
    f.ext.mfr1001ClockArm.at-=600001;
    emit1001(f,'240000');assertNoTx(f);
    await f.packet('mfr1001ClockProbe',armClock);
    f.entity.options.mfr1001_clock_probe_enabled=false;
    emit1001(f,'240000');assertNoTx(f);
    f.entity.options.mfr1001_clock_probe_enabled=true;
    await f.packet('mfr1001ClockProbe',armClock);
    await f.packet('mfr1001ClockProbe',{...clockArgs,mode:'cancel'});
    emit1001(f,'240000');assertNoTx(f);
});
test('MFR1001 requested clock rechecks opt-in at dispatch',async t=>{
    const f=await fixture(t,'gfj5esbz');
    f.entity.options.mfr1001_clock_probe_enabled=true;
    await f.packet('mfr1001ClockProbe',armClock);
    f.adapter.pause();emit1001(f,'240000');
    f.entity.options.mfr1001_clock_probe_enabled=false;
    f.adapter.resume();await f.adapter.tail;assertNoTx(f);
});
test('MFR1001 manual probe rejects foreign model and changed target',async t=>{
    const f=await fixture(t);
    f.entity.options.mfr1001_clock_probe_enabled=true;
    await assert.rejects(f.packet('mfr1001ClockProbe',clockArgs),/opt-in/);assertNoTx(f);
});
test('MFR1001 reports UTC drift in the existing local-projection MQTT schema',async t=>{
    const f=await fixture(t,'gfj5esbz');
    f.entity.options.mfr1001_clock_probe_enabled=true;
    await f.packet('mfr1001ClockProbe',clockArgs);
    f.ext.mfr1001ClockAttempt.at-=211000;
    const b=Buffer.from('23000d00000000000202000400000000','hex');
    b.writeUInt32BE(Math.floor(Date.now()/1000)-7,4);
    const d=syntheticDecode('gfj5esbz',b).decoded;
    assert.equal(d.clockLocalSeconds,null);
    assert.equal(d.clockUtcSeconds,b.readUInt32BE(4));
    f.ext.emitDecodedRx('test',networkAddress,syntheticInbound('gfj5esbz',b));
    assert.ok(f.logs.some(x=>x.includes('delta_utc_seconds')&&x.includes('probe_age_ms')));
    assert.ok(f.logs.some(x=>x.includes('reference_zero=true')));
    const messages=f.publications.filter(x=>x.topic.endsWith('/clock_observation'));
    assert.equal(messages.length,1);
    const report=JSON.parse(messages[0].payload);
    assert.deepEqual(Object.keys(report).sort(),['ieee_addr','observed_at','clock_local_epoch','expected_local_epoch','time_zone','time_zone_source','timezone_offset_seconds','drift_seconds','within_15_seconds','recent_sync_request'].sort());
    assert.equal(report.clock_local_epoch,b.readUInt32BE(4)-10800);
    assert.equal(report.timezone_offset_seconds,-10800);
    assert.ok(Math.abs(report.drift_seconds+7)<=1);
    assert.equal(report.within_15_seconds,true);
    assert.equal(report.recent_sync_request,false);
    assert.equal(report.time_zone_source,'last_clock_sync');
    assert.equal(f.adapter.frames.length,1);
});
test('MFR1001 zero epoch is unavailable; passive observation does not send RTC commands',async t=>{
    const f=await fixture(t,'gfj5esbz');
    emit1001(f,'23000d00000000000202000400000000');
    assert.ok(f.logs.some(x=>x.includes('clock observation unavailable')));
    assert.ok(!f.publications.some(x=>x.topic.endsWith('/clock_observation')));
    assertNoTx(f);
});
test('MFR1001 native volume opt-in permits direct frontend only or fresh MQTT',async t=>{
    const f=await fixture(t,'gfj5esbz');
    await assert.rejects(f.packet('mfr1001SetVolume',probeArgs),/opt-in/);
    f.entity.options.mfr1001_volume_control=true;
    await assert.rejects(f.packet('mfr1001SetVolume',probeArgs,{...normal,retain:true}),/fresh MQTT/);
    await assert.rejects(f.packet('mfr1001SetVolume',probeArgs,{...normal,dup:true}),/fresh MQTT/);
    await assert.rejects(f.missing('mfr1001SetVolume',probeArgs),/fresh MQTT/);
    await assert.rejects(f.packet('mfr1001SetVolume',{...probeArgs,volume:4}),/integer 0..3/);
    await assert.rejects(f.native(state('UNLOCK')));
    assertNoTx(f);
    const frontend=()=>f.mqtt.onMessage('test/lock/set',Buffer.from(JSON.stringify({method:'mfr1001SetVolume',args:probeArgs})));
    assertAccepted(await frontend());
    assert.equal(f.adapter.frames.length,1);
    assert.equal(clear1001(f.adapter.frames[0].data).toString('hex'),'0400051304000102');
    assert.ok(!f.publications.some(x=>x.topic.endsWith('/volume_reported')));
    emit1001(f,'0500051304000102');
    assert.equal(f.publications.filter(x=>x.topic.endsWith('/volume_reported')).length,1);
});
test('MFR1001 native volume rechecks opt-in in the queue',async t=>{
    const f=await fixture(t,'gfj5esbz');f.entity.options.mfr1001_volume_control=true;
    f.adapter.pause();
    const work=f.packet('mfr1001SetVolume',probeArgs);
    const rejection=assert.rejects(work,/permission changed|opt-in/);
    await Promise.resolve();f.entity.options.mfr1001_volume_control=false;f.adapter.resume();
    await rejection;assertNoTx(f);
});
test('MFR1001 local administration diagnostics retain shapes, not credential identities',async t=>{
    const f=await fixture(t,'gfj5esbz');
    const enroll='05000d3600000901ff01123456780200';
    const remove='05000d37000009010001123456780100';
    const tlv='2300100000000000d600000700011234567800';
    for(const hex of [enroll,remove,tlv])emit1001(f,hex);
    const lines=f.logs.filter(x=>x.includes('[MFR1001-DIAG]'));
    assert.ok(lines.some(x=>x.includes('enrollment_observation')&&x.includes('"stage":255')));
    assert.ok(lines.some(x=>x.includes('deletion_observation')&&x.includes('"status":0')));
    assert.ok(lines.some(x=>x.includes('TLV shape')&&x.includes('"change_code":1')));
    assert.ok(lines.every(x=>!/(group_ref|slot_ref|credential_id|user_id|1234|5678)/.test(x)));
    assertNoTx(f);
    assert.ok(!f.publications.some(x=>x.topic.endsWith('/credential_confirmation')));
});
