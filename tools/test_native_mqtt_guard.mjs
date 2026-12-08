import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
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

const useEmber=process.env.MFR_TEST_TRANSPORT==='ember';
class EmberAdapter extends ZStackAdapter {
    constructor(){
        super();this.ezsp=new EventEmitter();
        this.ezsp.nextSendSequence=()=>this.nextTransactionID();
        this.ezsp.ezspGetConfigurationValue=async()=>[0,2];
        this.ezsp.ezspSendUnicast=async(type,dstaddr,frame,tag,data)=>{
            assert.equal(type,0);assert.equal(frame.clusterId,0xfa0);
            assert.equal(frame.sourceEndpoint,0);assert.equal(frame.destinationEndpoint,0);
            assert.equal(frame.profileId,0);assert.equal(frame.options&0x40,0);
            this.frames.push({dstaddr,data,transid:tag,srcendpoint:frame.sourceEndpoint});
            return [0,tag];
        };
    }
}
async function fixture(t) {
    const dir=await mkdtemp(join(tmpdir(),'mfr-guard-test-'));
    const adapter=useEmber?new EmberAdapter():new ZStackAdapter(), client=new EventEmitter();
    const dev={ieeeAddr,networkAddress,modelID:'4UYLTLTE',manufacturerName:'REXENSE'};
    const entity={options:{mfr_basic_controls:true}};
    let devices=[dev], ext, lastRequest;
    const controller={adapter,getDevices:()=>devices,
        getDeviceByIeeeAddr:addr=>devices.find(d=>d.ieeeAddr===addr)};
    const zigbee={zhController:controller,resolveEntity:()=>entity};
    const mqtt={client,publish(){},isConnected:()=>true,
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
        {get:()=>({mqtt:{base_topic:'test'}})},{debug(){},info(){},warn(){}});
    ext.mfr3000v.confirmationOutbox.path=join(dir,'confirmations.json');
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
    return {ext,adapter,client,mqtt,dev,entity,packet,missing,
        native:(args,flags=normal)=>packet('sendBasic',args,flags),
        frontend:args=>mqtt.onMessage('test/lock/set',encode('sendBasic',args)),
        setDevices:rows=>{devices=rows;}};
}

function assertNoTx(f){assert.equal(f.adapter.frames.length,0);}
function assertAccepted(result){assert.deepEqual(result,{transportAccepted:true,applicationConfirmed:false});}
function assertOneTx(f,op){
    assert.equal(f.adapter.frames.length,1);
    assert.equal(f.ext.mfr3000v.lastTx.operation,op);
    assert.equal(f.ext.mfr3000v.explicitTxInFlight,0);
    assert.equal(f.ext.mfr3000v.basicInFlight,false);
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
    assert.equal(f.ext.mfr3000v.lastTx.volume,2);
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
    assert.equal(f.ext.mfr3000v.basicInFlight,true);
    assert.equal(f.ext.mfr3000v.explicitTxInFlight,1);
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
    assert.equal(f.ext.mfr3000v.armedUntil,0);
});
test('HA arm and overlapping HA lock each prevent native command',async t=>{
    const f=await fixture(t);
    await f.packet('arm',arm());
    await assert.rejects(f.native(state('UNLOCK')),/another explicit operation/);
    assertNoTx(f);
    f.adapter.pause();
    const first=f.packet('remoteLock',remote());
    await Promise.resolve();
    assert.equal(f.ext.mfr3000v.explicitTxInFlight,1);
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
    assert.equal(f.ext.mfr3000v.explicitTxInFlight,1);
    await assert.rejects(f.native(volume(2)),/another explicit operation/);
    assertNoTx(f);
    f.adapter.resume();
    assertAccepted(await first);
    assertOneTx(f,'deleteUser');
    await assert.rejects(f.native(volume(2)),/recent administrative operation/);
    assert.equal(f.adapter.frames.length,1);
    assert.equal(f.ext.mfr3000v.lastTx.operation,'deleteUser');
    // Model passage of the 120-second protection window without real delays.
    f.ext.mfr3000v.lastTx.at=Date.now()-120001;
    assertAccepted(await f.native(volume(2)));
    assert.equal(f.adapter.frames.length,2);
    assert.equal(f.ext.mfr3000v.lastTx.operation,'setVolume');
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
        assert.equal(f.ext.mfr3000v.basicInFlight,true);
        change(f);
        f.adapter.resume();
        await assert.rejects(pending,reason);
        assertNoTx(f);
        assert.equal(f.ext.mfr3000v.explicitTxInFlight,0);
        assert.equal(f.ext.mfr3000v.basicInFlight,false);
    });
}
test('native authorization expires while waiting in transport queue',async t=>{
    const f=await fixture(t);
    const now=Date.now();
    const clock=t.mock.method(Date,'now',()=>now);
    f.adapter.pause();
    const pending=f.native(volume(2));
    await Promise.resolve();
    assert.equal(f.ext.mfr3000v.basicInFlight,true);
    clock.mock.mockImplementation(()=>now+30001);
    f.adapter.resume();
    await assert.rejects(pending,/authorization expired while awaiting transport/);
    assertNoTx(f);
    assert.equal(f.ext.mfr3000v.basicInFlight,false);
});

test('target selection A -> ambiguous -> A invalidates queued CBC authorization',async t=>{
    const f=await fixture(t);
    f.adapter.pause();
    const pending=f.native(volume(2));
    await Promise.resolve();
    assert.equal(f.ext.transactions.count('cbc-explicit'),1);
    f.setDevices([f.dev,{...f.dev,ieeeAddr:'0x0011223344556688'}]);
    assert.equal(f.ext.targetIeee,null);
    f.setDevices([f.dev]);
    assert.equal(f.ext.targetIeee,ieeeAddr);
    f.adapter.resume();
    await assert.rejects(pending,/target changed while awaiting transport/);
    assertNoTx(f);
    assert.equal(f.ext.transactions.count(),0);
    assertAccepted(await f.native(volume(2)));
    assertOneTx(f,'setVolume');
    const [record]=f.ext.transactions.snapshot();
    assert.equal(record.local,'accepted');
    assert.equal(record.operation,'setVolume');
    assert.equal(record.delivery,null);
});

test('v1 CBC volume uses existing arm, target binding and common transaction evidence',async t=>{
    const f=await fixture(t);
    const request={version:1,operation_id:'a'.repeat(32),operation:'volume.set',
        target:{ieee_addr:ieeeAddr,model_id:'4UYLTLTE'},expires_at:Date.now()+10000,parameters:{level:5}};
    const args={ieeeAddr,networkAddress,value:JSON.stringify(request)};
    await assert.rejects(f.packet('executeOperationV1',args),/failed or uncertain/);
    assertNoTx(f);
    await f.packet('arm',arm());
    await assert.rejects(f.packet('executeOperationV1',args),/duplicate v1/);
    assertNoTx(f);
    request.operation_id='b'.repeat(32);args.value=JSON.stringify(request);
    assertAccepted(await f.packet('executeOperationV1',args));
    assertOneTx(f,'setVolume');
    assert.equal(f.ext.transactions.snapshot()[0].requestId,request.operation_id);
});
