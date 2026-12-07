import test from 'node:test';
import assert from 'node:assert/strict';
import {TransactionCoordinator} from '../zigbee2mqtt/external_extensions/intelbras_mfr/transaction-coordinator.mjs';

const ieeeAddr='0x0011223344556677',networkAddress=0x1234;
function fixture(){
    let active=ieeeAddr,model='LC0001',live=true;
    const queue=[];
    const transport={execute:fn=>new Promise((resolve,reject)=>queue.push(()=>Promise.resolve().then(fn).then(resolve,reject)))};
    const c=new TransactionCoordinator({targetIeee:()=>active,modelId:()=>model,isLive:()=>live,
        transport:()=>transport,acceptsSource:n=>n===networkAddress});
    const args={ieeeAddr,networkAddress,scope:'test',deadline:Date.now()+15000};
    return {c,args,queue,run:()=>queue.shift()(),setActive:v=>{active=v;c.reset();},
        setModel:v=>{model=v;},stop:()=>{live=false;c.reset();}};
}

test('early delivery is correlated without asserting application success',async()=>{
    const f=fixture();
    const p=f.c.execute(f.args,lease=>f.c.submit(lease,{sourceEndpoint:0,transactionId:1,operation:'volume'},async()=>{
        assert.equal(f.c.acceptConfirmation({sourceEndpoint:0,transactionId:1,outcome:'confirmed'}),true);
        assert.equal(f.c.snapshot()[0].local,'pending');
        assert.equal(f.c.acceptConfirmation({sourceEndpoint:0,transactionId:1,outcome:'confirmed'}),false);
        return {accepted:true,detail:'adapter receipt'};
    }));
    await f.run();assert.equal((await p).accepted,true);
    assert.equal(f.c.count(),0);
    const [row]=f.c.snapshot();
    assert.equal(row.local,'accepted');assert.equal(row.delivery,'confirmed');
    assert.equal(row.application_confirmed,undefined);assert.equal(row.transport,undefined);
});
test('exclusive lease blocks competitors; shared auxiliary leases coexist',async()=>{
    const f=fixture();
    const a=f.c.execute({...f.args,exclusive:true},()=>1);
    await assert.rejects(f.c.execute(f.args,()=>2),/another transaction/);
    assert.equal(f.queue.length,1);await f.run();assert.equal(await a,1);
    const b=f.c.execute(f.args,()=>2),c=f.c.execute({...f.args,scope:'auxiliary'},()=>3);
    assert.equal(f.c.count(),2);await f.run();await f.run();assert.deepEqual(await Promise.all([b,c]),[2,3]);
});
test('target ABA, changed model and expired queue never invoke work',async t=>{
    const f=fixture();let sent=0;
    const a=f.c.execute(f.args,()=>++sent);
    f.setActive(null);f.setActive(ieeeAddr);
    const rejection=assert.rejects(a,/target changed/);await f.run();await rejection;
    const b=f.c.execute(f.args,()=>++sent);
    f.setModel('4UYLTLTE');
    const second=assert.rejects(b,/target changed/);await f.run();await second;
    const now=Date.now(),clock=t.mock.method(Date,'now',()=>now);
    const c=f.c.execute({...f.args,deadline:now+100},()=>++sent);
    clock.mock.mockImplementation(()=>now+101);
    const third=assert.rejects(c,/authorization expired/);await f.run();await third;
    assert.equal(sent,0);assert.equal(f.c.count(),0);
});
test('old and unrelated delivery rejected; correlation reserved through reset',async()=>{
    const f=fixture();
    const a=f.c.execute(f.args,lease=>f.c.submit(lease,{sourceEndpoint:0,transactionId:7,operation:'enroll'},async()=>({accepted:true})));
    await f.run();await a;
    assert.equal(f.c.acceptConfirmation({sourceEndpoint:1,transactionId:7,outcome:'confirmed'}),false);
    f.setActive(null);f.setActive(ieeeAddr);
    assert.equal(f.c.acceptConfirmation({sourceEndpoint:0,transactionId:7,outcome:'confirmed'}),false);
    assert.deepEqual(f.c.snapshot(),[]);
    const b=f.c.execute(f.args,lease=>f.c.submit(lease,{sourceEndpoint:0,transactionId:7,operation:'delete'},async()=>{throw Error('must not send');}));
    const rejected=assert.rejects(b,/correlation occupied/);await f.run();await rejected;
});
test('submission exception is uncertainty; rejected receipt stays separate',async()=>{
    const f=fixture();let sent=0;
    const a=f.c.execute(f.args,lease=>f.c.submit(lease,{sourceEndpoint:0,transactionId:8,operation:'probe'},async()=>{sent++;throw Error('adapter failure');}));
    const rejected=assert.rejects(a,/adapter failure/);await f.run();await rejected;
    assert.equal(sent,1);assert.equal(f.c.snapshot()[0].local,'uncertain');
    const b=f.c.execute(f.args,lease=>f.c.submit(lease,{sourceEndpoint:0,transactionId:9,operation:'probe'},async()=>({accepted:false})));
    await f.run();await b;
    assert.equal(f.c.snapshot().find(r=>r.transactionId===9).local,'rejected');
    assert.equal(f.c.acceptConfirmation({sourceEndpoint:0,transactionId:9,outcome:'confirmed'}),false);
});
