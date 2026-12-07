import test from 'node:test';
import assert from 'node:assert/strict';
import MFR from '../zigbee2mqtt/external_extensions/intelbras_mfr/main.mjs';

const token='a'.repeat(32);
const ieee='0x0011223344556677';
const remote={event:'access',method:'remote'};
const open={event:'lock_state',lock_state:'unlocked',lock_source:'dp08'};
const inside={event:'access',method:'inside'};

function fixture({operation='unlockRemote',accepted=true,replySeen=true,at=Date.now(),requestToken=token}={}) {
    // Exercise the real publishing method; stub only external IO and identity.
    const ext=new MFR(null,null,null,null,null,null,null,null,null,{debug(){}});
    Object.defineProperty(ext,'targetIeee',{value:ieee});
    ext.selectedLockModelId='4UYLTLTE';
    ext.haReadModel.lock_state='locked';
    const events=[];
    ext.publishAccess=event=>events.push(event);
    ext.mfr3000v.remoteAttempt={at,finished:false,localRevision:0,token:requestToken};
    ext.mfr3000v.lastTx={at,operation,controlReplySeen:replySeen,controlReplyAccepted:accepted,
        remoteOpenAttributed:false,localAccessRevisionAtSend:0,remoteAttempt:ext.mfr3000v.remoteAttempt};
    const emit=event=>ext.publishHaEvents({events:[event]},new Date().toISOString());
    return {ext,events,emit};
}

test('RX31 then DP29 then DP08: explicit access carries token once',()=>{
    const {ext,events,emit}=fixture();
    emit(remote);
    assert.equal(events.length,1);
    assert.equal(events[0].remote_operation_id,token);
    assert.equal(ext.haReadModel.lock_state,'locked');
    emit(open);
    assert.equal(ext.haReadModel.lock_state,'unlocked');
    assert.equal(events.length,1);
    assert.equal(ext.mfr3000v.remoteAttempt.token,null);
});

test('RX31 then DP08 then DP29: inferred access carries token once',()=>{
    const {events,emit}=fixture();
    emit(open);
    emit(remote);
    assert.equal(events.length,1);
    assert.equal(events[0].remote_operation_id,token);
});

for (const [name,options] of [
    ['no account token',{requestToken:null}],
    ['no accepted reply',{replySeen:false}],
    ['failed reply',{accepted:false}],
    ['lock command',{operation:'lockRemote'}],
    ['expired command',{at:Date.now()-21000}],
]) {
    test(name+' leaves explicit access anonymous',()=>{
        const {events,emit}=fixture(options);
        emit(remote);
        assert.equal(events.length,1);
        assert.equal(events[0].remote_operation_id,undefined);
    });
}
test('intervening local access prevents remote attribution',()=>{
    const {events,emit}=fixture();
    emit(inside);
    emit(remote);
    emit(open);
    assert.equal(events.length,2);
    assert.ok(events.every(e=>e.remote_operation_id===undefined));
});
test('competing transmission prevents attribution',()=>{
    const {ext,events,emit}=fixture();
    ext.mfr3000v.explicitTxInFlight=1;
    emit(remote);
    assert.equal(events[0].remote_operation_id,undefined);
});
test('superseded attempt cannot attribute a remote access',()=>{
    const {ext,events,emit}=fixture();
    ext.mfr3000v.remoteAttempt={...ext.mfr3000v.remoteAttempt,token:'b'.repeat(32)};
    emit(remote);
    assert.equal(events[0].remote_operation_id,undefined);
});
test('repeated explicit report cannot reuse a consumed token',()=>{
    const {events,emit}=fixture();
    emit(remote);
    emit(remote);
    assert.equal(events.filter(e=>e.remote_operation_id===token).length,1);
});
