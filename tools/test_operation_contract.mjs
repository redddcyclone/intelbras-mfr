import test from 'node:test';
import assert from 'node:assert/strict';
import {parseOperationRequest} from '../zigbee2mqtt/external_extensions/intelbras_mfr/operation-contract.mjs';
import {modelCapabilities,modelProfile,supportsOperationV1} from '../zigbee2mqtt/external_extensions/intelbras_mfr/models.mjs';
const now=1796640000000;
const base={version:1,operation_id:'a'.repeat(32),operation:'volume.set',
    target:{ieee_addr:'0x0011223344556677',model_id:'LC0001'},expires_at:now+10000,parameters:{level:3}};
const parse=r=>parseOperationRequest(JSON.stringify(r),now);
test('v1 strict envelope, model limits, deadline, no extra fields',()=>{
    assert.deepEqual(parse(base),base);
    for(const r of [{...base,version:2},{...base,expires_at:now},{...base,expires_at:now+15001},
        {...base,extra:1},{...base,operation:'remoteUnlock'},{...base,parameters:{level:4}},
        {...base,parameters:{level:3,pin:'000000'}},{...base,target:{...base.target,model_id:'gfj5esbz'}},
        {...base,target:{...base.target,ieee_addr:'invalid'}}])assert.throws(()=>parse(r));
    assert.equal(parse({...base,target:{...base.target,model_id:'4UYLTLTE'},parameters:{level:5}}).parameters.level,5);
    assert.equal(parse({...base,operation:'clock.sync',parameters:{time_zone:'America/Sao_Paulo'}}).parameters.time_zone,'America/Sao_Paulo');
});

test('managed authorization operations are LC0001-only and explicit',()=>{
    assert.equal(parse({...base,operation:'authorization.register',parameters:{confirm:'OWNER_APPROVED_REPLACE_REMOTE_AUTHORIZATION'}}).operation,'authorization.register');
    assert.throws(()=>parse({...base,operation:'authorization.register',parameters:{}}));
    assert.throws(()=>parse({...base,target:{...base.target,model_id:'4UYLTLTE'},operation:'remote.unlock',parameters:{}}));
    assert.throws(()=>parse({...base,operation:'remote.lock',parameters:{code:'12345678'}}));
});

test('capability evidence and HA admission are independent; unknown limits are not guessed',()=>{
    const cbc=modelCapabilities('4UYLTLTE'),lc=modelCapabilities('LC0001');
    assert.deepEqual(cbc.volume_levels,[0,1,2,3,4,5]);
    assert.deepEqual(lc.volume_levels,[0,1,2,3]);
    assert.equal(cbc.remote_authorization,'zero_bytes');
    assert.equal(lc.remote_authorization,'registered_code');
    assert.equal(modelProfile('4UYLTLTE').ha_admitted,true);
    assert.equal(modelProfile('LC0001').ha_admitted,false);
    assert.equal(modelCapabilities('gfj5esbz'),null);
    assert.equal(modelCapabilities('w1ulysrx'),null);
    assert.deepEqual(lc.credential_limits,{bio:100,pin:null,rfid:100,temporary:null,dynamic:null});
    assert.equal(lc.documented_capacity.passwords,8);
    assert.equal(lc.documented_capacity.smart_mode_password_split,null);
    assert.deepEqual(cbc.credential_limits,{bio:100,pin:100,temporary:10});
    assert.ok(lc.credential_kinds.includes('rfid'));
    assert.ok(lc.credential_kinds.includes('dynamic'));
    assert.equal(lc.dynamic_pin_seconds,300);
    assert.equal(lc.group_policy,'not_observed');
    assert.equal(supportsOperationV1('4UYLTLTE','authorization.register'),false);
    assert.equal(supportsOperationV1('LC0001','authorization.register'),true);
    assert.throws(()=>lc.volume_levels.push(4),TypeError);
    assert.throws(()=>{lc.credential_limits.rfid=100;},TypeError);
});

test('automatic renewal may bind the exact existing registration',()=>{
    const parameters={expected_operation_id:'a'.repeat(32)};
    const r={...base,operation:'authorization.renew',parameters};
    assert.deepEqual(parseOperationRequest(JSON.stringify(r),now).parameters,parameters);
    assert.throws(()=>parseOperationRequest(JSON.stringify({...r,parameters:{expected_operation_id:'wrong'}}),now));
});
