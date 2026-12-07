import test from 'node:test';
import assert from 'node:assert/strict';
import {parseOperationRequest} from '../zigbee2mqtt/external_extensions/intelbras_mfr/operation-contract.mjs';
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
