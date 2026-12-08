// Durable LC0001 factory-reset reconciliation, never a factory-reset command.
// The owner has already verified the physical reset. No startup cleanup.
import {fail,normalizedIeee} from './common.mjs';
import {ResetFenceStore} from './persistence.mjs';

const GRACE=15000;

export class ResetReconciliation {
    constructor(ports,service){
        this.ports=Object.freeze({...ports});
        this.service=service;
        this.store=new ResetFenceStore();
    }
    allowed(ieee,legacy=false){
        const row=this.store.read();
        if(!row)return true;
        return row.ieee_addr===ieee&&row.phase==='applied'&&!legacy&&Date.now()>=row.applied_at+GRACE;
    }
    require(ieee,legacy=false,generation=null){
        if(!this.allowed(ieee,legacy))fail('factory reset reconciliation pending, target mismatch or legacy writer blocked');
        const row=this.store.read();
        if(generation!==null&&generation!==(row?.new_generation??0))fail('registry generation does not match reconciled lock');
    }
    target(ieeeAddr,networkAddress){
        const p=this.ports;
        if(!p.isLive()||p.targetIeee()!==normalizedIeee(ieeeAddr)||p.modelId()!=='LC0001'||
            p.transport()?.capabilities?.acknowledgedEp0!==true||!p.acceptsSource(networkAddress)||
            p.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr7000_managed_credentials!==true||
            !p.mqttGuardReady()||p.mqttContext.getStore()?.blocked!==false)
            fail('reset reconciliation requires enabled managed credentials and fresh MQTT for active lock');
    }
    validateStores(ieee,generation){
        const s=this.service;
        const records=[s.authorizationStore.read(),s.managedAuthorization.store.read(),
            s.temporaryStore.read(),s.dynamicStore.read()];
        if(records.some(r=>r&&r.ieeeAddr!==ieee)||s.credentialStore.read().some(r=>r.ieeeAddr!==ieee))
            fail('private storage belongs to another lock');
        const mailbox=s.managedCredentials.store.read();
        if(mailbox&&(mailbox.ieee_addr!==ieee||mailbox.generation!==generation))
            fail('credential mailbox binding mismatch');
    }
    async execute(request,{ieeeAddr,networkAddress}){
        this.target(ieeeAddr,networkAddress);
        const p=request.parameters,prior=this.store.read();
        const same=prior&&prior.ieee_addr===ieeeAddr&&prior.reset_id===p.reset_id&&
            prior.old_generation===p.old_generation&&prior.new_generation===p.new_generation;
        if(prior&&prior.ieee_addr!==ieeeAddr)fail('reset fence belongs to another lock');
        if(request.operation==='registry.reset_result'){
            if(!same||prior.phase!=='applied')fail('reset reconciliation not applied');
            return this.publish(prior);
        }
        if(same&&prior.phase==='applied')return this.publish(prior);
        if(this.ports.transactions.count()!==0||Date.now()>=request.expires_at)
            fail('wait for current transmissions before reset review');
        if(!same&&((prior&&prior.phase!=='applied')||p.old_generation!==(prior?.new_generation??0)))
            fail('reset generation mismatch');
        // All validation and writes are synchronous: no task can interleave
        // between the barrier, invalidation and final commit.
        this.validateStores(ieeeAddr,p.old_generation);
        const pending={version:1,ieee_addr:ieeeAddr,reset_id:p.reset_id,
            old_generation:p.old_generation,new_generation:p.new_generation,
            phase:'pending',applied_at:null};
        this.store.write(pending);
        const s=this.service;
        s.reset();
        this.ports.transactions.reset();
        // Only already validated exact-device records. The durable fence stays
        // pending after any partial failure, including a process crash.
        s.authorizationStore.clear();
        s.managedAuthorization.store.clear();
        s.managedCredentials.store.clear();
        s.credentialStore.write([]);
        s.temporaryStore.write(null);
        s.dynamicStore.write(null);
        s.managedAuthorization.storageFault=false;
        const applied={...pending,phase:'applied',applied_at:Date.now()};
        this.store.write(applied);
        return this.publish(applied);
    }
    async publish(row){
        const evidence={version:1,model_id:'LC0001',ieee_addr:row.ieee_addr,reset_id:row.reset_id,
            old_generation:row.old_generation,new_generation:row.new_generation,
            state:'reconciled',applied_at:row.applied_at};
        try{await this.ports.mqtt.publish('intelbras_mfr/registry_reset_evidence_v1',JSON.stringify(evidence),
            {clientOptions:{retain:false,qos:1}});}
        catch{fail('reset committed locally; request result again');}
        return {localCompleted:true,transportAccepted:false,applicationConfirmed:false};
    }
}
