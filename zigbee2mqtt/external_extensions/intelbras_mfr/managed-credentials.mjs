// Permanent credential application evidence, with a single durable mailbox.
// HA owns the registry; this is not a second inventory or secret store.
import {fail,normalizedIeee} from './common.mjs';
import {ManagedCredentialStore} from './persistence.mjs';

const KIND=Object.freeze({pin:1,rfid:2,bio:3,group:0});
const WINDOW=120000;
const OPTION='mfr7000_managed_credentials';

export class ManagedCredentials {
    constructor(ports,{busy,legacyStore}){
        this.ports=Object.freeze({...ports});
        this.otherBusy=busy;
        this.legacyStore=legacyStore;
        this.store=new ManagedCredentialStore();
        this.attempt=null;
    }
    reset(){this.attempt=null;}
    enabled(ieee){return this.ports.zigbee?.resolveEntity?.(ieee)?.options?.[OPTION]===true;}
    legacyAllowed(ieee){return !this.enabled(ieee)&&!this.store.read();}
    busy(){
        const row=this.store.read(),now=Date.now();
        return !!row&&(now<row.started_at||now-row.started_at<WINDOW);
    }
    target(ieeeAddr,networkAddress){
        const p=this.ports;
        if(!p.isLive()||p.targetIeee()!==normalizedIeee(ieeeAddr)||p.modelId()!=='LC0001'||
            p.transport()?.name!=='Ember (experimental)'||!p.acceptsSource(networkAddress)||
            !this.enabled(ieeeAddr)||!p.mqttGuardReady()||p.mqttContext.getStore()?.blocked!==false)
            fail('managed credentials require enabled option, active Ember target and fresh MQTT');
    }
    publish(row){
        const result={version:1,operation_id:row.operation_id,model_id:'LC0001',ieee_addr:row.ieee_addr,
            generation:row.generation,action:row.action,group_id:row.group_id,kind:row.kind,slot:row.slot,
            application_confirmed:true,delivery:'confirmed'};
        try{Promise.resolve(this.ports.mqtt?.publish?.('intelbras_mfr/credential_evidence_v1',JSON.stringify(result),
            {clientOptions:{retain:false,qos:1}})).catch(()=>{});}catch{}
    }
    async execute(request,{ieeeAddr,networkAddress}){
        this.target(ieeeAddr,networkAddress);
        const op=request.operation,p=request.parameters,old=this.store.read();
        if(old&&old.ieee_addr!==ieeeAddr)fail('managed credential mailbox belongs to another device');
        if(['credential.result','credential.ack','credential.review'].includes(op)){
            if(!old||old.operation_id!==p.expected_operation_id||old.generation!==p.generation)
                fail('managed credential mailbox mismatch');
            if(op==='credential.result'){
                if(!['confirmed','acknowledged'].includes(old.state))fail('no confirmed application evidence');
                this.publish(old);
            }else if(op==='credential.ack'){
                if(!['confirmed','acknowledged'].includes(old.state))fail('no confirmed evidence to acknowledge');
                if(old.state==='confirmed')this.store.write({...old,state:'acknowledged'});
            }else{
                if(old.state!=='pending'||Date.now()-old.started_at<WINDOW)
                    fail('review requires elapsed correlation window and verified no effect');
                this.store.write({...old,state:'reviewed_no_effect'});
            }
            return {localCompleted:true,transportAccepted:false,applicationConfirmed:false};
        }
        if(this.otherBusy()||this.busy()||old&&!['acknowledged','reviewed_no_effect'].includes(old.state))
            fail('managed credential operation pending or evidence not acknowledged');
        if(old&&(old.operation_id===request.operation_id||old.generation!==p.generation))
            fail('duplicate operation or generation mismatch; reconcile before dispatch');
        if(this.legacyStore.read().length)fail('legacy trial credentials require review before managed operations');
        return this.ports.transactions.execute({ieeeAddr,networkAddress,deadline:request.expires_at,
            scope:'lc0001',exclusive:true,requestId:request.operation_id},async lease=>{
            this.target(ieeeAddr,networkAddress);
            if(JSON.stringify(this.store.read())!==JSON.stringify(old)||this.legacyStore.read().length)
                fail('managed credential state changed while queued');
            const action=op==='credential.enroll'?'enroll':op==='credential.delete'?'delete':'group_delete';
            const row={version:1,ieee_addr:ieeeAddr,generation:p.generation,operation_id:request.operation_id,
                action,group_id:p.group_id,kind:action==='group_delete'?'group':p.kind,
                slot:action==='enroll'?null:action==='group_delete'?999:p.slot,
                started_at:Date.now(),state:'pending'};
            const job={row,networkAddress,transactionId:this.ports.transport().nextTransactionId(),
                accepted:false,delivery:null,slot:null,reply:false,terminal:false,done:false};
            this.store.write(row);
            this.attempt=job;
            const destination=networkAddress,transactionId=job.transactionId;
            try{
                const receipt=await this.ports.transactions.submit(lease,{sourceEndpoint:0,transactionId,operation:op},
                    ()=>action==='group_delete'?this.ports.transport().sendMfr7000TemporaryTrial({
                        destination,transactionId,ieeeAddr,action:'DELETE_EMPTY_GROUP',group:row.group_id
                    }):this.ports.transport().sendMfr7000CredentialTrial({destination,transactionId,ieeeAddr,
                        action:action==='enroll'?'START':'DELETE',kind:KIND[row.kind],group:row.group_id,
                        ...(action==='delete'?{slot:row.slot}:{})}));
                job.accepted=receipt?.accepted===true;
                if(!job.accepted)fail('managed credential submission not accepted');
                this.finish(job);
                return {transportAccepted:true,applicationConfirmed:false};
            }catch{fail('managed credential submission uncertain; no retry');}
        });
    }
    current(job){
        const now=Date.now(),p=this.ports;
        return !!job&&this.attempt===job&&p.isLive()&&p.targetIeee()===job.row.ieee_addr&&p.modelId()==='LC0001'&&
            p.acceptsSource(job.networkAddress)&&now>=job.row.started_at&&now-job.row.started_at<WINDOW;
    }
    onConfirm({sourceEndpoint,transactionId,outcome}){
        const j=this.attempt;
        if(!this.current(j)||sourceEndpoint!==0||transactionId!==j.transactionId)return false;
        if(j.delivery===null){j.delivery=outcome;this.finish(j);}
        return true;
    }
    onRx(decoded,sourceNwk){
        const j=this.attempt;
        if(!this.current(j)||j.networkAddress!==sourceNwk||j.terminal||j.done)return;
        const r=j.row;
        for(const ev of decoded.events){
            if(ev.kind!==KIND[r.kind]||ev.group_ref!==r.group_id)continue;
            if(r.action==='enroll'&&ev.event==='enrollment_observation'){
                if(ev.stage===0&&ev.detail===0&&ev.slot_ref>=1&&ev.slot_ref<999&&j.slot===null)j.slot=ev.slot_ref;
                if(ev.stage===0xfd||ev.stage===0xfe){j.terminal=true;return;}
                if(ev.stage===0xff&&ev.detail===0&&j.slot===ev.slot_ref&&j.slot!==null){
                    j.reply=true;j.terminal=true;this.finish(j);return;
                }
            }else if(r.action!=='enroll'&&ev.event==='deletion_observation'&&ev.slot_ref===r.slot){
                j.terminal=true;
                if(ev.status===255){j.slot=r.slot;j.reply=true;this.finish(j);}
                return;
            }
        }
    }
    finish(j){
        if(!this.current(j)||j.done||!j.accepted||j.delivery!=='confirmed'||!j.reply)return;
        j.done=true;
        try{
            const row=this.store.read();
            if(JSON.stringify(row)!==JSON.stringify(j.row))fail('managed credential mailbox changed');
            const confirmed={...row,slot:j.slot,state:'confirmed'};
            this.store.write(confirmed);
            this.publish(confirmed);
        }catch{this.ports.logger.warn?.('[MFR] managed credential evidence requires storage review');}
    }
}
