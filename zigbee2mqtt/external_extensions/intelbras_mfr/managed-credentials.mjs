import {sendMfr7000CredentialTrial,sendMfr7000TemporaryTrial,sendMfr7000DynamicTrial} from './lc0001-link.mjs';
// Credential application evidence and private temporal PIN material.
// HA owns user metadata. Mailbox and PIN vault are committed atomically.
import {fail,normalizedIeee} from './common.mjs';
import {randomInt} from 'node:crypto';
import {temporalKey,sameProfile,validTemporalSlot} from './temporal-profile.mjs';
import {ManagedCredentialStore} from './persistence.mjs';
import {sealPin} from './pin-reveal.mjs';

const KIND=Object.freeze({pin:1,rfid:2,bio:3,group:0});
const WINDOW=120000;
const OPTION='mfr7000_managed_credentials';

export class ManagedCredentials {
    constructor(ports,{busy,legacyStore,legacyTemporal,clockInitialized}){
        this.ports=Object.freeze({...ports});
        this.otherBusy=busy;
        this.legacyStore=legacyStore;
        this.legacyTemporal=legacyTemporal;
        this.clockInitialized=clockInitialized;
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
            p.transport()?.capabilities?.acknowledgedEp0!==true||!p.acceptsSource(networkAddress)||
            !this.enabled(ieeeAddr)||!p.mqttGuardReady()||p.mqttContext.getStore()?.blocked!==false)
            fail('managed credentials require enabled option, active raw EP0 target and fresh MQTT');
    }
    publish(row){
        const result={version:1,operation_id:row.operation_id,model_id:'LC0001',ieee_addr:row.ieee_addr,
            generation:row.generation,action:row.action,kind:row.kind,slot:row.slot,
            ...(row.action.startsWith('temporal_')?{profile:row.profile}:{group_id:row.group_id}),
            application_confirmed:true,delivery:'confirmed'};
        try{Promise.resolve(this.ports.mqtt?.publish?.('intelbras_mfr/credential_evidence_v1',JSON.stringify(result),
            {clientOptions:{retain:false,qos:1}})).catch(()=>{});}catch{}
    }
    progress(job,event,extra={}){
        const row=job.row;
        const result={version:1,operation_id:row.operation_id,model_id:'LC0001',ieee_addr:row.ieee_addr,
            generation:row.generation,group_id:row.group_id,kind:row.kind,event,
            application_confirmed:false,...extra};
        try{Promise.resolve(this.ports.mqtt?.publish?.('intelbras_mfr/credential_progress_v1',JSON.stringify(result),
            {clientOptions:{retain:false,qos:1}})).catch(()=>{});}catch{}
    }

    async cancel(request,{ieeeAddr,networkAddress},old){
        const j=this.attempt,p=request.parameters;
        const eligible=()=>this.current(j)&&j.networkAddress===networkAddress&&j.row.ieee_addr===ieeeAddr&&
            j.row.action==='enroll'&&j.row.operation_id===p.expected_operation_id&&j.row.generation===p.generation&&
            j.accepted&&j.slot!==null&&!j.terminal&&!j.done&&!j.row.cancel_id&&
            this.store.read()?.state==='pending'&&JSON.stringify(this.store.read())===JSON.stringify(j.row);
        if(!old||!eligible())fail('cancel requires current active enrollment; review terminal or restarted session');
        return this.ports.transactions.execute({ieeeAddr,networkAddress,deadline:request.expires_at,
            scope:'lc0001',exclusive:true,requestId:request.operation_id},async lease=>{
            this.target(ieeeAddr,networkAddress);
            if(!eligible())fail('enrollment ended or changed while cancel queued');
            const row={...j.row,cancel_id:request.operation_id};
            const transactionId=this.ports.transport().nextTransactionId();
            this.store.write(row);
            j.row=row;
            j.cancel={transactionId,accepted:false,delivery:null,reply:false};
            this.progress(j,'cancel_submitting',{cancel_id:row.cancel_id});
            try{
                const receipt=await this.ports.transactions.submit(lease,{sourceEndpoint:0,transactionId,operation:'credential.cancel'},
                    ()=>sendMfr7000CredentialTrial(this.ports.transport(),{destination:networkAddress,transactionId,
                        ieeeAddr,action:'CLOSE',kind:KIND[row.kind],group:row.group_id}));
                j.cancel.accepted=receipt?.accepted===true;
                if(!j.cancel.accepted)fail('cancel not accepted');
                this.progress(j,'cancel_transport_accepted',{cancel_id:row.cancel_id});
                this.finishCancel(j);
                return {transportAccepted:true,applicationConfirmed:false};
            }catch{fail('cancel submission uncertain; verify physically, no retry');}
        });
    }

    finishCancel(j){
        const cancel=j.cancel;
        if(!this.current(j)||!cancel||cancel.reported||!cancel.accepted||cancel.delivery!=='confirmed'||!cancel.reply)return;
        cancel.reported=true;
        // FE is evidence of session closure, not proof of no credential.
        this.progress(j,'cancel_reply_correlated',{cancel_id:j.row.cancel_id,requires_review:true});
    }

    async execute(request,{ieeeAddr,networkAddress}){
        this.target(ieeeAddr,networkAddress);
        const op=request.operation,p=request.parameters,old=this.store.read();
        if(old&&old.ieee_addr!==ieeeAddr)fail('managed credential mailbox belongs to another device');
        if(op==='credential.reveal'){
            // Separate opt-in. A trusted broker writer is the authorization
            // boundary here; the HA caller must also authorize its own user.
            if(this.ports.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr7000_pin_reveal!==true||
                !old||old.state==='pending'||old.generation!==p.generation||
                this.ports.transactions.count('lc0001')||Date.now()>=request.expires_at)
                fail('PIN reveal unavailable');
            const v=(old.vault??[]).find(v=>v.creation_id===p.creation_id&&v.kind===p.kind&&v.slot===p.slot&&sameProfile(v.profile,p.profile));
            if(!v||Date.now()>=v.profile.end*1000)fail('no matching unexpired confirmed PIN');
            const sealed=sealPin(request,v.pin);
            if(Date.now()>=request.expires_at)fail('PIN reveal expired');
            try{await this.ports.mqtt.publish('intelbras_mfr/pin_sealed_v1',JSON.stringify(sealed),
                {clientOptions:{retain:false,qos:0}});}
            catch{fail('sealed PIN publication failed');}
            return {localCompleted:true,transportAccepted:false,applicationConfirmed:false};
        }
        if(op==='credential.cancel')return this.cancel(request,{ieeeAddr,networkAddress},old);
        if(op==='credential.review'&&p.confirm==='OWNER_VERIFIED_NO_MAILBOX_EFFECT'){
            // This is a separate explicit owner review, not an inferred result
            // from a missing file or an arbitrary previous operation.
            if(this.ports.transactions.count('lc0001')||Date.now()>=request.expires_at||
                this.legacyStore.read().length||this.legacyTemporal())
                fail('missing mailbox review unavailable');
            if(old?.operation_id===p.expected_operation_id){
                if(old.generation!==p.generation||old.state!=='reviewed_no_effect'||
                    (old.action==='review_absent'&&old.previous_operation_id!==p.previous_operation_id))
                    fail('matching mailbox requires its own review');
                return {localCompleted:true,transportAccepted:false,applicationConfirmed:false};
            }
            if(this.otherBusy()||this.busy()||
                (old?old.generation!==p.generation||old.operation_id!==p.previous_operation_id||
                    !['acknowledged','reviewed_no_effect','reviewed_inactive'].includes(old.state):
                    p.previous_operation_id!==null))
                fail('missing mailbox predecessor mismatch');
            // Same generation, exact prior terminal mailbox (or first use).
            // Preserve the vault byte-for-byte; never infer absent credentials.
            this.store.write({version:1,ieee_addr:ieeeAddr,generation:p.generation,
                operation_id:p.expected_operation_id,action:'review_absent',group_id:null,
                kind:null,slot:null,started_at:Date.now()-WINDOW,state:'reviewed_no_effect',
                previous_operation_id:p.previous_operation_id,vault:old?.vault??[]});
            return {localCompleted:true,transportAccepted:false,applicationConfirmed:false};
        }
        if(['credential.result','credential.ack','credential.review','credential.review_expired'].includes(op)){
            if(this.ports.transactions.count('lc0001'))fail('wait for current transmission to complete');
            if(!old||old.operation_id!==p.expected_operation_id||old.generation!==p.generation)
                fail('managed credential mailbox mismatch');
            if(op==='credential.result'){
                if(!['confirmed','acknowledged'].includes(old.state))fail('no confirmed application evidence');
                this.publish(old);
            }else if(op==='credential.ack'){
                if(!['confirmed','acknowledged'].includes(old.state))fail('no confirmed evidence to acknowledge');
                if(old.state==='confirmed')this.store.write({...old,state:'acknowledged'});
            }else if(op==='credential.review_expired'){
                if(old.state!=='reviewed_inactive'){
                    if(old.state!=='pending'||!old.action.startsWith('temporal_')||Date.now()-old.started_at<WINDOW)
                        fail('expired review requires pending temporal operation and elapsed correlation window');
                    const vault=old.vault??[],key=temporalKey(old.kind,old.profile),prior=vault.find(v=>temporalKey(v.kind,v.profile)===key);
                    if(old.action==='temporal_create'?!!prior:(!prior||prior.slot!==old.slot||prior.profile.start!==old.profile.start))
                        fail('expired review private identity mismatch');
                    if(Math.floor(Date.now()/1000)<Math.max(old.profile.end,prior?.profile.end??0)+60)
                        fail('wait until both possible validity windows end');
                    this.store.write({...old,state:'reviewed_inactive',pending_pin:null,vault:vault.filter(v=>v!==prior)});
                }
            }else{
                if(old.state!=='reviewed_no_effect'){
                    if(old.state!=='pending'||Date.now()-old.started_at<WINDOW)
                        fail('review requires elapsed correlation window and verified no effect');
                    this.store.write({...old,state:'reviewed_no_effect',...(old.action.startsWith('temporal_')?{pending_pin:null}:{})});
                }
            }
            return {localCompleted:true,transportAccepted:false,applicationConfirmed:false};
        }
        if(op==='credential.inactive'){
            if(this.otherBusy()||this.busy()||!old||!['acknowledged','reviewed_no_effect','reviewed_inactive'].includes(old.state)||
                old.generation!==p.generation)fail('inactive review requires idle current generation');
            const receipt={review_id:p.review_id,creation_id:p.creation_id,generation:p.generation,
                kind:p.kind,profile:p.profile,slot:p.slot};
            const prior=old.inactive_receipt;
            if(prior?.review_id===p.review_id){
                if(prior.creation_id!==p.creation_id||prior.generation!==p.generation||
                    prior.kind!==p.kind||prior.slot!==p.slot||!sameProfile(prior.profile,p.profile))
                    fail('inactive review receipt mismatch');
                return {localCompleted:true,transportAccepted:false,applicationConfirmed:false};
            }
            const vault=old.vault??[],found=vault.find(v=>v.creation_id===p.creation_id&&temporalKey(v.kind,v.profile)===temporalKey(p.kind,p.profile));
            if(!found||found.slot!==p.slot||!sameProfile(found.profile,p.profile))fail('inactive review identity mismatch');
            const now=Math.floor(Date.now()/1000);
            if(now<found.profile.start||(!(found.kind==='temporary'&&found.profile.category===0&&now<found.profile.end)&&now<found.profile.end+60))
                fail('inactive review requires permanent inactivity');
            // Commit removal and the non-secret receipt in one atomic file write.
            this.store.write({...old,vault:vault.filter(v=>v!==found),inactive_receipt:receipt});
            return {localCompleted:true,transportAccepted:false,applicationConfirmed:false};
        }
        if(this.otherBusy()||this.busy()||old&&!['acknowledged','reviewed_no_effect','reviewed_inactive'].includes(old.state))
            fail('managed credential operation pending or evidence not acknowledged');
        if(old&&(old.operation_id===request.operation_id||old.generation!==p.generation))
            fail('duplicate operation or generation mismatch; reconcile before dispatch');
        if(this.legacyStore.read().length||this.legacyTemporal())fail('legacy trial credentials require review before managed operations');
        return this.ports.transactions.execute({ieeeAddr,networkAddress,deadline:request.expires_at,
            scope:'lc0001',exclusive:true,requestId:request.operation_id},async lease=>{
            this.target(ieeeAddr,networkAddress);
            if(JSON.stringify(this.store.read())!==JSON.stringify(old)||this.legacyStore.read().length||this.legacyTemporal())
                fail('managed credential state changed while queued');
            const temporal=op.startsWith('temporal.');
            const action=temporal?op.replace('.','_'):op==='credential.enroll'?'enroll':op==='credential.delete'?'delete':'group_delete';
            const vault=old?.vault??[];
            let secret=null,existing=null;
            if(temporal){
                const profile=p.profile,now=Math.floor(Date.now()/1000);
                if(action!=='temporal_delete'&&!this.clockInitialized(ieeeAddr))fail('clock initialization required');
                existing=vault.find(v=>temporalKey(v.kind,v.profile)===temporalKey(p.kind,profile));
                if(action==='temporal_create'){
                    if(existing||vault.length>=256||profile.end<=now||
                        (p.kind==='dynamic'||profile.category===0?profile.start>now||now-profile.start>15:
                            profile.start<now+30||profile.start>now+600))fail('temporal creation outside validated window or identity occupied');
                    secret=String(p.kind==='dynamic'?randomInt(10000000,100000000):randomInt(100000,1000000));
                }else{
                    if(!existing||existing.slot!==p.slot||existing.profile.start!==profile.start||
                        (action==='temporal_delete'&&!sameProfile(existing.profile,profile))||
                        (action==='temporal_edit'&&(existing.profile.end<=now||profile.end<=now)))fail('temporal identity or validity mismatch');
                    secret=existing.pin;
                }
            }
            const row={version:1,ieee_addr:ieeeAddr,generation:p.generation,operation_id:request.operation_id,
                action,group_id:temporal?null:p.group_id,kind:action==='group_delete'?'group':p.kind,
                slot:action==='enroll'||action==='temporal_create'?null:action==='group_delete'?999:p.slot,
                started_at:Date.now(),state:'pending',
                ...(temporal?{profile:p.profile,pending_pin:action==='temporal_create'?secret:null,vault}:old?.vault?{vault}:{})};
            const job={row,networkAddress,transactionId:this.ports.transport().nextTransactionId(),
                accepted:false,delivery:null,slot:null,reply:false,terminal:false,done:false};
            this.store.write(row);
            this.attempt=job;
            const destination=networkAddress,transactionId=job.transactionId;
            try{
                const receipt=await this.ports.transactions.submit(lease,{sourceEndpoint:0,transactionId,operation:op},
                    ()=>temporal?(p.kind==='dynamic'?sendMfr7000DynamicTrial(this.ports.transport(),{
                        destination,transactionId,ieeeAddr,record:{...p.profile,pin:secret}
                    }):sendMfr7000TemporaryTrial(this.ports.transport(),{destination,transactionId,ieeeAddr,
                        action:action.slice(9).toUpperCase(),profile:{...p.profile,pin:secret,slot:row.slot??0}
                    })):action==='group_delete'?sendMfr7000TemporaryTrial(this.ports.transport(),{
                        destination,transactionId,ieeeAddr,action:'DELETE_EMPTY_GROUP',group:row.group_id
                    }):sendMfr7000CredentialTrial(this.ports.transport(),{destination,transactionId,ieeeAddr,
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
        if(!this.current(j)||sourceEndpoint!==0)return false;
        if(j.cancel?.transactionId===transactionId){
            if(j.cancel.delivery===null){j.cancel.delivery=outcome;this.finishCancel(j);}
            return true;
        }
        if(transactionId!==j.transactionId)return false;
        if(j.delivery===null){j.delivery=outcome;this.finish(j);}
        return true;
    }
    onRx(decoded,sourceNwk){
        const j=this.attempt;
        if(!this.current(j)||j.networkAddress!==sourceNwk||j.done)return;
        const r=j.row;
        for(const ev of decoded.events){
            if(j.terminal)return;
            if(r.action.startsWith('temporal_')){
                if(r.kind==='dynamic'){
                    if(ev.event!=='dynamic_pin_observation'||ev.status!==0)continue;
                    j.slot=null;
                }else{
                    if(ev.event!=='temporary_pin_observation'||ev.opcode!==({temporal_create:0x18,temporal_edit:0x1a,temporal_delete:0x19}[r.action])||
                        ev.reference!==r.profile.category*256+r.profile.reference||
                        !validTemporalSlot(r.kind,ev.slot_ref)||(r.action!=='temporal_create'&&ev.slot_ref!==r.slot))continue;
                    if(ev.status!==1){j.terminal=true;return;}
                    j.slot=ev.slot_ref;
                }
                j.reply=true;j.terminal=true;this.finish(j);return;
            }
            if(ev.kind!==KIND[r.kind]||ev.group_ref!==r.group_id)continue;
            if(r.action==='enroll'&&ev.event==='enrollment_observation'){
                if(ev.stage===0&&ev.detail===0&&ev.slot_ref>=1&&ev.slot_ref<999&&j.slot===null)j.slot=ev.slot_ref;
                if([0,0xfc,0xfd,0xff].includes(ev.stage))this.progress(j,'enrollment_observed',{
                    stage:ev.stage,slot_ref:ev.slot_ref,progress:ev.progress,detail:ev.detail});
                if(ev.stage===0xfd&&j.slot!==null&&j.slot===ev.slot_ref){
                    j.terminal=true;this.progress(j,'enrollment_terminated_requires_review',{stage:ev.stage,detail:ev.detail});return;
                }
                if(ev.stage===0xfe&&j.cancel&&ev.slot_ref===999&&ev.progress===0&&ev.detail===1){
                    j.cancel.reply=true;
                    // A racing FF may still establish a completed enrollment.
                    // Do not claim no effect or close its reservation on FE.
                    this.finishCancel(j);return;
                }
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
            if(row.action.startsWith('temporal_')){
                const key=temporalKey(row.kind,row.profile),existing=row.vault.find(v=>temporalKey(v.kind,v.profile)===key);
                confirmed.vault=row.vault.filter(v=>temporalKey(v.kind,v.profile)!==key);
                if(row.action!=='temporal_delete'){
                    const pin=row.action==='temporal_create'?row.pending_pin:existing?.pin;
                    confirmed.vault.push({kind:row.kind,profile:row.profile,slot:j.slot,pin,
                        ...(row.action==='temporal_create'?{creation_id:row.operation_id}:
                            existing?.creation_id?{creation_id:existing.creation_id}:{})});
                }
                confirmed.pending_pin=null;
            }
            this.store.write(confirmed);
            this.publish(confirmed);
        }catch{this.ports.logger.warn?.('[MFR] managed credential evidence requires storage review');}
    }
}
