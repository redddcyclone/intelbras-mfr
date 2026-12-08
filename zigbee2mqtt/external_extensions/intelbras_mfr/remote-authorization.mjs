import {sendMfr7000AuthorizationTrial} from './lc0001-link.mjs';
// LC0001 managed remote authorization. The store is the durable authority;
// a successful local send or delivery alone is never registration evidence.
import {randomInt} from 'node:crypto';
import {normalizedIeee,fail} from './common.mjs';
import {RemoteAuthorizationStore} from './persistence.mjs';
import {MFR7000_AUTH_MANAGED_SECONDS} from './codec-lc0001.mjs';

const REPLY_WINDOW_MS=45000;
const REPLY_NOTICE_MS=10000;
// Captured DP29 follows successful RX31, then DP08. Limit correlation
// conservatively; the 45 s administrative guard is not an access window.
const ACCESS_WINDOW_MS=10000;
const OPTION='mfr7000_managed_remote';

export class RemoteAuthorization {
    constructor(ports,{busy,legacyStore}){
        this.ports=Object.freeze({...ports});
        this.busy=busy;
        this.legacyStore=legacyStore;
        this.store=new RemoteAuthorizationStore();
        this.attempt=null;
    }

    reset(){this.attempt=null;}

    // Once managed state exists, legacy writers must not replace its code.
    legacyAllowed(ieeeAddr){
        return this.ports.zigbee?.resolveEntity?.(ieeeAddr)?.options?.[OPTION]!==true&&!this.store.read();
    }

    target(ieeeAddr,networkAddress){
        const p=this.ports;
        if(!p.isLive()||p.targetIeee()!==normalizedIeee(ieeeAddr)||p.modelId()!=='LC0001'||
            p.transport()?.capabilities?.acknowledgedEp0!==true||!p.acceptsSource(networkAddress)||
            p.zigbee?.resolveEntity?.(ieeeAddr)?.options?.[OPTION]!==true||
            !p.mqttGuardReady()||p.mqttContext.getStore()?.blocked!==false)
            fail('managed remote authorization requires explicit option, active raw EP0 target and fresh MQTT request');
    }

    report(job,event,extra={}){
        const payload={version:1,model_id:'LC0001',ieee_addr:job.ieeeAddr,operation_id:job.operationId,
            operation:job.operation,event,observed_at:new Date().toISOString(),...extra};
        // No raw adapter detail, record, code or PIN in results.
        try{this.ports.logger.info?.('[MFR7000-MANAGED-AUTH] '+JSON.stringify(payload));}catch{}
        try{Promise.resolve(this.ports.mqtt?.publish?.('intelbras_mfr/remote_authorization_status',JSON.stringify(payload),
            {clientOptions:{retain:false,qos:1}})).catch(()=>{});}catch{}
    }

    status(ieeeAddr){
        const row=this.store.read(),now=Math.floor(Date.now()/1000);
        if(!row)return {state:'unregistered',expires_at:null,registration_operation_id:null,control_operation_id:null};
        if(row.ieeeAddr!==ieeeAddr)fail('authorization belongs to another lock');
        const state=row.status==='confirmed'?(now<row.start?'review_required':now>=row.end?'expired':'registered'):row.status;
        return {state,expires_at:row.end,registration_operation_id:row.operationId,control_operation_id:row.controlOperationId};
    }

    async execute(request,{ieeeAddr,networkAddress}){
        this.target(ieeeAddr,networkAddress);
        if(this.storageFault&&request.operation!=='authorization.inspect')fail('managed authorization storage requires review');
        if(this.busy())fail('managed authorization: wait until other operations are idle');
        const operation=request.operation,registration=['authorization.register','authorization.renew','authorization.recover'].includes(operation);
        return this.ports.transactions.execute({ieeeAddr,networkAddress,deadline:request.expires_at,scope:'lc0001',
            exclusive:true,requestId:request.operation_id},async lease=>{
            this.target(ieeeAddr,networkAddress);
            const old=this.store.read(),now=Math.floor(Date.now()/1000);
            if(old&&old.ieeeAddr!==ieeeAddr)fail('authorization belongs to another lock');
            const job={ieeeAddr,networkAddress,operation,operationId:request.operation_id,at:Date.now(),transactionId:null,
                registration,accepted:false,delivery:null,reply:null,finished:false};
            if(operation==='authorization.inspect'){
                this.report(job,'status',this.status(ieeeAddr));
                return {localCompleted:true,transportAccepted:false,applicationConfirmed:false};
            }
            if(old?.operationId===request.operation_id||old?.controlOperationId===request.operation_id)fail('operation already recorded; no retry');
            if(operation==='authorization.adopt'){
                if(old)fail('managed authorization already exists');
                const prior=this.legacyStore.read();
                if(!prior||prior.ieeeAddr!==ieeeAddr||prior.status!=='confirmed'||prior.start>now||prior.end<=now)
                    fail('no unexpired confirmed legacy authorization');
                this.store.write({...prior,version:2,operationId:request.operation_id,controlOperationId:null,updatedAt:now});
                this.report(job,'legacy_authorization_adopted',this.status(ieeeAddr));
                return {localCompleted:true,transportAccepted:false,applicationConfirmed:false};
            }
            if(operation==='authorization.resume'){
                if(!old||old.status!=='control_pending'||old.controlOperationId!==request.parameters.expected_operation_id||
                    now-old.updatedAt<45||old.start>now||old.end<=now)
                    fail('resume requires matching uncertain control, owner review and unexpired authorization');
                this.store.write({...old,status:'confirmed',updatedAt:now});
                this.report(job,'owner_reviewed_control_no_tx',this.status(ieeeAddr));
                return {localCompleted:true,transportAccepted:false,applicationConfirmed:false};
            }
            let record=old,value=null;
            if(registration){
                if(operation==='authorization.register'){
                    if(old)fail('managed authorization exists; renew or explicitly recover');
                    // Legacy pending or confirmed data is not silently adopted.
                    // This command has explicit owner consent to replace it.
                }else if(operation==='authorization.renew'){
                    if(!old||old.status!=='confirmed'||old.start>=now||old.end<=now||
                        (request.parameters.expected_operation_id!==undefined&&old.operationId!==request.parameters.expected_operation_id))
                        fail('renewal requires an unexpired confirmed registration and later start time');
                }else if(operation==='authorization.recover'){
                    if(!old||old.operationId!==request.parameters.expected_operation_id||
                        now-old.updatedAt<45||(old.status==='confirmed'&&now>=old.start&&now<old.end))
                        fail('recovery requires matching expired or uncertain registration and owner review');
                }else fail('unsupported authorization operation');
                const code=operation==='authorization.renew'?old.code:String(randomInt(10000000,100000000));
                record={version:2,model:'LC0001',ieeeAddr,code,start:now,end:now+MFR7000_AUTH_MANAGED_SECONDS,
                    operationId:request.operation_id,controlOperationId:null,updatedAt:now,status:'pending'};
            }else{
                if(!['remote.lock','remote.unlock'].includes(operation)||!old||old.status!=='confirmed'||old.start>now||old.end<=now)
                    fail('remote control requires unexpired confirmed managed authorization');
                value=operation==='remote.unlock'?1:0;
                record={...old,status:'control_pending',controlOperationId:request.operation_id,updatedAt:now};
            }
            job.transactionId=this.ports.transport().nextTransactionId();
            job.registrationId=record.operationId;
            job.end=record.end;
            this.store.write(record); // durable before any possible RF submission, including control
            this.attempt=job;
            this.report(job,'submitting',{expires_at:record.end});
            try{
                const receipt=await this.ports.transactions.submit(lease,{sourceEndpoint:0,transactionId:job.transactionId,operation},
                    ()=>sendMfr7000AuthorizationTrial(this.ports.transport(),{destination:networkAddress,transactionId:job.transactionId,ieeeAddr,record,value}));
                job.accepted=receipt?.accepted===true;
                if(!job.accepted)fail('local submission not accepted');
                this.report(job,'local_transport_accepted');
                this.finish(job);
                return {transportAccepted:true,applicationConfirmed:false};
            }catch{
                this.report(job,'submission_uncertain',{registration_state:registration?'pending':'control_pending'});
                fail('managed authorization submission failed or uncertain; no retry');
            }
        });
    }

    current(job){
        const now=Date.now();
        return !!job&&this.attempt===job&&this.ports.isLive()&&this.ports.targetIeee()===job.ieeeAddr&&
            this.ports.modelId()==='LC0001'&&this.ports.acceptsSource(job.networkAddress)&&
            now>=job.at&&now-job.at<REPLY_WINDOW_MS;
    }

    onConfirm({sourceEndpoint,transactionId,outcome}){
        const job=this.attempt;
        if(!this.current(job)||sourceEndpoint!==0||transactionId!==job.transactionId)return false;
        if(job.delivery===null){
            job.delivery=outcome;
            this.report(job,'delivery_observed',{delivery:outcome});
            this.finish(job);
        }
        return true;
    }

    onRx(decoded,sourceNwk,observedAt){
        const job=this.attempt;
        if(!this.current(job)||job.networkAddress!==sourceNwk)return;
        for(const event of decoded.events){
            if(job.operation==='remote.unlock'){
                // An intervening independent access, or conflicting actuator
                // observation, prevents claiming this as the remote access.
                if(event.event==='access')job.accessConflict=true;
                if(event.event==='access_candidate'&&event.method==='remote'&&event.access_ref_be32===1&&
                    job.reply===0&&job.replyAt!==undefined&&Date.now()-job.replyAt<ACCESS_WINDOW_MS&&
                    !job.accessAt)job.accessAt=Date.now();
                if(event.event==='lock_state'&&job.accessAt!==undefined){
                    if(event.lock_state!=='unlocked')job.accessConflict=true;
                    else if(event.lock_source==='dp08'&&!job.positionAt&&
                        Date.now()-job.accessAt<ACCESS_WINDOW_MS){
                        job.positionAt=observedAt;
                    }
                }
            }
            if(event.event!=='remote_reply_observation'||event.opcode!==(job.registration?0x30:0x31)||job.reply!==null)continue;
            // RX30 decoder admits only the exact 3-byte known envelope.
            // RX31 success/refusal shapes are explicitly classified by codec.
            if(!job.registration&&!event.known_success_shape&&!event.known_refusal_shape)continue;
            job.reply=event.status;
            job.replyAt=Date.now();
            this.report(job,'application_reply_observed',{status:event.status});
            this.finish(job);
        }
        this.publishRemoteAccess(job);
    }

    publishRemoteAccess(job){
        if(!this.current(job)||job.operation!=='remote.unlock'||job.remoteAccessPublished||
            !job.remoteAccepted||job.accessConflict||job.accessAt===undefined||!job.positionAt||
            Date.now()<job.replyAt||Date.now()-job.replyAt>=ACCESS_WINDOW_MS)return;
        // One event per accepted, durably reconciled unlock. The position
        // is a bolt report, not proof of a door contact or personal identity.
        job.remoteAccessPublished=true;
        this.ports.publishHaEvents({events:[{event:'access',method:'remote',
            remote_operation_id:job.operationId}]},job.positionAt);
    }

    finish(job){
        if(!this.current(job)||job.finished||!job.accepted||job.delivery!=='confirmed'||job.reply===null)return;
        job.finished=true;
        try{
            const row=this.store.read();
            if(!row||row.ieeeAddr!==job.ieeeAddr||row.operationId!==job.registrationId||row.end!==job.end)
                fail('managed authorization evidence mismatch');
            if(job.registration){
                if(row.status!=='pending')fail('registration is not pending');
                this.store.write({...row,status:job.reply===0?'confirmed':'review_required',updatedAt:Math.floor(Date.now()/1000)});
                this.report(job,job.reply===0?'registration_confirmed':'registration_requires_review',this.status(job.ieeeAddr));
            }else{
                if(row.status!=='control_pending'||row.controlOperationId!==job.operationId)
                    fail('control evidence does not match pending record');
                this.store.write({...row,status:job.reply===0?'confirmed':'review_required',updatedAt:Math.floor(Date.now()/1000)});
                if(job.reply!==0)this.report(job,'remote_refused_requires_review',this.status(job.ieeeAddr));
                else {
                    job.remoteAccepted=true;
                    this.report(job,'remote_application_accepted',{physical_confirmed:false});
                    this.publishRemoteAccess(job);
                }
            }
        }catch{
            // Block subsequent managed writes in this process if evidence
            // could not be persisted; durable pending state also blocks restart.
            this.storageFault=true;
            this.report(job,'storage_requires_review');
        }
    }

    poll(){
        const job=this.attempt;
        if(!job||job.finished||job.timeoutReported||Date.now()<job.at||Date.now()-job.at<REPLY_NOTICE_MS)return;
        job.timeoutReported=true;
        this.report(job,'confirmation_incomplete',{registration_state:job.registration?'pending':'control_pending',no_retry:true});
    }
}
