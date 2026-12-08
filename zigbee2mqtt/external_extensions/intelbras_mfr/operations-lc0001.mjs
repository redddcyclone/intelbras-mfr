import {sendMfr7000Volume,sendMfr7000RemoteTrial,sendMfr7000ClockTrial,sendMfr7000AuthorizationTrial,sendMfr7000CredentialTrial,sendMfr7000TemporaryTrial,sendMfr7000DynamicTrial} from './lc0001-link.mjs';
// Model-specific operational service for the LC0001 plaintext protocol.
// The extension injects explicit runtime ports; no inheritance, global lookup,
// adapter internals, or access to the CBC operation state.
import {randomInt} from 'node:crypto';
import {normalizedIeee,fail,CLUSTER,hexByte} from './common.mjs';
import {validatedClockZone} from './wire.mjs';
import {MFR7000_AUTH_TRIAL_SECONDS} from './codec-lc0001.mjs';
import {RemoteAuthorization} from './remote-authorization.mjs';
import {ManagedCredentials} from './managed-credentials.mjs';
import {ResetReconciliation} from './reset-reconciliation.mjs';
import {AuthorizationTrialStore,CredentialTrialStore,TemporaryTrialStore,DynamicTrialStore} from './persistence.mjs';

export class LC0001Operations {
    constructor(ports){
        this.ports=Object.freeze({...ports});
        this.volumeAttempt=null;
        this.remoteAttempt=null;
        this.clockAttempt=null;
        this.autoClockZone=null;this.clockInitializedZone=null;
        this.clockRequest=null;this.lastClockRequestAt=null;
        this.authorizationAttempt=null;
        this.authorizationRecords=new Map();
        this.authorizationStore=new AuthorizationTrialStore();
        this.managedAuthorization=new RemoteAuthorization(ports,{busy:()=>this.trialBusy(),legacyStore:this.authorizationStore});
        this.credentialSession=null;
        this.credentialAttempt=null;
        this.trialCredentials=new Map();
        this.credentialStore=new CredentialTrialStore();
        this.managedCredentials=new ManagedCredentials(ports,{busy:()=>this.trialBusy(),legacyStore:this.credentialStore,
            legacyTemporal:()=>!!this.temporaryStore.read()||!!this.dynamicStore.read(),clockInitialized:ieee=>this.clockInitialized(ieee)});
        this.temporaryStore=new TemporaryTrialStore();this.temporaryAttempt=null;
        this.dynamicStore=new DynamicTrialStore();this.dynamicAttempt=null;
        this.resetReconciliation=new ResetReconciliation(ports,this);
    }

    get writeInFlight(){return this.ports.transactions.count('lc0001')>0;}

    reset(){
        this.volumeAttempt=null;
        this.remoteAttempt=null;
        this.clockAttempt=null;
        this.autoClockZone=null;this.clockInitializedZone=null;
        this.clockRequest=null;this.lastClockRequestAt=null;
        this.authorizationAttempt=null;
        this.authorizationRecords.clear();
        this.managedAuthorization.reset();
        this.managedCredentials.reset();
        this.credentialSession=null;this.credentialAttempt=null;this.trialCredentials.clear();this.temporaryAttempt=null;this.dynamicAttempt=null;
    }

    poll(){
        this.managedAuthorization.poll();
        this.checkCredentialReply();
        this.checkTemporaryReply();
        this.checkDynamicReply();
        void this.pumpClockRequest();
    }

    acceptsRx(_source,responseSequence){return Number.isInteger(responseSequence);}
    beforeRx(_sourceNwk,_responseSequence){/* No ZCL default response on LC0001. */}

    onConfirm({sourceEndpoint,transactionId,outcome,detail}){
        if(this.managedCredentials.onConfirm({sourceEndpoint,transactionId,outcome}))return true;
        if(this.managedAuthorization.onConfirm({sourceEndpoint,transactionId,outcome}))return true;
        const trial=this.volumeAttempt;
        if(sourceEndpoint===0 && trial?.transactionId===transactionId && this.ports.targetIeee()===trial.ieeeAddr &&
            this.ports.modelId()==='LC0001' && this.ports.acceptsSource(trial.networkAddress)) {
            this.trialReport(trial,'delivery_callback',{outcome,detail,aps_ack_requested:true});
            return true;
        }
        const remote=this.remoteAttempt;
        if(sourceEndpoint===0 && remote?.transactionId===transactionId && this.ports.targetIeee()===remote.ieeeAddr &&
            this.ports.modelId()==='LC0001' && this.ports.acceptsSource(remote.networkAddress)) {
            this.remoteReport(remote,'delivery_callback',{outcome,detail,aps_ack_requested:true});
            return true;
        }
        const clock=this.clockAttempt;
        if(sourceEndpoint===0 && clock?.transactionId===transactionId && this.ports.targetIeee()===clock.ieeeAddr &&
            this.ports.modelId()==='LC0001' && this.ports.acceptsSource(clock.networkAddress)) {
            this.clockReport(clock,'delivery_callback',{outcome,detail,aps_ack_requested:true});
            return true;
        }
        const authorization=this.authorizationAttempt;
        if(sourceEndpoint===0 && authorization?.transactionId===transactionId && this.ports.targetIeee()===authorization.ieeeAddr &&
            this.ports.modelId()==='LC0001' && this.ports.acceptsSource(authorization.networkAddress)) {
            if(authorization.value===null) {
                const record=this.authorizationRecords.get(authorization.slot);
                if(record)record.deliveryOk=outcome==='confirmed';
            }
            this.authorizationReport(authorization,'delivery_callback',{outcome,detail,aps_ack_requested:true});
            this.finishPersistentAuthorization(authorization);
            return true;
        }
        const dynamic=this.dynamicAttempt;
        if(sourceEndpoint===0&&dynamic?.transactionId===transactionId&&this.ports.targetIeee()===dynamic.ieeeAddr&&
            this.ports.modelId()==='LC0001'&&this.ports.acceptsSource(dynamic.networkAddress)){
            dynamic.deliveryOk=outcome==='confirmed';
            this.dynamicReport(dynamic,'delivery_callback',{outcome,detail,aps_ack_requested:true});
            this.finishDynamicTrial(dynamic);
            return true;
        }
        const temporary=this.temporaryAttempt;
        if(sourceEndpoint===0&&temporary?.transactionId===transactionId&&this.ports.targetIeee()===temporary.ieeeAddr&&
            this.ports.modelId()==='LC0001'&&this.ports.acceptsSource(temporary.networkAddress)){
            temporary.deliveryOk=outcome==='confirmed';
            this.temporaryReport(temporary,'delivery_callback',{outcome,detail,aps_ack_requested:true});
            this.finishTemporaryTrial(temporary);
            return true;
        }
        const credential=this.credentialAttempt;
        if(sourceEndpoint===0&&credential?.transactionId===transactionId&&this.ports.targetIeee()===credential.ieeeAddr&&
            this.ports.modelId()==='LC0001'&&this.ports.acceptsSource(credential.networkAddress)){
            this.credentialReport(credential,'delivery_callback',{outcome,detail,aps_ack_requested:true});
            return true;
        }
        return false;
    }

    trialTarget(ieeeAddr,networkAddress) {
        this.resetReconciliation.require(normalizedIeee(ieeeAddr),false);
        if(!this.ports.isLive() || this.ports.targetIeee()!==normalizedIeee(ieeeAddr) || this.ports.modelId()!=='LC0001' ||
            this.ports.transport()?.capabilities?.acknowledgedEp0!==true || !this.ports.acceptsSource(networkAddress) ||
            this.ports.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr7000_volume_trial!==true ||
            !this.ports.mqttGuardReady() || this.ports.mqttContext.getStore()?.blocked)
            fail('MFR 7000 volume trial requires enabled option, active raw EP0 target and fresh MQTT request');
    }

    trialReport(job,event,extra={}) {
        const payload={ieee_addr:job.ieeeAddr,model_id:'LC0001',observed_at:new Date().toISOString(),
            transaction_id:job.transactionId,mode:job.mode,requested_volume:job.volume,event,
            application_confirmed:false,...extra};
        this.ports.logger.info?.('[MFR7000-VOLUME] '+JSON.stringify({mode:job.mode,volume:job.volume,event,...extra}));
        this.ports.mqtt?.publish?.('intelbras_mfr/mfr7000_volume_trial',JSON.stringify(payload),{clientOptions:{retain:false}});
    }

    async executeOperation(request,target){
        if(request.operation==='registry.reset_reconcile'||request.operation==='registry.reset_result')return this.resetReconciliation.execute(request,target);
        this.resetReconciliation.require(target.ieeeAddr,false,request.parameters.generation??null);
        if(request.operation==='volume.set')return this.volumeTrial({...target,volume:request.parameters.level,mode:'plaintext',request});
        if(request.operation==='clock.sync')return this.clockTrial({...target,timeZone:request.parameters.time_zone,request});
        if(request.operation.startsWith('credential.')||request.operation.startsWith('temporal.')||request.operation==='group.delete')return this.managedCredentials.execute(request,target);
        return this.managedAuthorization.execute(request,target);
    }

    async volumeTrial({ieeeAddr,networkAddress,volume,mode,request=null}={}) {
        this.trialTarget(ieeeAddr,networkAddress);
        if (!Number.isInteger(volume)||volume<0||volume>3||mode!=='plaintext')
            fail('MFR 7000 trial requires plaintext and integer volume 0..3');
        if(this.trialBusy())
            fail('MFR 7000 trial: wait 45 seconds between individual probes');
        const deadline=Math.min(Date.now()+15000,request?.expires_at??Infinity);
        return this.ports.transactions.execute({ieeeAddr,networkAddress,deadline,scope:'lc0001',exclusive:true,requestId:request?.operation_id??null,
            expiredMessage:'MFR 7000 trial authorization expired while queued'},async lease=>{
                this.trialTarget(ieeeAddr,networkAddress);
                const job={ieeeAddr,networkAddress,volume,mode,at:Date.now(),transactionId:this.ports.transport().nextTransactionId()};
                this.volumeAttempt=job;
                this.trialReport(job,'submitting');
                let receipt;
                try {
                    receipt=await this.ports.transactions.submit(lease,{sourceEndpoint:0,transactionId:job.transactionId,operation:'volumeTrial'},
                        ()=>sendMfr7000Volume(this.ports.transport(),{destination:networkAddress,
                        transactionId:job.transactionId,ieeeAddr,volume,mode}));
                } catch(error) {
                    this.trialReport(job,'submit_error',{detail:'outcome uncertain; no retry'});
                    throw error;
                }
                this.trialReport(job,receipt.accepted?'transport_accepted':'transport_rejected',{detail:receipt.detail});
                if(!receipt.accepted)fail('MFR 7000 local transport rejected');
                return {transportAccepted:true,applicationConfirmed:false};
        });
    }

    // A single shared guard for both trial kinds. Never queue a second action.
    trialBusy() {
        const now=Date.now();
        return this.writeInFlight || !!this.credentialSession || this.managedCredentials.busy() ||
            !!(this.clockRequest&&now>=this.clockRequest.at&&now-this.clockRequest.at<15000) ||
            [this.volumeAttempt,this.remoteAttempt,this.clockAttempt,this.authorizationAttempt,this.credentialAttempt,this.temporaryAttempt,this.dynamicAttempt,this.managedAuthorization.attempt]
            .some(job=>job && (now<job.at || now-job.at<(job.automatic?5000:45000)));
    }

    remoteTarget(ieeeAddr,networkAddress) {
        this.resetReconciliation.require(normalizedIeee(ieeeAddr),true);
        if(!this.managedAuthorization.legacyAllowed(ieeeAddr))fail('legacy remote trial disabled by managed authorization');
        if(!this.ports.isLive() || this.ports.targetIeee()!==normalizedIeee(ieeeAddr) || this.ports.modelId()!=='LC0001' ||
            this.ports.transport()?.capabilities?.acknowledgedEp0!==true || !this.ports.acceptsSource(networkAddress) ||
            this.ports.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr7000_remote_trial!==true ||
            !this.ports.mqttGuardReady() || this.ports.mqttContext.getStore()?.blocked!==false)
            fail('MFR 7000 remote trial requires enabled option, active raw EP0 target and fresh non-retained MQTT publish');
    }

    remoteReport(job,event,extra={}) {
        const payload={ieee_addr:job.ieeeAddr,model_id:'LC0001',observed_at:new Date().toISOString(),
            transaction_id:job.transactionId,requested_state:job.value===1?'unlocked':'locked',
            event,application_confirmed:false,...extra};
        this.ports.logger.info?.('[MFR7000-REMOTE] '+JSON.stringify(payload));
        this.ports.mqtt?.publish?.('intelbras_mfr/mfr7000_remote_trial',JSON.stringify(payload),{clientOptions:{retain:false}});
    }

    async remoteTrial({ieeeAddr,networkAddress,value}={}) {
        this.remoteTarget(ieeeAddr,networkAddress);
        if(![0,1].includes(value))fail('MFR 7000 remote trial: invalid action');
        if(this.trialBusy())fail('MFR 7000 trial: wait 45 seconds between individual probes');
        const deadline=Date.now()+15000;
        return this.ports.transactions.execute({ieeeAddr,networkAddress,deadline,scope:'lc0001',exclusive:true,
            expiredMessage:'MFR 7000 trial authorization expired while queued'},async lease=>{
                this.remoteTarget(ieeeAddr,networkAddress);
                const job={ieeeAddr,networkAddress,value,at:Date.now(),transactionId:this.ports.transport().nextTransactionId()};
                this.remoteAttempt=job;
                this.remoteReport(job,'submitting');
                let receipt;
                try {
                    receipt=await this.ports.transactions.submit(lease,{sourceEndpoint:0,transactionId:job.transactionId,operation:'remoteTrial'},
                        ()=>sendMfr7000RemoteTrial(this.ports.transport(),{destination:networkAddress,
                        transactionId:job.transactionId,ieeeAddr,value}));
                } catch(error) {
                    this.remoteReport(job,'submit_error',{detail:'outcome uncertain; no retry'});
                    throw error;
                }
                this.remoteReport(job,receipt.accepted?'transport_accepted':'transport_rejected',{detail:receipt.detail});
                if(!receipt.accepted)fail('MFR 7000 local transport rejected');
                return {transportAccepted:true,applicationConfirmed:false};
        });
    }

    // Z2M owns persistence of this per-device option. No shadow configuration
    // file, host-zone fallback, or transmission during option changes/startup.
    clockZone(ieeeAddr){
        const configured=this.ports.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr_time_zone;
        if(configured===undefined||configured==='')return {zone:this.autoClockZone,source:'manual_session'};
        try{return {zone:validatedClockZone(configured),source:'device_option'};}
        catch{return {zone:null,source:'invalid_device_option'};}
    }

    clockZoneForManual(ieeeAddr,zone){
        const effective=this.clockZone(ieeeAddr);
        if(effective.source==='invalid_device_option'||
            (effective.source==='device_option'&&effective.zone!==zone))
            fail('manual clock zone must match valid configured device timezone');
    }

    clockInitialized(ieeeAddr){
        const {zone}=this.clockZone(ieeeAddr);
        // Configuring a timezone is not evidence that the lock clock was set.
        return !!zone&&this.clockInitializedZone===zone;
    }

    clockTarget(ieeeAddr,networkAddress) {
        this.resetReconciliation.require(normalizedIeee(ieeeAddr),false);
        if(!this.ports.isLive() || this.ports.targetIeee()!==normalizedIeee(ieeeAddr) || this.ports.modelId()!=='LC0001' ||
            this.ports.transport()?.capabilities?.acknowledgedEp0!==true || !this.ports.acceptsSource(networkAddress) ||
            this.ports.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr7000_clock_trial!==true ||
            !this.ports.mqttGuardReady() || this.ports.mqttContext.getStore()?.blocked!==false)
            fail('MFR 7000 clock trial requires enabled option, active raw EP0 target and fresh non-retained MQTT publish');
    }

    clockReport(job,event,extra={}) {
        const payload={ieee_addr:job.ieeeAddr,model_id:'LC0001',observed_at:new Date().toISOString(),
            transaction_id:job.transactionId,time_zone:job.timeZone,event,application_confirmed:false,...(job.automatic?{automatic:true}:{}),...extra};
        this.ports.logger.info?.('[MFR7000-CLOCK] '+JSON.stringify(payload));
        this.ports.mqtt?.publish?.('intelbras_mfr/mfr7000_clock_trial',JSON.stringify(payload),{clientOptions:{retain:false}});
    }

    async clockTrial({ieeeAddr,networkAddress,timeZone,request=null}={}) {
        this.clockTarget(ieeeAddr,networkAddress);
        const zone=validatedClockZone(timeZone);
        this.clockZoneForManual(ieeeAddr,zone);
        if(this.trialBusy())fail('MFR 7000 trial: wait 45 seconds between individual probes');
        const deadline=Math.min(Date.now()+15000,request?.expires_at??Infinity);
        return this.ports.transactions.execute({ieeeAddr,networkAddress,deadline,scope:'lc0001',exclusive:true,requestId:request?.operation_id??null,
            expiredMessage:'MFR 7000 trial authorization expired while queued'},async lease=>{
                this.clockTarget(ieeeAddr,networkAddress);
                this.clockZoneForManual(ieeeAddr,zone);
                const job={ieeeAddr,networkAddress,timeZone:zone,at:Date.now(),transactionId:this.ports.transport().nextTransactionId()};
                this.clockAttempt=job;
                this.clockReport(job,'submitting');
                let receipt;
                try {
                    receipt=await this.ports.transactions.submit(lease,{sourceEndpoint:0,transactionId:job.transactionId,operation:'clockTrial'},
                        ()=>sendMfr7000ClockTrial(this.ports.transport(),{destination:networkAddress,
                        transactionId:job.transactionId,ieeeAddr,timeZone:zone}));
                } catch(error) {
                    this.clockReport(job,'submit_error',{detail:'outcome uncertain; no retry'});
                    throw error;
                }
                this.clockReport(job,receipt.accepted?'transport_accepted':'transport_rejected',{detail:receipt.detail});
                if(!receipt.accepted)fail('MFR 7000 local transport rejected');
                this.autoClockZone=zone;
                this.clockInitializedZone=zone;
                return {transportAccepted:true,applicationConfirmed:false};
        });
    }

    clockRequestEnabled(ieeeAddr,networkAddress) {
        try{if(!this.resetReconciliation.allowed(ieeeAddr))return false;}catch{return false;}
        return this.ports.isLive()&&this.ports.targetIeee()===ieeeAddr&&this.ports.modelId()==='LC0001'&&
            this.ports.transport()?.capabilities?.acknowledgedEp0===true&&this.ports.acceptsSource(networkAddress)&&
            this.ports.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr7000_auto_clock_trial===true;
    }

    observeClockRequest(sourceNwk) {
        const ieeeAddr=this.ports.targetIeee(),now=Date.now();
        if(!this.clockRequestEnabled(ieeeAddr,sourceNwk))return;
        const effective=this.clockZone(ieeeAddr);
        const request={ieeeAddr,networkAddress:sourceNwk,timeZone:effective.zone,zoneSource:effective.source,at:now,automatic:true,transactionId:null};
        this.clockReport(request,'clock_request_observed');
        if(!request.timeZone){
            this.clockReport(request,'clock_request_skipped',{detail:effective.source==='invalid_device_option'?'invalid configured device timezone':'configure device timezone or initialize manual clock in this process'});
            return;
        }
        if(this.lastClockRequestAt!==null&&
            (now<this.lastClockRequestAt||now-this.lastClockRequestAt<15000)){
            this.clockReport(request,'clock_request_coalesced');
            return;
        }
        this.lastClockRequestAt=now;
        this.clockRequest=request;
        void this.pumpClockRequest();
    }

    async pumpClockRequest() {
        const job=this.clockRequest,now=Date.now();
        if(!job)return;
        const currentZone=this.clockZone(job.ieeeAddr);
        if(!this.clockRequestEnabled(job.ieeeAddr,job.networkAddress)||currentZone.zone!==job.timeZone||currentZone.source!==job.zoneSource||now<job.at||now-job.at>=15000){
            if(this.clockRequest===job)this.clockRequest=null;
            this.clockReport(job,'clock_request_skipped',{detail:'disabled, target or timezone changed, or expired while busy'});
            return;
        }
        // Never interrupt an active enrollment or a just-submitted operation.
        if(this.writeInFlight||this.credentialSession||this.managedCredentials.busy()||
            [this.volumeAttempt,this.remoteAttempt,this.authorizationAttempt,this.clockAttempt,this.credentialAttempt,this.temporaryAttempt,this.dynamicAttempt,this.managedAuthorization.attempt]
            .some(v=>v&&(now<v.at||now-v.at<10000)))return;
        try{
            await this.ports.transactions.execute({ieeeAddr:job.ieeeAddr,networkAddress:job.networkAddress,
                deadline:job.at+15000,scope:'lc0001',exclusive:true},async lease=>{
                const effective=this.clockZone(job.ieeeAddr);
                if(this.clockRequest!==job||!this.clockRequestEnabled(job.ieeeAddr,job.networkAddress)||
                    effective.zone!==job.timeZone||effective.source!==job.zoneSource||
                    Date.now()-job.at>=15000||Date.now()<job.at||this.credentialSession){
                    this.clockReport(job,'clock_request_skipped',{detail:'request no longer current at dispatch'});
                    return;
                }
                this.clockRequest=null;
                job.at=Date.now();job.transactionId=this.ports.transport().nextTransactionId();
                this.clockAttempt=job;
                this.clockReport(job,'automatic_clock_submitting');
                const receipt=await this.ports.transactions.submit(lease,{sourceEndpoint:0,transactionId:job.transactionId,operation:'requestedClock'},
                    ()=>sendMfr7000ClockTrial(this.ports.transport(),{destination:job.networkAddress,
                        transactionId:job.transactionId,ieeeAddr:job.ieeeAddr,timeZone:job.timeZone}));
                this.clockReport(job,receipt.accepted?'transport_accepted':'transport_rejected',{detail:receipt.detail});
                if(receipt.accepted)this.clockInitializedZone=job.timeZone;
            });
        }catch(_){
            this.clockReport(job,'submit_error',{detail:'outcome uncertain; no automatic retry'});
        }finally{
            if(this.clockRequest===job)this.clockRequest=null;
        }
    }

    authorizationTarget(ieeeAddr,networkAddress,persistent=false) {
        this.resetReconciliation.require(normalizedIeee(ieeeAddr),true);
        if(!this.managedAuthorization.legacyAllowed(ieeeAddr))fail('legacy authorization trial disabled by managed authorization');
        if(!this.ports.isLive() || this.ports.targetIeee()!==normalizedIeee(ieeeAddr) || this.ports.modelId()!=='LC0001' ||
            this.ports.transport()?.capabilities?.acknowledgedEp0!==true || !this.ports.acceptsSource(networkAddress) ||
            this.ports.zigbee?.resolveEntity?.(ieeeAddr)?.options?.[persistent?'mfr7000_persistence_trial':'mfr7000_authorization_trial']!==true ||
            !this.ports.mqttGuardReady() || this.ports.mqttContext.getStore()?.blocked!==false)
            fail('MFR 7000 authorization trial requires enabled option, active raw EP0 target and fresh non-retained MQTT publish');
    }

    authorizationReport(job,event,extra={}) {
        // Deliberately do not serialize the record or code.
        const payload={ieee_addr:job.ieeeAddr,model_id:'LC0001',observed_at:new Date().toISOString(),
            transaction_id:job.transactionId,slot:job.slot,action:job.action,expires_at:job.end,
            event,application_confirmed:false,...extra};
        this.ports.logger.info?.('[MFR7000-AUTH] '+JSON.stringify(payload));
        this.ports.mqtt?.publish?.('intelbras_mfr/mfr7000_authorization_trial',JSON.stringify(payload),{clientOptions:{retain:false}});
    }

    async authorizationTrial({ieeeAddr,networkAddress,action}={}) {
        if(typeof action!=='string'||!(/^(REGISTER|LOCK|UNLOCK)_[ABP]$/.test(action)||action==='RENEW_P'))
            fail('invalid authorization trial action');
        const [verb,slot]=action.split('_'), persistent=slot==='P', register=verb==='REGISTER'||verb==='RENEW';
        this.authorizationTarget(ieeeAddr,networkAddress,persistent);
        if(this.trialBusy())fail('MFR 7000 trial: wait 45 seconds between individual probes');
        const deadline=Date.now()+15000;
        return this.ports.transactions.execute({ieeeAddr,networkAddress,deadline,scope:'lc0001',exclusive:true,
            expiredMessage:'MFR 7000 trial authorization expired while queued'},async lease=>{
                this.authorizationTarget(ieeeAddr,networkAddress,persistent);
                const now=Math.floor(Date.now()/1000);
                let record=this.authorizationRecords.get(slot);
                const stored=this.authorizationStore.read();
                if(persistent) {
                    if(stored && stored.ieeeAddr!==ieeeAddr)fail('authorization trial storage belongs to another lock');
                    if(stored?.status==='pending')fail('previous registration outcome uncertain; owner review required');
                    if(verb==='REGISTER') {
                        if(stored && stored.end>now)fail('existing authorization trial record; renew instead');
                        record={code:String(randomInt(10000000,100000000)),start:now,end:now+MFR7000_AUTH_TRIAL_SECONDS};
                    } else {
                        if(!stored||stored.status!=='confirmed'||stored.start>now||stored.end<=now)
                            fail('no unexpired confirmed persistent authorization');
                        record={code:stored.code,start:stored.start,end:stored.end};
                        if(verb==='RENEW') {
                            if(now<=stored.start)fail('renewal requires later clock time');
                            record.start=now;record.end=now+MFR7000_AUTH_TRIAL_SECONDS;
                        }
                    }
                    record.replyOk=!register;record.deliveryOk=!register;
                    if(register) {
                        this.authorizationStore.write({version:1,model:'LC0001',ieeeAddr,
                            code:record.code,start:record.start,end:record.end,status:'pending'});
                    }
                    this.authorizationRecords.set(slot,record);
                } else if(stored) {
                    fail('A/B trial disabled once persistent authorization storage exists');
                } else if(register) {
                    if(record)fail('authorization trial slot already attempted; no replacement or retry in this session');
                    const a=this.authorizationRecords.get('A');
                    if(slot==='B'&&(!a?.replyOk||!a?.deliveryOk||a.end<=now))
                        fail('register and validate A before registering B');
                    let code;
                    do {code=String(randomInt(10000000,100000000));}
                    while([...this.authorizationRecords.values()].some(r=>r.code===code));
                    record={code,start:now,end:now+MFR7000_AUTH_TRIAL_SECONDS,replyOk:false,deliveryOk:false};
                    this.authorizationRecords.set(slot,record);
                } else if(!record?.replyOk||!record?.deliveryOk||record.end<=now||record.start>now) {
                    fail('authorization trial requires an unexpired locally registered slot with observed registration reply and delivery');
                }
                const value=register?null:verb==='UNLOCK'?1:0;
                const job={ieeeAddr,networkAddress,slot,action,value,end:record.end,at:Date.now(),persistent,accepted:false,
                    transactionId:this.ports.transport().nextTransactionId()};
                this.authorizationAttempt=job;
                this.authorizationReport(job,'submitting');
                let receipt;
                try {
                    receipt=await this.ports.transactions.submit(lease,{sourceEndpoint:0,transactionId:job.transactionId,operation:'authorizationTrial'},
                        ()=>sendMfr7000AuthorizationTrial(this.ports.transport(),{destination:networkAddress,
                        transactionId:job.transactionId,ieeeAddr,record,value}));
                } catch {
                    this.authorizationReport(job,'submit_error',{detail:'outcome uncertain; no retry'});
                    fail('authorization trial submission failed; inspect sanitized observations');
                }
                this.authorizationReport(job,receipt.accepted?'transport_accepted':'transport_rejected',{detail:receipt.detail});
                if(!receipt.accepted)fail('MFR 7000 local transport rejected');
                job.accepted=true;
                this.finishPersistentAuthorization(job);
                return {transportAccepted:true,applicationConfirmed:false};
        });
    }

    finishPersistentAuthorization(job) {
        if(!job.persistent||job.value!==null||!job.accepted||job.storageDone||
            this.authorizationAttempt!==job||this.ports.targetIeee()!==job.ieeeAddr||
            Date.now()<job.at||Date.now()-job.at>=45000)return;
        const record=this.authorizationRecords.get('P');
        if(!record?.deliveryOk||!record?.replyOk)return;
        job.storageDone=true;
        try {
            const stored=this.authorizationStore.read();
            if(stored?.status!=='pending'||stored.ieeeAddr!==job.ieeeAddr||
                stored.code!==record.code||stored.start!==record.start||stored.end!==record.end)
                fail('authorization trial storage mismatch');
            this.authorizationStore.write({...stored,status:'confirmed'});
            this.authorizationReport(job,'persistent_registration_saved');
        } catch(_) {
            this.authorizationReport(job,'persistent_storage_error',{detail:'registration outcome requires owner review'});
        }
    }

    credentialTarget(ieeeAddr,networkAddress) {
        this.resetReconciliation.require(normalizedIeee(ieeeAddr),true);
        if(!this.ports.isLive()||this.ports.targetIeee()!==normalizedIeee(ieeeAddr)||this.ports.modelId()!=='LC0001'||
            this.ports.transport()?.capabilities?.acknowledgedEp0!==true||!this.ports.acceptsSource(networkAddress)||
            this.ports.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr7000_credential_trial!==true||
            !this.ports.mqttGuardReady()||this.ports.mqttContext.getStore()?.blocked!==false)
            fail('MFR 7000 credential trial requires enabled option, active raw EP0 target and fresh non-retained MQTT publish');
    }
    credentialReport(job,event,extra={}) {
        const payload={model_id:'LC0001',ieee_addr:job.ieeeAddr,observed_at:new Date().toISOString(),
            transaction_id:job.transactionId,action:job.action,kind:job.kind,group_ref:job.group,
            event,application_confirmed:false,...extra};
        this.ports.logger.info?.('[MFR7000-CREDENTIAL] '+JSON.stringify(payload));
        this.ports.mqtt?.publish?.('intelbras_mfr/mfr7000_credential_trial',JSON.stringify(payload),{clientOptions:{retain:false}});
    }
    async credentialTrial({ieeeAddr,networkAddress,action,kind,group,slot,confirm}={}) {
        this.credentialTarget(ieeeAddr,networkAddress);
        if(!this.managedCredentials.legacyAllowed(ieeeAddr))fail('legacy credential trial disabled by managed mailbox');
        const adoption=action==='ADOPT_TEST',reset=action==='RESET_SESSION',hasSlot=action==='DELETE'||adoption;
        if(!['START','CLOSE','DELETE','ADOPT_TEST','RESET_SESSION'].includes(action)||![1,2,3].includes(kind)||
            !Number.isInteger(group)||group<1||group>=999||
            (hasSlot?(!Number.isInteger(slot)||slot<1||slot>=999):slot!==undefined)||
            (adoption?confirm!=='OWNER_VERIFIED_TEST_CREDENTIAL':reset?confirm!=='OWNER_VERIFIED_IDLE':confirm!==undefined))
            fail('invalid credential trial request');
        const key=JSON.stringify([group,kind,slot]);
        const row={ieeeAddr,group,kind,slot};
        const prior=this.credentialAttempt;
        if(this.writeInFlight)fail('another trial is in flight');
        // A terminal lock event is sufficient evidence to release a local session.
        // The former mandatory CLOSE is now an idempotent local acknowledgement.
        if(action==='CLOSE'&&!this.credentialSession&&prior?.terminalObserved&&
            prior.ieeeAddr===ieeeAddr&&prior.networkAddress===networkAddress&&prior.kind===kind&&prior.group===group){
            this.credentialReport(prior,'already_terminal_no_tx');
            return {transportAccepted:true,applicationConfirmed:false};
        }
        if(reset){
            const session=this.credentialSession;
            if(!session||session.ieeeAddr!==ieeeAddr||session.networkAddress!==networkAddress||
                session.group!==group||session.kind!==kind||!prior||Date.now()-prior.at<45000)
                fail('reset requires matching stalled session and 45 seconds elapsed');
            this.credentialSession=null;
            this.credentialReport(prior,'owner_reviewed_session_reset_no_tx');
            return {transportAccepted:true,applicationConfirmed:false};
        }
        const rows=this.credentialStore.read();
        this.trialCredentials=new Map(rows.filter(r=>r.ieeeAddr===ieeeAddr).map(r=>[JSON.stringify([r.group,r.kind,r.slot]),true]));
        if(adoption){
            if(this.credentialSession||this.trialBusy())fail('wait for idle trial before adopting test credential');
            // Explicit owner review of a known disposable test credential. No radio TX.
            this.credentialStore.update(row,true);
            this.trialCredentials.set(key,true);
            this.credentialReport({ieeeAddr,kind,group,action,transactionId:null},'owner_adopted_test_credential',{slot_ref:slot});
            return {transportAccepted:true,applicationConfirmed:false};
        }
        const check=()=>{
            const session=this.credentialSession;
            if(action==='CLOSE'){
                if(!session||session.group!==group||session.kind!==kind||session.ieeeAddr!==ieeeAddr||
                    session.networkAddress!==networkAddress||session.closeSent)
                    fail('close requires matching active enrollment');
            } else {
                if(session)fail('close the previous enrollment first');
                if(this.trialBusy()&&!this.writeInFlight) {
                    // The queue's own mutex is excluded by the caller below.
                    fail('MFR 7000 trial: wait 45 seconds between individual probes');
                }
                if(action==='DELETE'&&!this.trialCredentials.has(key))
                    fail('delete restricted to an observed or explicitly owner-adopted test credential');
            }
        };
        if(this.writeInFlight)fail('another trial is in flight');
        check();
        const deadline=Date.now()+15000;
        return this.ports.transactions.execute({ieeeAddr,networkAddress,deadline,scope:'lc0001',exclusive:true,
            expiredMessage:'credential trial expired while queued'},async lease=>{
                this.credentialTarget(ieeeAddr,networkAddress);
                if(!this.managedCredentials.legacyAllowed(ieeeAddr))fail('legacy credential trial disabled by managed mailbox');
                const existing=this.credentialSession;
                if(action==='CLOSE'&&(!existing||existing.group!==group||existing.kind!==kind||
                    existing.ieeeAddr!==ieeeAddr||existing.networkAddress!==networkAddress||existing.closeSent))
                    fail('enrollment changed while queued');
                if(action==='DELETE'&&!this.credentialStore.read().some(r=>r.ieeeAddr===ieeeAddr&&r.group===group&&r.kind===kind&&r.slot===slot))
                    fail('test credential no longer available');
                const job={ieeeAddr,networkAddress,action,kind,group,slot,at:Date.now(),transactionId:this.ports.transport().nextTransactionId()};
                this.credentialAttempt=job;
                if(action==='START')this.credentialSession={ieeeAddr,networkAddress,group,kind,slot:null,terminal:false,closeSent:false,at:job.at};
                if(action==='CLOSE')existing.closeSent=true;
                this.credentialReport(job,'submitting');
                let receipt;
                try {receipt=await this.ports.transactions.submit(lease,{sourceEndpoint:0,transactionId:job.transactionId,operation:'credentialTrial'},
                        ()=>sendMfr7000CredentialTrial(this.ports.transport(),{destination:networkAddress,
                    transactionId:job.transactionId,ieeeAddr,action,kind,group,slot}));}
                catch(_) {this.credentialReport(job,'submit_error',{detail:'uncertain; stop trial and review physically'});fail('credential trial submission uncertain');}
                this.credentialReport(job,receipt.accepted?'transport_accepted':'transport_rejected',{detail:receipt.detail});
                if(!receipt.accepted)fail('credential trial rejected; stop and review physically');
                return {transportAccepted:true,applicationConfirmed:false};
        });
    }
    checkCredentialReply() {
        const job=this.credentialAttempt,now=Date.now();
        if(!this.ports.isLive()||!job||job.ieeeAddr!==this.ports.targetIeee()||!this.ports.acceptsSource(job.networkAddress)||
            job.replySeen||job.replyTimeoutReported||now<job.at||now-job.at<10000)return;
        job.replyTimeoutReported=true;
        this.credentialReport(job,'application_reply_timeout',{detail:'outcome unknown; verify physically before retry; no automatic retransmission'});
    }

    observeCredentialTrial(decoded,sourceNwk) {
        const job=this.credentialAttempt,session=this.credentialSession,now=Date.now();
        if(!job||job.ieeeAddr!==this.ports.targetIeee()||job.networkAddress!==sourceNwk||now<job.at||now-job.at>=120000)return;
        for(const ev of decoded.events) {
            if(ev.kind!==job.kind||ev.group_ref!==job.group)continue;
            if(ev.event==='enrollment_observation'&&session&&session.group===ev.group_ref&&session.kind===ev.kind){
                if((job.action==='START'&&[0,0xfc,0xfd,0xff].includes(ev.stage))||
                    (job.action==='CLOSE'&&[0xfd,0xfe,0xff].includes(ev.stage)))job.replySeen=true;
                this.credentialReport(job,'enrollment_observed',{stage:ev.stage,slot_ref:ev.slot_ref,progress:ev.progress,detail:ev.detail});
                if(ev.stage===0&&ev.detail===0&&!session.terminal&&ev.slot_ref>=1&&ev.slot_ref<999)
                    session.slot=ev.slot_ref;
                if(ev.stage===0xff&&!session.terminal&&session.slot===ev.slot_ref&&ev.detail===0&&!session.closeSent){
                    const key=JSON.stringify([session.group,session.kind,session.slot]);
                    try{
                        this.credentialStore.update({ieeeAddr:session.ieeeAddr,group:session.group,kind:session.kind,slot:session.slot},true);
                        this.trialCredentials.set(key,true);
                        this.credentialReport(job,'test_credential_observed',{slot_ref:session.slot});
                    }catch(_){
                        this.credentialReport(job,'test_credential_storage_error',{slot_ref:session.slot,detail:'owner cleanup required'});
                    }
                }
                if(ev.stage===0xfd||(ev.stage===0xff&&ev.detail===0&&session.slot===ev.slot_ref)||
                    (ev.stage===0xfe&&session.closeSent&&ev.slot_ref===999&&ev.progress===0&&ev.detail===1)){
                    job.terminalObserved=true;
                    this.credentialSession=null;
                    this.credentialReport(job,'enrollment_terminal',{stage:ev.stage});
                }
            }
            if(ev.event==='deletion_observation'&&job.action==='DELETE'&&ev.slot_ref===job.slot) {
                job.replySeen=true;
                this.credentialReport(job,'deletion_observed',{slot_ref:ev.slot_ref,status:ev.status});
                if(ev.status===255){
                    try{
                        this.credentialStore.update({ieeeAddr:job.ieeeAddr,group:job.group,kind:job.kind,slot:job.slot},false);
                        this.trialCredentials.delete(JSON.stringify([job.group,job.kind,job.slot]));
                    }catch(_){
                        this.credentialReport(job,'test_credential_storage_error',{slot_ref:job.slot,detail:'deletion observed; owner review required before retry'});
                    }
                }
            }
        }
    }

    temporaryTarget(ieeeAddr,networkAddress) {
        this.resetReconciliation.require(normalizedIeee(ieeeAddr),true);
        if(!this.ports.isLive()||this.ports.targetIeee()!==normalizedIeee(ieeeAddr)||this.ports.modelId()!=='LC0001'||
            this.ports.transport()?.capabilities?.acknowledgedEp0!==true||!this.ports.acceptsSource(networkAddress)||
            this.ports.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr7000_temporary_trial!==true||
            !this.ports.mqttGuardReady()||this.ports.mqttContext.getStore()?.blocked!==false)
            fail('MFR 7000 temporary trial requires enabled option, active raw EP0 target and fresh non-retained MQTT publish');
    }
    temporaryReport(job,event,extra={}) {
        const payload={model_id:'LC0001',ieee_addr:job.ieeeAddr,observed_at:new Date().toISOString(),transaction_id:job.transactionId,
            action:job.action,reference:job.reference,group_ref:job.group,event,application_confirmed:false,...extra};
        this.ports.logger.info?.('[MFR7000-TEMP] '+JSON.stringify(payload));
        this.ports.mqtt?.publish?.('intelbras_mfr/mfr7000_temporary_trial',JSON.stringify(payload),{clientOptions:{retain:false}});
    }
    async temporaryTrial({ieeeAddr,networkAddress,action,category,reference,group,confirm,startDelay,duration,days,from,to}={}) {
        this.temporaryTarget(ieeeAddr,networkAddress);
                if(!this.managedCredentials.legacyAllowed(ieeeAddr))fail('legacy temporal trial disabled by managed mailbox');
        if(!['CREATE','EDIT','DELETE','FORGET_INACTIVE','DELETE_EMPTY_GROUP'].includes(action))fail('invalid temporary trial action');
        if(this.trialBusy())fail('MFR 7000 trial: wait 45 seconds between individual probes');
        const deadline=Date.now()+15000;
        return this.ports.transactions.execute({ieeeAddr,networkAddress,deadline,scope:'lc0001',exclusive:true,
            expiredMessage:'temporary trial expired while queued'},async lease=>{
                this.temporaryTarget(ieeeAddr,networkAddress);
                if(!this.managedCredentials.legacyAllowed(ieeeAddr))fail('legacy temporal trial disabled by managed mailbox');
                const old=this.temporaryStore.read(),now=Math.floor(Date.now()/1000);
                if(old&&old.ieeeAddr!==ieeeAddr)fail('temporary trial store belongs to another lock');
                let profile=null;
                if(action==='DELETE_EMPTY_GROUP'){
                    if(!this.managedCredentials.legacyAllowed(ieeeAddr))fail('legacy group deletion disabled by managed mailbox');
                    if(confirm!=='OWNER_VERIFIED_EMPTY_TEST_GROUP'||!Number.isInteger(group)||group<1||group>=999||
                        this.credentialStore.read().some(r=>r.ieeeAddr===ieeeAddr&&r.group===group))
                        fail('group deletion requires explicitly verified empty test group');
                }else if(action==='CREATE'){
                    if(old||confirm!=='OWNER_VERIFIED_UNUSED_REFERENCE'||![0,32].includes(category)||
                        !Number.isInteger(reference)||reference<1||reference>255||!this.clockInitialized(ieeeAddr))
                        fail('create requires empty trial store, unused reference confirmation and manual clock initialization or accepted requested clock sync');
                    if(category===0){
                        if([startDelay,duration,days,from,to].some(v=>v!==undefined))fail('one-time PIN uses captured fixed validity');
                        profile={ieeeAddr,category,reference,pin:String(randomInt(100000,1000000)),start:now,end:now+86400,
                            days:0,from:0,to:0,slot:0,status:'pending_create'};
                    }else{
                        if(!Number.isInteger(startDelay)||startDelay<60||startDelay>600||
                            !Number.isInteger(duration)||duration<600||duration>86400||
                            !Number.isInteger(days)||days<1||days>127||!Number.isInteger(from)||!Number.isInteger(to)||from<0||to>1439||from>=to)
                            fail('invalid scheduled trial window');
                        profile={ieeeAddr,category,reference,pin:String(randomInt(100000,1000000)),start:now+startDelay,
                            end:now+startDelay+duration,days,from,to,slot:0,status:'pending_create'};
                    }
                }else{
                    if(!old||old.reference!==reference||old.category!==category)fail('matching test record required');
                    if(action==='FORGET_INACTIVE'){
                        if(confirm!=='OWNER_VERIFIED_INACTIVE_TEST_PIN'||((old.category===32||old.status!=='confirmed')&&now<old.end+60))
                            fail('physical inactivity confirmation and permanent inactivity required; use DELETE for a scheduled PIN before expiry');
                        this.temporaryStore.write(null);
                        this.temporaryReport({ieeeAddr,action,reference:category*256+reference,transactionId:null},'owner_verified_inactive_no_tx');
                        return {transportAccepted:true,applicationConfirmed:false};
                    }
                    if(old.status!=='confirmed'&&!(action==='DELETE'&&old.slot>0&&confirm==='OWNER_VERIFIED_TEST_PIN_STILL_ACTIVE'))
                        fail('pending outcome requires owner review; no automatic retry');
                    if(action==='EDIT'){
                        if(category!==32||!this.clockInitialized(ieeeAddr)||old.end<=now||
                            !Number.isInteger(duration)||duration<600||duration>86400||old.start+duration<=now||
                            !Number.isInteger(days)||days<1||days>127||!Number.isInteger(from)||!Number.isInteger(to)||from<0||to>1439||from>=to)
                            fail('invalid scheduled trial edit');
                        profile={...old,end:old.start+duration,days,from,to,status:'pending_edit'};
                    }else{
                        profile={...old,status:'pending_delete'};
                    }
                }
                const job={ieeeAddr,networkAddress,action,group,reference:profile?profile.category*256+profile.reference:undefined,
                    slot:profile?.slot,at:Date.now(),transactionId:this.ports.transport().nextTransactionId(),accepted:false};
                if(profile)this.temporaryStore.write(profile);
                this.temporaryAttempt=job;
                this.temporaryReport(job,'submitting',profile?{start:profile.start,end:profile.end,slot_ref:profile.slot}:{});
                let receipt;
                try{receipt=await this.ports.transactions.submit(lease,{sourceEndpoint:0,transactionId:job.transactionId,operation:'temporaryTrial'},
                        ()=>sendMfr7000TemporaryTrial(this.ports.transport(),{destination:networkAddress,
                    transactionId:job.transactionId,ieeeAddr,action,profile,group}));}
                catch(_){this.temporaryReport(job,'submit_error',{detail:'outcome unknown; no retry'});fail('temporary trial submission uncertain');}
                job.accepted=receipt.accepted;
                this.temporaryReport(job,receipt.accepted?'transport_accepted':'transport_rejected',{detail:receipt.detail});
                if(!receipt.accepted)fail('temporary trial transport rejected; owner review required');
                this.finishTemporaryTrial(job);
                return {transportAccepted:true,applicationConfirmed:false};
        });
    }
    checkTemporaryReply(){
        const job=this.temporaryAttempt,now=Date.now();
        if(!this.ports.isLive()||!job||job.ieeeAddr!==this.ports.targetIeee()||!this.ports.acceptsSource(job.networkAddress)||
            job.reply||job.timeoutReported||now<job.at||now-job.at<10000)return;
        job.timeoutReported=true;
        this.temporaryReport(job,'application_reply_timeout',{detail:'outcome unknown; no retry'});
    }
    observeTemporaryTrial(decoded,sourceNwk){
        const job=this.temporaryAttempt,now=Date.now();
        if(!job||job.ieeeAddr!==this.ports.targetIeee()||job.networkAddress!==sourceNwk||now<job.at||now-job.at>=45000)return;
        for(const ev of decoded.events){
            if(job.action==='DELETE_EMPTY_GROUP'){
                if(ev.event!=='deletion_observation'||ev.kind!==0||ev.group_ref!==job.group||ev.slot_ref!==999)continue;
            }else if(ev.event!=='temporary_pin_observation'||ev.opcode!==({CREATE:0x18,EDIT:0x1a,DELETE:0x19}[job.action])||
                ev.reference!==job.reference||(job.action!=='CREATE'&&ev.slot_ref!==job.slot))continue;
            if(job.reply)continue;
            job.reply={status:ev.status,slot_ref:ev.slot_ref};
            this.temporaryReport(job,'application_reply_observed',job.reply);
            this.finishTemporaryTrial(job);
        }
    }
    finishTemporaryTrial(job){
        if(job.done||!job.accepted||job.deliveryOk!==true||!job.reply||
            this.temporaryAttempt!==job||this.ports.targetIeee()!==job.ieeeAddr)return;
        job.done=true;
        const success=job.action==='DELETE_EMPTY_GROUP'?job.reply.status===255:job.reply.status===1&&job.reply.slot_ref>=1&&job.reply.slot_ref<999;
        if(!success){this.temporaryReport(job,'application_success_not_observed',{status:job.reply.status});return;}
        if(job.action==='DELETE_EMPTY_GROUP'){this.temporaryReport(job,'group_deletion_observed');return;}
        try{
            const row=this.temporaryStore.read();
            if(!row||row.ieeeAddr!==job.ieeeAddr||row.category*256+row.reference!==job.reference||
                row.status!==({CREATE:'pending_create',EDIT:'pending_edit',DELETE:'pending_delete'}[job.action]))fail('temporary trial storage mismatch');
            this.temporaryStore.write(job.action==='DELETE'?null:{...row,slot:job.reply.slot_ref,status:'confirmed'});
            this.temporaryReport(job,job.action==='DELETE'?'test_pin_deleted':'test_pin_saved',{slot_ref:job.reply.slot_ref});
        }catch(_){this.temporaryReport(job,'temporary_storage_error',{detail:'owner review required'});}
    }

    dynamicTarget(ieeeAddr,networkAddress) {
        this.resetReconciliation.require(normalizedIeee(ieeeAddr),true);
        if(!this.ports.isLive()||this.ports.targetIeee()!==normalizedIeee(ieeeAddr)||this.ports.modelId()!=='LC0001'||
            this.ports.transport()?.capabilities?.acknowledgedEp0!==true||!this.ports.acceptsSource(networkAddress)||
            this.ports.zigbee?.resolveEntity?.(ieeeAddr)?.options?.mfr7000_dynamic_trial!==true||
            !this.ports.mqttGuardReady()||this.ports.mqttContext.getStore()?.blocked!==false)
            fail('MFR 7000 dynamic trial requires enabled option, active raw EP0 target and fresh non-retained MQTT publish');
    }
    dynamicReport(job,event,extra={}){
        const payload={model_id:'LC0001',ieee_addr:job.ieeeAddr,observed_at:new Date().toISOString(),
            transaction_id:job.transactionId,action:job.action,expires_at:job.end,event,application_confirmed:false,...extra};
        this.ports.logger.info?.('[MFR7000-DYNAMIC] '+JSON.stringify(payload));
        this.ports.mqtt?.publish?.('intelbras_mfr/mfr7000_dynamic_trial',JSON.stringify(payload),{clientOptions:{retain:false}});
    }
    async dynamicTrial({ieeeAddr,networkAddress,action,confirm}={}){
        this.dynamicTarget(ieeeAddr,networkAddress);
                if(!this.managedCredentials.legacyAllowed(ieeeAddr))fail('legacy temporal trial disabled by managed mailbox');
        if(!((action==='CREATE'&&confirm==='OWNER_VERIFIED_NO_ACTIVE_DYNAMIC_PIN')||
            (action==='FORGET_EXPIRED'&&confirm==='OWNER_VERIFIED_EXPIRED_TEST_PIN')))
            fail('invalid owner-confirmed dynamic trial action');
        if(this.trialBusy())fail('MFR 7000 trial: wait 45 seconds between independent probes');
        const deadline=Date.now()+15000;
        return this.ports.transactions.execute({ieeeAddr,networkAddress,deadline,scope:'lc0001',exclusive:true,
            expiredMessage:'dynamic trial expired while queued'},async lease=>{
                this.dynamicTarget(ieeeAddr,networkAddress);
                if(!this.managedCredentials.legacyAllowed(ieeeAddr))fail('legacy temporal trial disabled by managed mailbox');
                const old=this.dynamicStore.read(),now=Math.floor(Date.now()/1000);
                if(old&&old.ieeeAddr!==ieeeAddr)fail('dynamic trial store belongs to another lock');
                if(action==='FORGET_EXPIRED'){
                    if(!old||now<old.end+60)fail('wait until 60 seconds after requested expiry and verify physical refusal');
                    this.dynamicStore.write(null);
                    this.dynamicReport({ieeeAddr,action,end:old.end,transactionId:null},'owner_verified_expired_no_tx');
                    return {transportAccepted:true,applicationConfirmed:false};
                }
                if(old||!this.clockInitialized(ieeeAddr))
                    fail('create requires empty dynamic trial store and manual clock initialization or accepted requested clock sync');
                const record={ieeeAddr,pin:String(randomInt(10000000,100000000)),start:now,end:now+300,status:'pending'};
                const job={ieeeAddr,networkAddress,action,end:record.end,at:Date.now(),transactionId:this.ports.transport().nextTransactionId(),accepted:false};
                this.dynamicStore.write(record);
                this.dynamicAttempt=job;
                this.dynamicReport(job,'submitting');
                let receipt;
                try{receipt=await this.ports.transactions.submit(lease,{sourceEndpoint:0,transactionId:job.transactionId,operation:'dynamicTrial'},
                        ()=>sendMfr7000DynamicTrial(this.ports.transport(),{destination:networkAddress,transactionId:job.transactionId,ieeeAddr,record}));}
                catch(_){this.dynamicReport(job,'submit_error',{detail:'outcome unknown; wait for expiry; no retry'});fail('dynamic trial submission uncertain');}
                job.accepted=receipt.accepted;
                this.dynamicReport(job,receipt.accepted?'transport_accepted':'transport_rejected',{detail:receipt.detail});
                if(!receipt.accepted)fail('dynamic trial rejected; owner review required');
                this.finishDynamicTrial(job);
                return {transportAccepted:true,applicationConfirmed:false};
        });
    }
    checkDynamicReply(){
        const job=this.dynamicAttempt,now=Date.now();
        if(!this.ports.isLive()||!job||job.ieeeAddr!==this.ports.targetIeee()||!this.ports.acceptsSource(job.networkAddress)||
            job.replySeen||job.timeoutReported||now<job.at||now-job.at<10000)return;
        job.timeoutReported=true;
        this.dynamicReport(job,'application_reply_timeout',{detail:'outcome unknown; no retry'});
    }
    observeDynamicTrial(decoded,sourceNwk){
        const job=this.dynamicAttempt,now=Date.now();
        if(!job||job.ieeeAddr!==this.ports.targetIeee()||job.networkAddress!==sourceNwk||now<job.at||now-job.at>=45000)return;
        for(const ev of decoded.events){
            if(ev.event!=='dynamic_pin_observation'||ev.status!==0||job.replySeen)continue;
            job.replySeen=true;
            this.dynamicReport(job,'application_reply_observed',{status:0});
            this.finishDynamicTrial(job);
        }
    }
    finishDynamicTrial(job){
        if(job.done||!job.accepted||job.deliveryOk!==true||!job.replySeen||
            this.dynamicAttempt!==job||this.ports.targetIeee()!==job.ieeeAddr)return;
        job.done=true;
        try{
            const row=this.dynamicStore.read();
            if(!row||row.ieeeAddr!==job.ieeeAddr||row.end!==job.end||row.status!=='pending')
                fail('dynamic trial storage mismatch');
            this.dynamicStore.write({...row,status:'confirmed'});
            this.dynamicReport(job,'dynamic_pin_saved');
        }catch(_){this.dynamicReport(job,'dynamic_storage_error',{detail:'owner review required'});}
    }

    onRx(source,sourceNwk,aps) {
        const observedAt=new Date().toISOString();
        const {decoded,reason}=this.ports.codec().decodeInboundDiagnostic({ieeeAddr:this.ports.targetIeee(),modelId:'LC0001',data:aps});
        const context={ieee_addr:this.ports.targetIeee(),model_id:'LC0001',observed_at:observedAt};
        this.ports.publishRx({...context,received_at:observedAt,source,source_nwk:sourceNwk,cluster_id:CLUSTER,
            aps_bytes:aps.length,plaintext_parsed:!!decoded,cbc_parsed:false,authenticated_decoded:false,
            application_confirmed:false,decode_reason:reason,zdo_sequence:aps[0],
            ...(decoded?{format:hexByte(decoded.format),body_bytes:decoded.bodyLength,
                ...(decoded.type===null?{}:{type:hexByte(decoded.type),aux:hexByte(decoded.aux)}),
                tlv_types:decoded.tlvTypes.map(hexByte),events:decoded.events}:{})});
        this.ports.logger.debug?.('[MFR7000-DIAG] RX seq='+aps[0]+' bytes='+aps.length+' '+(decoded?'format='+hexByte(decoded.format)+' events='+decoded.events.map(e=>e.event).join(','):'rejected '+reason));
        if(!decoded)return;
        this.managedCredentials.onRx(decoded,sourceNwk);
        this.managedAuthorization.onRx(decoded,sourceNwk,observedAt);
        this.observeCredentialTrial(decoded,sourceNwk);
        this.observeTemporaryTrial(decoded,sourceNwk);
        this.observeDynamicTrial(decoded,sourceNwk);
        if(decoded.events.some(e=>e.event==='heartbeat'))this.observeClockRequest(sourceNwk);
        for(const event of decoded.events){
            if(event.event==='access'||event.event==='lock_state')continue;
            this.ports.mqtt?.publish?.('intelbras_mfr/mfr7000_observation',JSON.stringify({...context,...event}),{clientOptions:{retain:false}});
        }
        for(const event of decoded.events.filter(e=>e.event==='volume_report')) {
            const job=this.volumeAttempt;
            if(job && job.ieeeAddr===this.ports.targetIeee() && job.networkAddress===sourceNwk && Date.now()-job.at<45000) {
                this.trialReport(job,'volume_echo_observed',{reported_volume:event.volume,matches_request:event.volume===job.volume});
            }
            // A report is observed volume, not proof of a causally related physical change.
            this.ports.publishHaEvents({events:[event]},observedAt);
        }
        const remote=this.remoteAttempt;
        if(remote && remote.ieeeAddr===this.ports.targetIeee() && remote.networkAddress===sourceNwk &&
            Date.now()>=remote.at && Date.now()-remote.at<45000) {
            for(const event of decoded.events) {
                if(event.event==='remote_reply_observation'&&event.opcode===0x31)
                    this.remoteReport(remote,'remote_reply_observed',{status:event.status,detail_bytes:event.detail_bytes,
                        known_success_shape:event.known_success_shape,known_refusal_shape:event.known_refusal_shape});
                if(event.event==='auxiliary_dp16')
                    this.remoteReport(remote,'remote_result_observed',{value:event.value});
                if(event.event==='lock_state')
                    this.remoteReport(remote,'actuator_state_observed',{lock_state:event.lock_state,
                        source:event.lock_source,matches_request:event.lock_state===(remote.value===1?'unlocked':'locked')});
                if(event.event==='access_candidate'&&event.method==='remote')
                    this.remoteReport(remote,'remote_access_observed');
            }
        }
        const auth=this.authorizationAttempt;
        if(auth && auth.ieeeAddr===this.ports.targetIeee() && auth.networkAddress===sourceNwk &&
            Date.now()>=auth.at && Date.now()-auth.at<45000) {
            for(const event of decoded.events) {
                if(auth.value===null && event.event==='remote_reply_observation'&&event.opcode===0x30) {
                    const record=this.authorizationRecords.get(auth.slot);
                    // Only the observed 00 00 01 shape is accepted by decoder as opcode 30.
                    if(record)record.replyOk=event.status===0;
                    this.authorizationReport(auth,'registration_reply_observed',{status:event.status,known_success_shape:event.status===0});
                    this.finishPersistentAuthorization(auth);
                }
                if(auth.value!==null) {
                    if(event.event==='remote_reply_observation'&&event.opcode===0x31)
                        this.authorizationReport(auth,'remote_reply_observed',{status:event.status,
                            known_success_shape:event.known_success_shape,known_refusal_shape:event.known_refusal_shape});
                    if(event.event==='auxiliary_dp16')this.authorizationReport(auth,'remote_result_observed',{value:event.value});
                    if(event.event==='lock_state')this.authorizationReport(auth,'actuator_state_observed',{
                        lock_state:event.lock_state,source:event.lock_source,matches_request:event.lock_state===(auth.value===1?'unlocked':'locked')});
                    if(event.event==='access_candidate'&&event.method==='remote')this.authorizationReport(auth,'remote_access_observed');
                }
            }
        }
        const clock=this.clockAttempt;
        const now=Date.now();
        if(clock && clock.ieeeAddr===this.ports.targetIeee() && clock.networkAddress===sourceNwk &&
            now>=clock.at && now-clock.at<180000 && Number.isInteger(decoded.clockUtcSeconds)) {
            const expected=Math.floor(now/1000);
            this.clockReport(clock,'clock_observation',{clock_utc_epoch:decoded.clockUtcSeconds,
                expected_utc_epoch:expected,drift_seconds:decoded.clockUtcSeconds-expected});
        }
        this.ports.publishHaEvents({events:decoded.events.filter(e=>e.event==='access'||e.event==='lock_state')},observedAt);
    }

}
