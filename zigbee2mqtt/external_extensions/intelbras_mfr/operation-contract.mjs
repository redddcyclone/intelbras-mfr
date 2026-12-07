// Versioned semantic MQTT contract. No raw opcodes, secrets or arbitrary
// bridge method names. Managed LC0001 authorization is explicitly opted in.
import {normalizedIeee,fail} from './common.mjs';
import {validatedClockZone} from './wire.mjs';
import {validTemporalProfile,validTemporalSlot} from './temporal-profile.mjs';
import {parseRevealKey} from './pin-reveal.mjs';
const ID=/^[a-f0-9]{32}$/;
import {modelCapabilities,supportsOperationV1} from './models.mjs';
const WINDOW_MS=15000;
const HISTORY_MS=120000;
const MAX_REQUESTS=256;
const keys=(value,expected)=>!!value&&typeof value==='object'&&!Array.isArray(value)&&
    Object.keys(value).sort().join(',')===expected;

export function parseOperationRequest(value,now=Date.now()){
    if(typeof value!=='string'||value.length>1024)fail('invalid v1 operation envelope');
    let r;try{r=JSON.parse(value);}catch{fail('invalid v1 operation JSON');}
    if(!keys(r,'expires_at,operation,operation_id,parameters,target,version')||r.version!==1||
        typeof r.operation_id!=='string'||!ID.test(r.operation_id)||
        !keys(r.target,'ieee_addr,model_id')||normalizedIeee(r.target.ieee_addr)!==r.target.ieee_addr||
        !r.target.ieee_addr||!supportsOperationV1(r.target.model_id,r.operation)||
        !Number.isSafeInteger(r.expires_at)||r.expires_at<=now||r.expires_at-now>WINDOW_MS)
        fail('invalid or expired v1 operation envelope');
    let parameters;
    if(r.operation==='volume.set'){
        const levels=modelCapabilities(r.target.model_id).volume_levels;
        if(!keys(r.parameters,'level')||!Number.isInteger(r.parameters.level)||!levels.includes(r.parameters.level))
            fail('invalid v1 volume parameters');
        parameters={level:r.parameters.level};
    }else if(r.operation==='clock.sync'){
        if(!keys(r.parameters,'time_zone'))fail('invalid v1 clock parameters');
        parameters={time_zone:validatedClockZone(r.parameters.time_zone)};
    }else if(['registry.reset_reconcile','registry.reset_result'].includes(r.operation)){
        const p=r.parameters;
        if(!keys(p,r.operation==='registry.reset_reconcile'?'confirm,new_generation,old_generation,reset_id':'new_generation,old_generation,reset_id')||
            typeof p.reset_id!=='string'||!ID.test(p.reset_id)||!Number.isSafeInteger(p.old_generation)||p.old_generation<0||
            !Number.isSafeInteger(p.new_generation)||p.new_generation!==p.old_generation+1||
            (r.operation==='registry.reset_reconcile'&&p.confirm!=='OWNER_VERIFIED_FACTORY_RESET'))fail('invalid reset reconciliation');
        parameters={...p};
    }else if(r.operation.startsWith('temporal.')||['credential.inactive','credential.reveal'].includes(r.operation)){
        const p=r.parameters,gen=Number.isSafeInteger(p?.generation)&&p.generation>=0;
        if(!gen||!validTemporalProfile(p?.kind,p?.profile))fail('invalid temporal profile');
        if(r.operation==='temporal.create'&&keys(p,'confirm,generation,kind,profile')&&p.confirm==='OWNER_VERIFIED_UNUSED_TEMPORAL_IDENTITY')parameters={...p};
        else if(r.operation==='temporal.edit'&&keys(p,'generation,kind,profile,slot')&&p.kind==='temporary'&&p.profile.category===32&&validTemporalSlot(p.kind,p.slot))parameters={...p};
        else if(r.operation==='temporal.delete'&&keys(p,'confirm,generation,kind,profile,slot')&&p.kind==='temporary'&&validTemporalSlot(p.kind,p.slot)&&p.confirm==='OWNER_APPROVED_CREDENTIAL_DELETE')parameters={...p};
        else if(r.operation==='credential.inactive'&&keys(p,'confirm,creation_id,generation,kind,profile,review_id,slot')&&
            validTemporalSlot(p.kind,p.slot)&&p.confirm==='OWNER_VERIFIED_INACTIVE_CREDENTIAL'&&
            [p.creation_id,p.review_id].every(v=>typeof v==='string'&&ID.test(v)))parameters={...p};
        else if(r.operation==='credential.reveal'&&keys(p,'confirm,creation_id,generation,kind,profile,public_key,slot')&&
            p.confirm==='OWNER_APPROVED_PIN_REVEAL'&&typeof p.creation_id==='string'&&ID.test(p.creation_id)&&validTemporalSlot(p.kind,p.slot)){
            try{parseRevealKey(p.public_key);}catch{fail('invalid reveal public key');}
            parameters={...p};
        }
        else fail('invalid temporal operation');
        parameters.profile=Object.freeze({...p.profile});
    }else if(r.operation.startsWith('credential.')||r.operation==='group.delete'){
        const p=r.parameters,validGeneration=Number.isSafeInteger(p?.generation)&&p.generation>=0;
        const group=Number.isInteger(p?.group_id)&&p.group_id>=1&&p.group_id<=998;
        const kind=['bio','pin','rfid'].includes(p?.kind);
        if(validGeneration&&r.operation==='credential.enroll'&&keys(p,'generation,group_id,kind')&&group&&kind)parameters={...p};
        else if(validGeneration&&r.operation==='credential.delete'&&keys(p,'confirm,generation,group_id,kind,slot')&&group&&kind&&
            Number.isInteger(p.slot)&&p.slot>=1&&p.slot<=998&&p.confirm==='OWNER_APPROVED_CREDENTIAL_DELETE')parameters={...p};
        else if(validGeneration&&r.operation==='group.delete'&&keys(p,'confirm,generation,group_id')&&group&&
            p.confirm==='OWNER_VERIFIED_EMPTY_GROUP')parameters={...p};
        else if(validGeneration&&['credential.result','credential.ack'].includes(r.operation)&&keys(p,'expected_operation_id,generation')&&
            typeof p.expected_operation_id==='string'&&ID.test(p.expected_operation_id))parameters={...p};
        else if(validGeneration&&r.operation==='credential.cancel'&&keys(p,'expected_operation_id,generation')&&
            typeof p.expected_operation_id==='string'&&ID.test(p.expected_operation_id))parameters={...p};
        else if(validGeneration&&r.operation==='credential.review_expired'&&keys(p,'confirm,expected_operation_id,generation')&&
            typeof p.expected_operation_id==='string'&&ID.test(p.expected_operation_id)&&p.confirm==='OWNER_VERIFIED_INACTIVE_CREDENTIAL')parameters={...p};
        else if(validGeneration&&r.operation==='credential.review'&&keys(p,'confirm,expected_operation_id,generation')&&
            typeof p.expected_operation_id==='string'&&ID.test(p.expected_operation_id)&&p.confirm==='OWNER_VERIFIED_NO_EFFECT')parameters={...p};
        else if(validGeneration&&r.operation==='credential.review'&&keys(p,'confirm,expected_operation_id,generation,previous_operation_id')&&
            typeof p.expected_operation_id==='string'&&ID.test(p.expected_operation_id)&&p.confirm==='OWNER_VERIFIED_NO_MAILBOX_EFFECT'&&
            (p.previous_operation_id===null||(typeof p.previous_operation_id==='string'&&ID.test(p.previous_operation_id)&&
                p.previous_operation_id!==p.expected_operation_id)))parameters={...p};
        else fail('invalid managed credential operation');
    }else if(modelCapabilities(r.target.model_id).remote_authorization==='registered_code'){
        const p=r.parameters;
        if(['authorization.inspect','authorization.renew','remote.lock','remote.unlock'].includes(r.operation)&&keys(p,''))parameters={};
        else if(r.operation==='authorization.renew'&&keys(p,'expected_operation_id')&&
            typeof p.expected_operation_id==='string'&&ID.test(p.expected_operation_id))parameters={...p};
        else if(r.operation==='authorization.register'&&keys(p,'confirm')&&p.confirm==='OWNER_APPROVED_REPLACE_REMOTE_AUTHORIZATION')parameters={confirm:p.confirm};
        else if(r.operation==='authorization.adopt'&&keys(p,'confirm')&&p.confirm==='OWNER_VERIFIED_LEGACY_AUTHORIZATION')parameters={confirm:p.confirm};
        else if(r.operation==='authorization.resume'&&keys(p,'confirm,expected_operation_id')&&
            p.confirm==='OWNER_VERIFIED_CONTROL_IDLE'&&typeof p.expected_operation_id==='string'&&ID.test(p.expected_operation_id))
            parameters={confirm:p.confirm,expected_operation_id:p.expected_operation_id};
        else if(r.operation==='authorization.recover'&&keys(p,'confirm,expected_operation_id')&&
            p.confirm==='OWNER_APPROVED_REPLACE_REMOTE_AUTHORIZATION'&&typeof p.expected_operation_id==='string'&&ID.test(p.expected_operation_id))
            parameters={confirm:p.confirm,expected_operation_id:p.expected_operation_id};
        else fail('unsupported or invalid managed authorization operation');
    }else fail('unsupported v1 operation');
    return Object.freeze({version:1,operation_id:r.operation_id,operation:r.operation,
        target:Object.freeze({...r.target}),expires_at:r.expires_at,parameters:Object.freeze(parameters)});
}

export class OperationGateway {
    #ports;
    #requests=new Map();
    constructor(ports){this.#ports=Object.freeze({...ports});}
    #prune(now){
        for(const [id,row] of this.#requests)
            if(row.finished&&now>=row.at&&now-row.at>=HISTORY_MS)this.#requests.delete(id);
    }
    #publish(row,stage,submission,delivery,reason){
        const p=this.#ports;
        const result={version:1,operation_id:row.id,operation:row.operation,target:row.target,
            observed_at:new Date().toISOString(),stage,submission,delivery,
            application_confirmed:false,physical_confirmed:false,reason};
        // A publication failure is not a reason to repeat the RF operation.
        try{Promise.resolve(p.mqtt?.publish?.('intelbras_mfr/operation_result_v1',JSON.stringify(result),
            {clientOptions:{retain:false,qos:1}})).catch(()=>p.logger.warn?.('[MFR] v1 result publication failed'));}
        catch{p.logger.warn?.('[MFR] v1 result publication failed');}
    }
    async execute({ieeeAddr,networkAddress,value}={}){
        const p=this.#ports,now=Date.now(),request=parseOperationRequest(value,now);
        // Untrusted/retained/duplicate packet metadata must not reserve IDs or
        // publish a result that could be mistaken for a legitimate request.
        if(!p.mqttGuardReady()||p.mqttContext.getStore()?.blocked!==false)
            fail('v1 operation requires fresh non-retained MQTT publish');
        const active=p.targetIeee();
        if(!p.isLive()||active!==ieeeAddr||request.target.ieee_addr!==active||
            request.target.model_id!==p.modelId()||!p.acceptsSource(networkAddress))
            fail('v1 operation target mismatch');
        this.#prune(now);
        if(this.#requests.has(request.operation_id))fail('duplicate v1 operation ID; no retry');
        if(this.#requests.size>=MAX_REQUESTS)fail('v1 operation history full; no frame sent');
        const row={id:request.operation_id,operation:request.operation,target:request.target,
            at:now,finished:false,delivery:null,submission:'unknown'};
        this.#requests.set(row.id,row);
        try{
            const service=p.activeOperations();
            if(!service?.executeOperation)fail('v1 operation unavailable');
            const receipt=await service.executeOperation(request,{ieeeAddr,networkAddress});
            if(receipt?.localCompleted===true&&['authorization.inspect','authorization.adopt','authorization.resume','credential.result','credential.ack','credential.review','credential.review_expired','credential.inactive','credential.reveal','registry.reset_reconcile','registry.reset_result'].includes(request.operation)){
                row.submission='not_sent';row.finished=true;
                this.#publish(row,'submission',row.submission,null,'local_operation_completed');
                return receipt;
            }
            if(receipt?.transportAccepted!==true)fail('v1 operation not accepted');
            row.submission='accepted';row.finished=true;
            this.#publish(row,'submission',row.submission,row.delivery,'local_transport_accepted');
            return receipt;
        }catch{
            // Do not expose exceptions from adapters or infer that a failed
            // call necessarily means no RF frame was transmitted.
            row.submission='unknown';row.finished=true;
            this.#publish(row,'submission',row.submission,row.delivery,'operation_failed_or_uncertain');
            fail('v1 operation failed or uncertain; inspect evidence, do not retry automatically');
        }
    }
    onDelivery(evidence){
        const row=this.#requests.get(evidence?.requestId);
        if(!row||row.delivery!==null||row.target.ieee_addr!==evidence.ieeeAddr||
            row.target.model_id!==evidence.modelId||!['confirmed','expired','failed'].includes(evidence.delivery))return;
        row.delivery=evidence.delivery;
        if(row.finished)this.#publish(row,'delivery',row.submission,row.delivery,'transport_delivery_observed');
    }
}
