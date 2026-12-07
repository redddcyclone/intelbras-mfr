// Common transport transaction boundary. No protocol/application decisions.
import {normalizedIeee,fail} from './common.mjs';

const RECEIPT_TTL_MS=60000;
const MAX_RECEIPTS=256;
const MAX_LEASES=32;
export class TransactionCoordinator {
    #ports;
    #generation=0;
    #leases=new Set();
    #receipts=new Map();

    constructor(ports){this.#ports=Object.freeze({...ports});}

    reset(){
        ++this.#generation;
        this.#leases.clear();
        // Retain short-lived ID reservations so an old callback cannot match
        // a newly submitted request after a target selection change.
        this.#prune(Date.now());
    }

    count(scope){
        return [...this.#leases].filter(lease=>scope===undefined||lease.scope===scope).length;
    }

    #current(lease){
        const p=this.#ports,ieee=p.targetIeee();
        return p.isLive()&&ieee===lease.ieeeAddr&&p.modelId()===lease.modelId&&
            p.transport()===lease.transport&&p.acceptsSource(lease.networkAddress)&&
            lease.generation===this.#generation&&this.#leases.has(lease);
    }

    #checkDispatch(lease){
        if(!this.#current(lease))fail('target changed while awaiting transport; no frame sent');
        const now=Date.now();
        if(now<lease.createdAt||now>=lease.deadline)
            fail(lease.expiredMessage||'authorization expired while awaiting transport; no frame sent');
    }

    async execute({ieeeAddr,networkAddress,deadline,scope,exclusive=false,expiredMessage,requestId=null},task){
        const p=this.#ports,ieee=normalizedIeee(ieeeAddr),selected=p.targetIeee();
        const modelId=p.modelId(),transport=p.transport(),now=Date.now();
        if(!p.isLive()||!ieee||ieee!==selected||!modelId||!transport||
            !Number.isInteger(networkAddress)||networkAddress<1||networkAddress>0xfff7||
            !p.acceptsSource(networkAddress))fail('target changed while awaiting transport; no frame sent');
        if(!Number.isSafeInteger(deadline)||deadline<=now)
            fail(expiredMessage||'authorization expired while awaiting transport; no frame sent');
        if(typeof scope!=='string'||!scope||typeof task!=='function'||(requestId!==null&&(typeof requestId!=='string'||!/^[a-f0-9]{32}$/.test(requestId))))fail('invalid transaction lease');
        if(this.#leases.size>=MAX_LEASES||
            [...this.#leases].some(other=>other.exclusive||exclusive))fail('another transaction is in progress');
        const lease=Object.freeze({ieeeAddr:ieee,networkAddress,modelId,transport,deadline,
            scope,exclusive,generation:this.#generation,createdAt:now,expiredMessage,requestId});
        this.#leases.add(lease);
        try{
            return await transport.execute(async()=>{
                this.#checkDispatch(lease);
                return task(lease);
            });
        }finally{this.#leases.delete(lease);}
    }

    #prune(now){
        for(const [key,row] of this.#receipts)
            if(now<row.at||now-row.at>=RECEIPT_TTL_MS)this.#receipts.delete(key);
    }

    async submit(lease,{sourceEndpoint,transactionId,operation},send){
        this.#checkDispatch(lease);
        if(![0,1].includes(sourceEndpoint)||!Number.isSafeInteger(transactionId)||transactionId<0||
            typeof operation!=='string'||!operation||typeof send!=='function')fail('invalid transport correlation');
        const now=Date.now(),key=sourceEndpoint+':'+transactionId;
        this.#prune(now);
        if(this.#receipts.has(key)||this.#receipts.size>=MAX_RECEIPTS)
            fail('transport correlation occupied or full; no frame sent');
        // Register before submission: delivery can precede local acceptance.
        const row={at:now,generation:lease.generation,ieeeAddr:lease.ieeeAddr,
            networkAddress:lease.networkAddress,modelId:lease.modelId,transport:lease.transport,
            sourceEndpoint,transactionId,operation,requestId:lease.requestId,local:'pending',delivery:null};
        this.#receipts.set(key,row);
        try{
            const receipt=await send();
            row.local=receipt?.accepted===true?'accepted':'rejected';
            if(!this.#current(lease))
                fail('target changed after local transport submission; outcome uncertain, do not retry');
            return receipt;
        }catch(error){
            if(row.local==='pending')row.local='uncertain';
            throw error;
        }
    }

    acceptConfirmation({sourceEndpoint,transactionId,outcome}={}){
        const p=this.#ports,ieee=p.targetIeee(),now=Date.now();
        this.#prune(now);
        const row=this.#receipts.get(sourceEndpoint+':'+transactionId);
        if(!row||row.delivery!==null||row.local==='rejected'||
            !['confirmed','expired','failed'].includes(outcome)||!p.isLive()||
            row.generation!==this.#generation||row.ieeeAddr!==ieee||row.modelId!==p.modelId()||
            row.transport!==p.transport()||!p.acceptsSource(row.networkAddress)||
            row.generation!==this.#generation)return false;
        row.delivery=outcome;
        return true;
    }

    // Non-secret evidence only; no frame bytes, payload, PIN or adapter.
    snapshot(){
        this.#prune(Date.now());
        return [...this.#receipts.values()].filter(row=>row.generation===this.#generation)
            .map(({transport,generation,...row})=>({...row}));
    }
}
