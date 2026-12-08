// LC0001 operation-to-wire bridge. Encodes once, independently of the coordinator.
// All calls still pass through the common model/target/shape gate and existing
// transaction coordinator. Never expose this helper as an MQTT command.
import {fail} from './common.mjs';
import {encodeMfr7000DynamicTrial, MFR7000_DYNAMIC_SECONDS, encodeMfr7000TemporaryTrial, encodeMfr7000CredentialTrial, encodeMfr7000Volume, encodeMfr7000RemoteTrial, encodeMfr7000ClockTrial, encodeMfr7000AuthorizationTrial, encodeMfr7000ManagedAuthorization, encodeMfr7000AuthorizedControl} from './codec-lc0001.mjs';

export async function sendMfr7000Volume(transport,{destination,transactionId,ieeeAddr,volume,mode}) {
        const data=encodeMfr7000Volume({ieeeAddr,volume,mode});
        return transport.sendFrame({destination,sourceEndpoint:0,transactionId,data,requestAck:true,frameKind:true});
    }

export async function sendMfr7000RemoteTrial(transport,{destination,transactionId,ieeeAddr,value}) {
        const data=encodeMfr7000RemoteTrial({ieeeAddr,value});
        return transport.sendFrame({destination,sourceEndpoint:0,transactionId,data,requestAck:true,frameKind:'remote'});
    }

export async function sendMfr7000ClockTrial(transport,{destination,transactionId,ieeeAddr,timeZone}) {
        const data=encodeMfr7000ClockTrial({ieeeAddr,timeZone});
        return transport.sendFrame({destination,sourceEndpoint:0,transactionId,data,requestAck:true,frameKind:'clock'});
    }

export async function sendMfr7000AuthorizationTrial(transport,{destination,transactionId,ieeeAddr,record,value}) {
        const now=Math.floor(Date.now()/1000);
        if(!record||record.start>now||record.end<=now)fail('authorization trial record unavailable or expired');
        const register=value===null;
        const managed=record.version===2;
        const data=register ? (managed?encodeMfr7000ManagedAuthorization({ieeeAddr,...record}):
            encodeMfr7000AuthorizationTrial({ieeeAddr,...record})) :
            encodeMfr7000AuthorizedControl({ieeeAddr,code:record.code,value});
        return transport.sendFrame({destination,sourceEndpoint:0,transactionId,data,requestAck:true,
            frameKind:register?(managed?'auth_managed_register':'auth_register'):'auth_control'});
    }

export async function sendMfr7000CredentialTrial(transport,{destination,transactionId,ieeeAddr,action,kind,group,slot}) {
        const data=encodeMfr7000CredentialTrial({ieeeAddr,action,kind,group,slot});
        return transport.sendFrame({destination,sourceEndpoint:0,transactionId,data,requestAck:true,frameKind:'credential'});
    }

export async function sendMfr7000TemporaryTrial(transport,{destination,transactionId,ieeeAddr,action,profile,group}) {
        const data=encodeMfr7000TemporaryTrial({ieeeAddr,action,profile,group});
        return transport.sendFrame({destination,sourceEndpoint:0,transactionId,data,requestAck:true,frameKind:'temporary'});
    }

export async function sendMfr7000DynamicTrial(transport,{destination,transactionId,ieeeAddr,record}) {
        const now=Math.floor(Date.now()/1000);
        if(!record||record.start>now||record.end<=now||record.end-now>MFR7000_DYNAMIC_SECONDS)
            fail('dynamic PIN trial record outside its validity');
        const data=encodeMfr7000DynamicTrial({ieeeAddr,...record});
        return transport.sendFrame({destination,sourceEndpoint:0,transactionId,data,requestAck:true,frameKind:'dynamic'});
    }

