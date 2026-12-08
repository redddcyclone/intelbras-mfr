// Stable codec interface for the application and existing test consumers.
// Application protocol selection is explicit; plaintext/CBC only describe
// the wire representation, never the command grammar or device capabilities.
import {normalizedIeee,fail,MAX_PAYLOAD} from './common.mjs';
import {modelProfile} from './models.mjs';
import {cbcCodec,decodeCbcInbound} from './codec-cbc.mjs';
import {decodeMfr7000,validateMfr7000Outbound} from './codec-lc0001.mjs';

const cbcShape=data=>Buffer.isBuffer(data)&&data.length>=17&&
    data.length<=MAX_PAYLOAD&&(data.length-1)%16===0;
const defaultResponse=data=>Buffer.isBuffer(data)&&data.length===5&&
    data[0]===0x18&&data[2]===0x0b&&data[3]===0&&data[4]===0;

// The catalogue's operations field explicitly binds a tested application
// family. Another plaintext model does not automatically inherit LC0001.
const protocols=new Map([
    ['mfr3000v',Object.freeze({
        wire:'cbc',
        decode:decodeCbcInbound,
        acceptsInbound:({aps})=>cbcShape(aps),
        validateOutbound({sourceEndpoint,requestAck,data,frameKind}){
            if(frameKind!==undefined||!((sourceEndpoint===0&&!requestAck&&cbcShape(data))||
                (sourceEndpoint===1&&requestAck&&defaultResponse(data))))
                fail('invalid CBC application frame');
        }
    })],
    ['lc0001',Object.freeze({
        wire:'plaintext',
        decode:({data})=>decodeMfr7000(data),
        acceptsInbound:({aps,responseSequence})=>Number.isInteger(responseSequence)&&
            Buffer.isBuffer(aps)&&aps.length>=4&&aps.length<=MAX_PAYLOAD,
        validateOutbound({sourceEndpoint,requestAck,data,frameKind}){
            if(frameKind===undefined)fail('MFR 7000 generic transport is receive-only');
            if(sourceEndpoint!==0||requestAck!==true||!validateMfr7000Outbound(frameKind,data))
                fail('invalid LC0001 application frame');
        }
    })]
]);

export function protocolForProfile(profile){
    const protocol=protocols.get(profile?.operations);
    return protocol&&protocol.wire===profile.wire?protocol:null;
}


function decodeInboundDiagnostic({ieeeAddr,modelId,data}){
    if(typeof ieeeAddr!=='string'||!normalizedIeee(ieeeAddr))return {decoded:null,reason:'wrong_ieee'};
    const profile=modelProfile(modelId);
    if(!profile)return {decoded:null,reason:'wrong_model'};
    const protocol=protocolForProfile(profile);
    if(!protocol)return {decoded:null,reason:'unsupported_protocol'};
    return protocol.decode({ieeeAddr,modelId,data});
}
function decodeInbound(args){return decodeInboundDiagnostic(args).decoded;}
const codec={decodeInbound,decodeInboundDiagnostic,...cbcCodec};
export {codec};
export {asId,createUserClear,policyBody} from './codec-cbc.mjs';
export {validatedClockZone,hostClockZone,zoneClock} from './wire.mjs';
export {MFR7000_DYNAMIC_SECONDS, encodeMfr7000DynamicTrial, validMfr7000TemporaryProfile, encodeMfr7000TemporaryTrial, encodeMfr7000CredentialTrial, encodeMfr7000Volume, encodeMfr7000RemoteTrial, encodeMfr7000ClockTrial, encodeMfr7000AuthorizationTrial, encodeMfr7000AuthorizedControl, MFR7000_AUTH_TRIAL_SECONDS} from './codec-lc0001.mjs';
