// Stable codec interface for the application and existing test consumers.
// Only the selected model's wire family may decode incoming data. Generic
// administrative writers remain CBC-only until the unified contract lands.
import {normalizedIeee} from './common.mjs';
import {modelProfile} from './models.mjs';
import {cbcCodec,decodeCbcInbound} from './codec-cbc.mjs';
import {decodeMfr7000} from './codec-lc0001.mjs';

function decodeInboundDiagnostic({ieeeAddr,modelId,data}){
    if(typeof ieeeAddr!=='string'||!normalizedIeee(ieeeAddr))return {decoded:null,reason:'wrong_ieee'};
    const profile=modelProfile(modelId);
    if(!profile)return {decoded:null,reason:'wrong_model'};
    return profile.wire==='plaintext'?decodeMfr7000(data):decodeCbcInbound({ieeeAddr,modelId,data});
}
function decodeInbound(args){return decodeInboundDiagnostic(args).decoded;}
const codec={decodeInbound,decodeInboundDiagnostic,...cbcCodec};
export {codec};
export {asId,createUserClear,policyBody} from './codec-cbc.mjs';
export {validatedClockZone,hostClockZone,zoneClock} from './wire.mjs';
export {MFR7000_DYNAMIC_SECONDS, encodeMfr7000DynamicTrial, validMfr7000TemporaryProfile, encodeMfr7000TemporaryTrial, encodeMfr7000CredentialTrial, encodeMfr7000Volume, encodeMfr7000RemoteTrial, encodeMfr7000ClockTrial, encodeMfr7000AuthorizationTrial, encodeMfr7000AuthorizedControl, MFR7000_AUTH_TRIAL_SECONDS} from './codec-lc0001.mjs';
