// Shared model catalogue. Both distribution packages contain the same data;
// package.py rejects drift. Recognition, capability evidence and HA admission
// are independent. No unknown model inherits a validated capability profile.
import {readFileSync} from 'node:fs';

function freeze(value){
    if(value&&typeof value==='object'){
        for(const child of Object.values(value))freeze(child);
        Object.freeze(value);
    }
    return value;
}
const catalog=JSON.parse(readFileSync(new URL('./model_catalog.json',import.meta.url),'utf8'));
if(catalog.schema_version!==1||!Array.isArray(catalog.models))throw Error('Unsupported Intelbras MFR model catalogue');
export const MODEL_PROFILES=freeze(catalog.models);
export const LEGACY_HA_MODEL_ID=catalog.legacy_ha_model_id;
export function modelProfile(id){return MODEL_PROFILES.find(profile=>profile.id===id)??null;}
export function modelCapabilities(id){return modelProfile(id)?.capabilities??null;}
export function supportsOperationV1(id,operation){return modelCapabilities(id)?.contract_v1.includes(operation)===true;}
