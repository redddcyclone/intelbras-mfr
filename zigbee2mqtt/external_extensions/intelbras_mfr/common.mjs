const IEEE_RE = /^0x[0-9a-f]{16}$/i;
import {MODEL_PROFILES} from './models.mjs';
const MFR_MODELS = new Set(MODEL_PROFILES.map(profile=>profile.id));
function deviceModelId(dev) { return dev?.modelID ?? dev?.modelId; }
const MFR_MANUFACTURER = 'REXENSE';
function normalizedIeee(v) {
    return typeof v === 'string' && IEEE_RE.test(v) ? v.toLowerCase() : null;
}
function isMfrDevice(dev) {
    return normalizedIeee(dev?.ieeeAddr) !== null &&
        MFR_MODELS.has(deviceModelId(dev)) &&
        (dev.manufacturerName ?? dev.manufName) === MFR_MANUFACTURER;
}

const CLUSTER = 0x0FA0;
const MAX_PAYLOAD = 128;
const TEMPORARY_TX_LIMIT = 64;
const fail = (why) => { throw new Error(`MFR EP0: ${why}`); };

function userId(n) {
    if (!Number.isInteger(n) || n < 1 || n > 65535) fail('invalid user ID 1..65535');
    return n;
}
function hexByte(n) { return `0x${n.toString(16).padStart(2, '0')}`; }

export {MFR_MODELS, deviceModelId, normalizedIeee, isMfrDevice, CLUSTER, MAX_PAYLOAD, fail, userId, hexByte, TEMPORARY_TX_LIMIT};
