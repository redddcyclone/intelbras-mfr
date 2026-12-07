// Shared framing primitives. Wire sequence is deliberately shared across
// families, preserving the existing 8-bit CBC and 7-bit plaintext behaviour.
import {randomBytes} from 'node:crypto';
import {fail} from './common.mjs';
let seq=randomBytes(1)[0];
function nextSequence(mask){return seq=(seq+1)&mask;}
function frame(type, aux, body) {
    if (!Buffer.isBuffer(body) || body.length > 128) throw new TypeError('body');
    const b = Buffer.alloc(7 + body.length);
    b[0] = 4;
    b.writeUInt16BE(body.length + 4, 1);
    b[3] = type; b[4] = aux;
    b.writeUInt16BE(body.length, 5);
    body.copy(b, 7);
    return b;
}
function validatedClockZone(zone) {
    if (typeof zone !== 'string' || zone.length > 64 ||
        !/^[A-Za-z0-9_+./-]+$/.test(zone)) fail('invalid IANA timezone');
    try { new Intl.DateTimeFormat('en-US',{timeZone:zone}).format(new Date()); }
    catch { fail('unknown IANA timezone'); }
    return zone;
}
function hostClockZone() {
    return validatedClockZone(Intl.DateTimeFormat().resolvedOptions().timeZone || 'Etc/UTC');
}
function zoneClock(nowMs=Date.now(),timeZone=hostClockZone()) {
    timeZone=validatedClockZone(timeZone);
    const d=new Date(nowMs);
    if (!Number.isFinite(nowMs) || d.getUTCFullYear()<2020 || d.getUTCFullYear()>2100)
        fail('server clock outside safe range; check NTP before RTC sync');
    const parts=Object.fromEntries(new Intl.DateTimeFormat('en-GB', {
        timeZone, year:'numeric', month:'2-digit', day:'2-digit',
        hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'
    }).formatToParts(d).filter(p=>p.type!=='literal').map(p=>[p.type,Number(p.value)]));
    const adjusted=Math.floor(nowMs/1000);
    const local=Math.floor(Date.UTC(parts.year,parts.month-1,parts.day,parts.hour,parts.minute,parts.second)/1000);
    const offset=local-adjusted;
    if (Math.abs(offset)>14*3600 || adjusted<0 || local<0 || adjusted>0xffffffff || local>0xffffffff)
        fail('invalid clock or timezone offset');
    return {adjusted,local,offset,timeZone};
}
function clockSyncClear(c) {
    const b=Buffer.alloc(11);
    b[0]=0x24; b.writeUInt16BE(8,1);
    b.writeUInt32BE(c.adjusted,3);b.writeUInt32BE(c.local,7);
    return b;
}

export {nextSequence,frame,validatedClockZone,hostClockZone,zoneClock,clockSyncClear};
