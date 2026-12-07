// Non-secret LC0001 temporal profile validation.
export function validTemporalProfile(kind,p){
    if(!p||typeof p!=='object'||Array.isArray(p)||Object.keys(p).sort().join(',')!=='category,days,end,from,reference,start,to'||
        !Number.isInteger(p.start)||!Number.isInteger(p.end)||p.start<1577836800||p.end>4102444800)return false;
    const duration=p.end-p.start;
    if(kind==='dynamic')return duration===300&&[p.category,p.reference,p.days,p.from,p.to].every(v=>v===null);
    if(kind!=='temporary'||![0,32].includes(p.category)||!Number.isInteger(p.reference)||p.reference<1||p.reference>255||
        ![p.days,p.from,p.to].every(Number.isInteger))return false;
    return p.category===0?duration===86400&&p.days===0&&p.from===0&&p.to===0:
        duration>=600&&duration<=86400&&p.days>=1&&p.days<=127&&p.from>=0&&p.from<p.to&&p.to<=1439;
}
export function temporalKey(kind,p){return kind==='dynamic'?'dynamic':kind+':'+p.category+':'+p.reference;}
export function sameProfile(a,b){return ['category','reference','start','end','days','from','to'].every(k=>a[k]===b[k]);}
export function validTemporalSlot(kind,slot){return kind==='dynamic'?slot===null:Number.isInteger(slot)&&slot>=1&&slot<=998;}
