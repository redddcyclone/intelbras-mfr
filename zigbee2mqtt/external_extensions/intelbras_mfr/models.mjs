// Recognition is not a statement of full support. Keep wire family and
// physical validation independent of Home Assistant admission.
const profiles=Object.freeze([
    Object.freeze({id:'4UYLTLTE',name:'MFR 3000 V',wire:'cbc',operations:'mfr3000v',validation:'physically_validated'}),
    Object.freeze({id:'gfj5esbz',name:'MFR 1001',wire:'cbc',operations:'mfr3000v',validation:'unverified'}),
    Object.freeze({id:'w1ulysrx',name:'MFR 4000',wire:'cbc',operations:'mfr3000v',validation:'unverified'}),
    Object.freeze({id:'LC0001',name:'MFR 7000',wire:'plaintext',operations:'lc0001',validation:'experimental_physically_validated'}),
]);
export function modelProfile(id){return profiles.find(profile=>profile.id===id)??null;}
export const MODEL_PROFILES=profiles;
