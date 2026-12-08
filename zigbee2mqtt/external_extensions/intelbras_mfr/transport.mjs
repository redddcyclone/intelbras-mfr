import {ZStackTransport} from './zstack.mjs';
import {EmberTransport} from './ember.mjs';
import {fail,MAX_PAYLOAD} from './common.mjs';
import {modelProfile} from './models.mjs';
import {validateMfr7000Outbound} from './codec-lc0001.mjs';

const cbcShape=data=>Buffer.isBuffer(data)&&data.length>=17&&
    data.length<=MAX_PAYLOAD&&(data.length-1)%16===0;
const defaultResponse=data=>Buffer.isBuffer(data)&&data.length===5&&
    data[0]===0x18&&data[2]===0x0b&&data[3]===0&&data[4]===0;

/** Common protocol boundary. Drivers deal only with coordinator framing,
 * queues, endpoints, ACK policy and delivery receipts. Model-specific
 * encoding happens in the protocol layer, never inside a driver.
 */
function protocolRx(callbacks,frame){
    const wire=modelProfile(callbacks.modelForSource(frame.sourceNwk))?.wire;
    const zdo=Number.isInteger(frame.responseSequence);
    const data=frame.aps;
    if(wire==='plaintext'){
        if(!zdo||!Buffer.isBuffer(data)||data.length<4||data.length>MAX_PAYLOAD)return;
    }else if(wire==='cbc'){
        if(!cbcShape(data))return;
    }else return;
    const metadata={...frame.metadata};
    if(zdo)metadata[wire==='plaintext'?'zdo_plaintext_bytes':'zdo_ciphertext_bytes']=data.length-1;
    callbacks.onRx({...frame,metadata});
}

function protocolLink(backend,callbacks){
    return Object.freeze({
        name:backend.name,
        // Both current drivers provide raw EP0 RX/TX. This is a software
        // capability, not proof of firmware support or hardware validation.
        capabilities:Object.freeze({rawEp0:true,acknowledgedEp0:true}),
        start:()=>backend.start(),
        stop:()=>backend.stop(),
        execute:task=>backend.execute(task),
        checkReady:()=>backend.checkReady(),
        nextTransactionId:()=>backend.nextTransactionId(),
        async sendFrame({destination,sourceEndpoint,transactionId,data,requestAck=false,wireKind}){
            if(!callbacks.isLive()||!callbacks.acceptsSource(destination))fail('inactive transport target');
            const wire=modelProfile(callbacks.modelForSource(destination))?.wire;
            if(wire==='plaintext'){
                if(wireKind===undefined)fail('MFR 7000 generic transport is receive-only');
                if(sourceEndpoint!==0||requestAck!==true||!validateMfr7000Outbound(wireKind,data))
                    fail('invalid plaintext application frame');
            }else if(wire==='cbc'){
                if(wireKind!==undefined||!((sourceEndpoint===0&&!requestAck&&cbcShape(data))||
                    (sourceEndpoint===1&&requestAck&&defaultResponse(data))))
                    fail('invalid CBC application frame');
            }else fail('unsupported target wire protocol');
            return backend.sendFrame({destination,sourceEndpoint,transactionId,data,requestAck});
        }
    });
}

export function resolveTransport(zigbee,logger,callbacks){
    const controller=zigbee?.zhController,adapter=controller?.adapter;
    const backendCallbacks={isLive:callbacks.isLive,acceptsSource:callbacks.acceptsSource,
        onRx:frame=>protocolRx(callbacks,frame),onConfirm:callbacks.onConfirm};
    let backend;
    if(adapter?.constructor?.name==='ZStackAdapter')backend=new ZStackTransport(adapter,logger,backendCallbacks);
    else if(adapter?.constructor?.name==='EmberAdapter')backend=new EmberTransport(adapter,logger,backendCallbacks);
    else fail('unsupported coordinator transport; requires ZStackAdapter or experimental EmberAdapter');
    return {controller,transport:protocolLink(backend,callbacks)};
}
