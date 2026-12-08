import {ZStackTransport} from './zstack.mjs';
import {EmberTransport} from './ember.mjs';
import {fail} from './common.mjs';
import {modelProfile} from './models.mjs';
import {protocolForProfile} from './codec.mjs';

/** Common protocol boundary. Drivers deal only with coordinator framing,
 * queues, endpoints, ACK policy and delivery receipts. Model-specific
 * encoding happens in the protocol layer, never inside a driver.
 */
function protocolRx(callbacks,frame){
    const protocol=protocolForProfile(modelProfile(callbacks.modelForSource(frame.sourceNwk)));
    if(!protocol?.acceptsInbound(frame))return;
    const zdo=Number.isInteger(frame.responseSequence);
    const data=frame.aps;
    const metadata={...frame.metadata};
    if(zdo)metadata[protocol.wire==='plaintext'?'zdo_plaintext_bytes':'zdo_ciphertext_bytes']=data.length-1;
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
        async sendFrame({destination,sourceEndpoint,transactionId,data,requestAck=false,frameKind}){
            if(!callbacks.isLive()||!callbacks.acceptsSource(destination))fail('inactive transport target');
            const protocol=protocolForProfile(modelProfile(callbacks.modelForSource(destination)));
            if(!protocol)fail('unsupported target application protocol');
            protocol.validateOutbound({sourceEndpoint,requestAck,data,frameKind});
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
