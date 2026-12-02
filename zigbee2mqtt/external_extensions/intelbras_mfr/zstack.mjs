import {CLUSTER, MAX_PAYLOAD, fail} from './common.mjs';
const AF = 4;
const ZDO = 5;
const ZNP_SOF = 0xFE;
const ZNP_ZDO_AREQ = 0x45; // AREQ (0x40) | subsystem ZDO (0x05)
const ZNP_MSG_CB_INCOMING = 0xFF;
const AF_ACK_REQUEST = 0x10; // ZNP option bit, not an APS ACK frame.

class ZStackTransport {
    constructor(adapter, logger, {isLive, acceptsSource, onRx, onConfirm}) {
        if (adapter?.constructor?.name !== 'ZStackAdapter' || !adapter.znp || !adapter.queue ||
            typeof adapter.nextTransactionID !== 'function' || typeof adapter.checkInterpanLock !== 'function' ||
            typeof adapter.znp.request !== 'function' || typeof adapter.znp.transport?.on !== 'function') {
            fail('requires ZStackAdapter with Znp.transport, queue and nextTransactionID (herdsman 11.2.0)');
        }
        this.adapter = adapter;
        this.name = 'ZStack';
        this.logger = logger;
        this.isLive = isLive;
        this.acceptsSource = acceptsSource;
        this.onRx = onRx;
        this.onConfirm = onConfirm;
        this.znpListener = obj => this.onZnp(obj);
        this.rawDataListener = bytes => this.onZnpTransportData(bytes);
        this.znpRxBuffer = Buffer.alloc(0);
        this.zdoRegistered = false;
        // Bounded, non-secret observational metadata; never used to deliver confirmations.
        this.diagnosticRequests = new Map();
    }

    diagnosticConfirm(origin, endpoint, transactionId, status) {
        if (![endpoint,transactionId,status].every(n=>Number.isInteger(n)&&n>=0&&n<=255)) return;
        const request=this.diagnosticRequests.get(transactionId);
        if (!request || Date.now()-request.at>30000) return;
        this.logger.debug?.(`[MFR1001-DIAG] AF confirm origin=${origin} txId=${transactionId} endpoint=${endpoint} expectedEndpoint=${request.endpoint} status=${status} ageMs=${Date.now()-request.at} (ID match only)`);
    }

    async start() {
        // The existing ZpiObject parser discards ZDO msgdata on EP0 because it
        // mistakenly treats `macdstaddr` (commonly zero) as a preceding length.
        // Listen to the SAME Znp transport, READ ONLY; do not attach a second
        // serial connection, patch definitions, or interfere with ZNP callbacks.
        this.adapter.znp.transport.on('data', this.rawDataListener);
        this.adapter.znp.on('received', this.znpListener);
        try {
            const registration = await this.adapter.znp.request(ZDO, 'msgCbRegister', {clusterid: CLUSTER});
            this.zdoRegistered = registration?.payload?.status === 0;
            this.logger.debug?.(`[MFR] ZDO msgCbRegister cluster=0x0FA0 status=${registration?.payload?.status ?? 'unknown'}`);
        } catch (error) {
            this.logger.warn?.(`[MFR] ZDO msgCbRegister unavailable: ${error.message}`);
        }
    }

    async stop() {
        if (this.adapter?.znp) {
            this.adapter.znp.removeListener('received', this.znpListener);
            this.adapter.znp.transport?.removeListener?.('data', this.rawDataListener);
            if (this.zdoRegistered) {
                try { await this.adapter.znp.request(ZDO, 'msgCbRemove', {clusterid: CLUSTER}); }
                catch (e) { this.logger.warn?.(`[MFR] ZDO msgCbRemove failed: ${e.message}`); }
            }
        }
        this.zdoRegistered = false;
        this.diagnosticRequests.clear();
        this.znpRxBuffer = Buffer.alloc(0);
    }

    execute(task) { return this.adapter.queue.execute(task); }
    checkReady() { this.adapter.checkInterpanLock(); }
    nextTransactionId() { return this.adapter.nextTransactionID(); }

    async sendFrame({destination, sourceEndpoint, transactionId, data, requestAck = false, diagnostic = false}) {
        // Clear stale attribution on reuse even if this request is not diagnostic.
        this.diagnosticRequests.delete(transactionId);
        if (diagnostic) {
            const now=Date.now();
            for (const [id,r] of this.diagnosticRequests) if (now-r.at>30000) this.diagnosticRequests.delete(id);
            if (this.diagnosticRequests.size>=256) this.diagnosticRequests.delete(this.diagnosticRequests.keys().next().value);
            this.diagnosticRequests.set(transactionId,{endpoint:sourceEndpoint,at:now});
            this.logger.debug?.(`[MFR1001-DIAG] AF request txId=${transactionId} endpoint=${sourceEndpoint} ack=${requestAck} apsBytes=${data.length}`);
        }
        const response = await this.adapter.znp.request(AF, 'dataRequest', {
            dstaddr:destination, destendpoint:0, srcendpoint:sourceEndpoint,
            clusterid:CLUSTER, transid:transactionId, options:requestAck ? AF_ACK_REQUEST : 0,
            radius:30, len:data.length, data,
        });
        const status = response?.payload?.status;
        if (diagnostic) this.logger.debug?.(`[MFR1001-DIAG] AF SRSP txId=${transactionId} status=${Number.isInteger(status)?status:'unknown'}`);
        // Preserve the published receipt identifier for existing consumers.
        return {accepted:status === 0, evidence:status === 0 ? 'znp_srsp_0' : null,
            detail:`SRSP status=${status ?? 'unknown'}`};
    }

    onZnp(obj) {
        if (!this.isLive() || !obj) return;
        const p = obj.payload || {};
        if (obj.subsystem === AF && obj.command?.name === 'dataConfirm') {
            this.diagnosticConfirm('parsed',p.endpoint,p.transid,p.status);
            this.onConfirm({sourceEndpoint:p.endpoint, transactionId:p.transid,
                outcome:p.status === 0 ? 'confirmed' : p.status === 0xf0 ? 'expired' : 'failed',
                detail:`AF_DATA_CONFIRM status=${p.status}`});
            return;
        }
        if (obj.subsystem !== AF || !['incomingMsg', 'incomingMsgExt'].includes(obj.command?.name) ||
            p.clusterid !== CLUSTER || p.srcendpoint !== 0) return;
        const sourceNwk = typeof p.srcaddr === 'number' ? p.srcaddr : null;
        if (!this.acceptsSource(sourceNwk)) return;
        const data = Buffer.isBuffer(p.data) ? p.data : Buffer.alloc(0);
        this.onRx({source:'AF_INCOMING_MSG', sourceNwk, aps:data});
    }

    /** Read-only ZNP UART parser; validates frame boundaries, checksum and source.
     * Bypasses truncated EP0 message data without patching the adapter.
     */
    onZnpTransportData(bytes) {
        if (!this.isLive() || !(bytes instanceof Uint8Array) || bytes.length === 0) return;
        this.znpRxBuffer = Buffer.concat([this.znpRxBuffer, Buffer.from(bytes)]);
        if (this.znpRxBuffer.length > 8192) this.znpRxBuffer = this.znpRxBuffer.subarray(-2048);
        while (this.znpRxBuffer.length >= 5) {
            const sof = this.znpRxBuffer.indexOf(ZNP_SOF);
            if (sof === -1) { this.znpRxBuffer = Buffer.alloc(0); return; }
            if (sof > 0) this.znpRxBuffer = this.znpRxBuffer.subarray(sof);
            if (this.znpRxBuffer.length < 5) return;
            const len = this.znpRxBuffer[1];
            const end = len + 5;
            if (this.znpRxBuffer.length < end) return;
            const b = this.znpRxBuffer.subarray(0, end);
            let xor = 0;
            for (let i = 1; i < end; i++) xor ^= b[i];
            if (xor !== 0) { this.znpRxBuffer = this.znpRxBuffer.subarray(1); continue; }
            // AF_DATA_CONFIRM AREQ 0x44/0x80: status, endpoint, transaction ID.
            // Inspect only; normal parsed callback remains the sole delivery path.
            if (b[2] === 0x44 && b[3] === 0x80 && len === 3)
                this.diagnosticConfirm('uart',b[5],b[6],b[4]);
            if (b[2] === ZNP_ZDO_AREQ && b[3] === ZNP_MSG_CB_INCOMING && len >= 9) {
                this.onZdoMsgCbIncomingRaw(b.subarray(4, 4 + len));
            }
            this.znpRxBuffer = this.znpRxBuffer.subarray(end);
        }
    }

    onZdoMsgCbIncomingRaw(payload) {
        if (payload.length < 9 || payload.readUInt16LE(3) !== CLUSTER) return;
        const sourceNwk = payload.readUInt16LE(0);
        if (!this.acceptsSource(sourceNwk)) return;
        // The adapter delivers the sequence separately from the message data.
        const ciphertext = payload.subarray(9);
        if (ciphertext.length < 16 || ciphertext.length > MAX_PAYLOAD - 1 ||
            ciphertext.length % 16 !== 0) return;
        const aps = Buffer.concat([Buffer.from([payload[6]]), ciphertext]);
        this.onRx({source:'ZDO_MSG_CB_INCOMING_RAW', sourceNwk, aps, responseSequence:payload[6], metadata:{
            zdo_sequence: payload[6],
            zdo_security_use: payload[5],
            zdo_ciphertext_bytes: ciphertext.length,
        }});
    }

}

export {ZStackTransport};
