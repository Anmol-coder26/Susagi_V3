const crypto = require('crypto');

const DEV_PROVIDER_LABEL = 'DEV_ONLY_AUDIO_RELAY_NOT_PRODUCTION_AGORA';
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_WS_PAYLOAD_BYTES = 1024 * 1024;
const MAX_ROOM_PEERS = 2;

function encodeWsFrame(opcode, payloadBuf) {
    const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf || '');
    const len = payload.length;
    let header;
    if (len < 126) {
        header = Buffer.alloc(2);
        header[0] = 0x80 | (opcode & 0x0f);
        header[1] = len;
    } else if (len <= 0xffff) {
        header = Buffer.alloc(4);
        header[0] = 0x80 | (opcode & 0x0f);
        header[1] = 126;
        header.writeUInt16BE(len, 2);
    } else {
        header = Buffer.alloc(10);
        header[0] = 0x80 | (opcode & 0x0f);
        header[1] = 127;
        header.writeBigUInt64BE(BigInt(len), 2);
    }
    return Buffer.concat([header, payload]);
}

function tryDecodeWsFrame(buf) {
    if (buf.length < 2) return null;
    const b0 = buf[0];
    const b1 = buf[1];
    const fin = (b0 & 0x80) !== 0;
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let payloadLen = b1 & 0x7f;
    let offset = 2;
    if (payloadLen === 126) {
        if (buf.length < 4) return null;
        payloadLen = buf.readUInt16BE(2);
        offset = 4;
    } else if (payloadLen === 127) {
        if (buf.length < 10) return null;
        const bigLen = buf.readBigUInt64BE(2);
        if (bigLen > BigInt(MAX_WS_PAYLOAD_BYTES)) {
            return { error: 'FRAME_TOO_LARGE' };
        }
        payloadLen = Number(bigLen);
        offset = 10;
    }
    if (payloadLen > MAX_WS_PAYLOAD_BYTES) {
        return { error: 'FRAME_TOO_LARGE' };
    }
    const maskLen = masked ? 4 : 0;
    const totalLen = offset + maskLen + payloadLen;
    if (buf.length < totalLen) return null;
    const maskKey = masked ? buf.subarray(offset, offset + 4) : null;
    const rawPayload = buf.subarray(offset + maskLen, totalLen);
    const payload = Buffer.from(rawPayload);
    if (masked && maskKey) {
        for (let i = 0; i < payload.length; i++) {
            payload[i] ^= maskKey[i % 4];
        }
    }
    return {
        fin,
        opcode,
        payload,
        consumed: totalLen,
    };
}

function createDevAudioRelay({ verifyAuthToken, verifyBearerToken, validateChannelName, isRelayAllowed }) {
    const devCalls = new Map(); // channelName -> { callerId, calleeId, status, createdAt, updatedAt, pausedBy }
    const wsRooms = new Map(); // channelName -> Set<peerObj>

    function cleanup() {
        for (const peers of wsRooms.values()) {
            for (const peer of peers) {
                try {
                    peer.socket.end(encodeWsFrame(0x8, Buffer.alloc(0)));
                    peer.socket.destroy();
                } catch (_err) {}
            }
        }
        wsRooms.clear();
        devCalls.clear();
    }

    function sendPeerJson(peer, obj) {
        if (!peer || peer.socket.destroyed) return;
        try {
            peer.socket.write(encodeWsFrame(0x1, Buffer.from(JSON.stringify(obj), 'utf8')));
        } catch (_err) {}
    }

    function mountRoutes(app) {
        const guardMiddleware = (req, res, next) => {
            if (!isRelayAllowed()) {
                return res.status(403).json({
                    error: 'DEV_RELAY_DISABLED_WHEN_PRODUCTION_AGORA_ACTIVE',
                    provider: DEV_PROVIDER_LABEL,
                });
            }
            next();
        };

        app.post('/dev/call/invite', guardMiddleware, verifyAuthToken, (req, res) => {
            const channelName = validateChannelName(req.body?.channelName);
            const calleeId = String(req.body?.calleeId || '').trim();
            if (!channelName || !calleeId) {
                return res.status(400).json({ error: 'INVALID_DEV_CALL_PARAMS', provider: DEV_PROVIDER_LABEL });
            }
            const now = Date.now();
            const record = {
                channelName,
                callerId: req.user.uid,
                calleeId,
                status: 'RINGING',
                paused: false,
                createdAt: now,
                updatedAt: now,
                provider: DEV_PROVIDER_LABEL,
            };
            devCalls.set(channelName, record);
            return res.status(201).json(record);
        });

        app.get('/dev/call/pending', guardMiddleware, verifyAuthToken, (req, res) => {
            const pending = [];
            for (const call of devCalls.values()) {
                const openLabMatch = call.calleeId === '*' && call.callerId !== req.user.uid;
                if ((call.calleeId === req.user.uid || openLabMatch) && call.status === 'RINGING') {
                    pending.push(call);
                }
            }
            return res.json({ calls: pending, provider: DEV_PROVIDER_LABEL });
        });

        app.get('/dev/call/status', guardMiddleware, verifyAuthToken, (req, res) => {
            const channelName = validateChannelName(req.query?.channel || req.query?.channelName || '');
            if (!channelName) {
                return res.status(400).json({ error: 'INVALID_CHANNEL', provider: DEV_PROVIDER_LABEL });
            }
            const call = devCalls.get(channelName);
            const room = wsRooms.get(channelName);
            return res.json({
                channelName,
                call: call || null,
                peerCount: room ? room.size : 0,
                provider: DEV_PROVIDER_LABEL,
            });
        });

        app.post('/dev/call/:action', guardMiddleware, verifyAuthToken, (req, res) => {
            const action = String(req.params.action || '').toLowerCase();
            const channelName = validateChannelName(req.body?.channelName);
            if (!channelName) {
                return res.status(400).json({ error: 'INVALID_CHANNEL', provider: DEV_PROVIDER_LABEL });
            }
            const call = devCalls.get(channelName) || {
                channelName,
                callerId: req.user.uid,
                calleeId: '',
                status: 'ACTIVE',
                paused: false,
                createdAt: Date.now(),
                updatedAt: Date.now(),
                provider: DEV_PROVIDER_LABEL,
            };
            if (action === 'accept') {
                call.status = 'ACTIVE';
                call.paused = false;
            } else if (action === 'decline') {
                call.status = 'DECLINED';
            } else if (action === 'pause') {
                call.status = 'PAUSED';
                call.paused = true;
            } else if (action === 'resume') {
                call.status = 'ACTIVE';
                call.paused = false;
            } else if (action === 'end') {
                call.status = 'ENDED';
            } else {
                return res.status(404).json({ error: 'UNKNOWN_DEV_CALL_ACTION', provider: DEV_PROVIDER_LABEL });
            }
            call.updatedAt = Date.now();
            call.lastActionBy = req.user.uid;
            devCalls.set(channelName, call);

            const roomPeers = wsRooms.get(channelName);
            if (roomPeers) {
                for (const peer of roomPeers) {
                    sendPeerJson(peer, {
                        type: `CALL_${action.toUpperCase()}`,
                        channelName,
                        actorId: req.user.uid,
                        status: call.status,
                        paused: call.paused,
                        timestampMs: call.updatedAt,
                        provider: DEV_PROVIDER_LABEL,
                    });
                }
            }
            return res.json({
                accepted: true,
                action: action.toUpperCase(),
                channelName,
                status: call.status,
                paused: call.paused,
                timestampMs: call.updatedAt,
                provider: DEV_PROVIDER_LABEL,
            });
        });
    }

    function handleUpgrade(req, socket, head) {
        let parsedUrl;
        try {
            parsedUrl = new URL(req.url || '/', 'http://localhost');
        } catch (_err) {
            socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
            socket.destroy();
            return true;
        }
        if (parsedUrl.pathname !== '/ws/dev-call-audio') {
            return false;
        }
        if (!isRelayAllowed()) {
            socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
            socket.destroy();
            return true;
        }

        const authHeader = String(req.headers.authorization || '');
        const bearerFromHdr = authHeader.startsWith('Bearer ') ? authHeader.slice('Bearer '.length).trim() : '';
        const bearer = bearerFromHdr || String(parsedUrl.searchParams.get('token') || '').trim();
        const authUser = verifyBearerToken(bearer, req);
        if (!authUser || !authUser.uid) {
            socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
            socket.destroy();
            return true;
        }

        const channelName = validateChannelName(parsedUrl.searchParams.get('channel') || '');
        if (!channelName) {
            socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
            socket.destroy();
            return true;
        }

        const room = wsRooms.get(channelName) || new Set();
        if (room.size >= MAX_ROOM_PEERS) {
            socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
            socket.destroy();
            return true;
        }

        const wsKey = String(req.headers['sec-websocket-key'] || '').trim();
        if (!wsKey) {
            socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
            socket.destroy();
            return true;
        }
        const acceptKey = crypto.createHash('sha1').update(`${wsKey}${WS_GUID}`).digest('base64');
        socket.write(
            'HTTP/1.1 101 Switching Protocols\r\n' +
            'Upgrade: websocket\r\n' +
            'Connection: Upgrade\r\n' +
            `Sec-WebSocket-Accept: ${acceptKey}\r\n\r\n`
        );

        const peer = {
            uid: authUser.uid,
            channelName,
            socket,
            connectedAt: Date.now(),
        };
        room.add(peer);
        wsRooms.set(channelName, room);

        sendPeerJson(peer, {
            type: 'RELAY_JOINED',
            channelName,
            participantId: peer.uid,
            peerCount: room.size,
            provider: DEV_PROVIDER_LABEL,
        });
        for (const other of room) {
            if (other !== peer) {
                sendPeerJson(other, {
                    type: 'PEER_JOINED',
                    channelName,
                    participantId: peer.uid,
                    peerCount: room.size,
                    provider: DEV_PROVIDER_LABEL,
                });
                sendPeerJson(peer, {
                    type: 'PEER_PRESENT',
                    channelName,
                    participantId: other.uid,
                    peerCount: room.size,
                    provider: DEV_PROVIDER_LABEL,
                });
            }
        }

        let rxBuffer = head && head.length > 0 ? Buffer.from(head) : Buffer.alloc(0);

        const removePeer = () => {
            if (room.delete(peer)) {
                for (const other of room) {
                    sendPeerJson(other, {
                        type: 'PEER_LEFT',
                        channelName,
                        participantId: peer.uid,
                        peerCount: room.size,
                        provider: DEV_PROVIDER_LABEL,
                    });
                }
                if (room.size === 0) wsRooms.delete(channelName);
            }
        };

        const processFrames = () => {
            while (rxBuffer.length >= 2) {
                const frame = tryDecodeWsFrame(rxBuffer);
                if (!frame) break;
                if (frame.error) {
                    removePeer();
                    socket.destroy();
                    return;
                }
                rxBuffer = rxBuffer.subarray(frame.consumed);
                if (frame.opcode === 0x8) {
                    // Close frame
                    try { socket.write(encodeWsFrame(0x8, Buffer.alloc(0))); } catch (_e) {}
                    removePeer();
                    socket.end();
                    return;
                } else if (frame.opcode === 0x9) {
                    // Ping -> Pong
                    try { socket.write(encodeWsFrame(0xA, frame.payload)); } catch (_e) {}
                } else if (frame.opcode === 0x2) {
                    // Binary 16kHz PCM audio -> forward bidirectionally to other peer(s)
                    const activeCall = devCalls.get(channelName);
                    if (activeCall && activeCall.paused) continue;
                    const outFrame = encodeWsFrame(0x2, frame.payload);
                    for (const other of room) {
                        if (other !== peer && !other.socket.destroyed) {
                            try { other.socket.write(outFrame); } catch (_e) {}
                        }
                    }
                } else if (frame.opcode === 0x1) {
                    // JSON control message -> echo control to peer room
                    const text = frame.payload.toString('utf8');
                    try {
                        const msg = JSON.parse(text);
                        msg.from = peer.uid;
                        msg.provider = DEV_PROVIDER_LABEL;
                        if (msg.type === 'PAUSE_CALL') {
                            const call = devCalls.get(channelName) || { channelName, status: 'PAUSED' };
                            call.status = 'PAUSED';
                            call.paused = true;
                            devCalls.set(channelName, call);
                        } else if (msg.type === 'RESUME_CALL') {
                            const call = devCalls.get(channelName) || { channelName, status: 'ACTIVE' };
                            call.status = 'ACTIVE';
                            call.paused = false;
                            devCalls.set(channelName, call);
                        }
                        for (const other of room) {
                            if (other !== peer) sendPeerJson(other, msg);
                        }
                    } catch (_e) {}
                }
            }
        };

        socket.on('data', (chunk) => {
            rxBuffer = Buffer.concat([rxBuffer, chunk]);
            processFrames();
        });
        socket.on('error', removePeer);
        socket.on('close', removePeer);
        processFrames();
        return true;
    }

    return {
        DEV_PROVIDER_LABEL,
        mountRoutes,
        handleUpgrade,
        cleanup,
    };
}

module.exports = {
    createDevAudioRelay,
    DEV_PROVIDER_LABEL,
};
