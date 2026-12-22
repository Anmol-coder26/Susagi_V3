const fs = require('fs');
const http = require('http');
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const { RtcTokenBuilder, RtcRole } = require('agora-token');
const admin = require('firebase-admin');
const Ably = require('ably');
const { createTrustedAlertsController, DeliveryStatus, ConsentStatus } = require('./routes/trusted_alerts');
const { createDevAudioRelay } = require('./routes/dev_rtc_relay');

const CHANNEL_NAME_REGEX = /^[A-Za-z0-9_-]{3,64}$/;
const UID_MAX = 2147483647;
const MIN_TOKEN_TTL_SECONDS = 60;
const MAX_TOKEN_TTL_SECONDS = 3600;
const DEFAULT_TOKEN_TTL_SECONDS = 1800;
const MAX_ROOM_PARTICIPANTS = 2;

function readLocalPropertiesFallback() {
    const out = {};
    try {
        const localPropsPath = path.join(__dirname, '..', 'local.properties');
        if (!fs.existsSync(localPropsPath)) return out;
        const propsContent = fs.readFileSync(localPropsPath, 'utf8');
        for (const line of propsContent.split('\n')) {
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith('#')) continue;
            const eqIdx = trimmed.indexOf('=');
            if (eqIdx <= 0) continue;
            const key = trimmed.slice(0, eqIdx).trim();
            const val = trimmed.slice(eqIdx + 1).trim();
            out[key] = val;
        }
    } catch (_err) {}
    return out;
}

function validateChannelName(rawChannel) {
    if (typeof rawChannel !== 'string') return null;
    const trimmed = rawChannel.trim();
    if (!CHANNEL_NAME_REGEX.test(trimmed)) return null;
    return trimmed;
}

function parsePositiveRtcUid(rawUid) {
    if (rawUid === undefined || rawUid === null || rawUid === '') return null;
    const n = typeof rawUid === 'number' ? rawUid : Number(String(rawUid).trim());
    if (!Number.isInteger(n) || n < 1 || n > UID_MAX) return null;
    return n;
}

function deriveParticipantRtcUid(identity) {
    const hash = crypto.createHash('sha256').update(String(identity)).digest();
    const val = hash.readUInt32BE(0) % (UID_MAX - 100000);
    return val + 100000;
}

function clampTokenTtl(rawTtlSeconds) {
    const n = Number(rawTtlSeconds);
    if (!Number.isFinite(n)) return DEFAULT_TOKEN_TTL_SECONDS;
    return Math.min(MAX_TOKEN_TTL_SECONDS, Math.max(MIN_TOKEN_TTL_SECONDS, Math.floor(n)));
}

function constantTimeEquals(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    const bufA = Buffer.from(a, 'utf8');
    const bufB = Buffer.from(b, 'utf8');
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

function signSessionToken(payload, secret) {
    const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const sig = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
    return `sgi_v3.${encoded}.${sig}`;
}

function verifySignedSessionToken(token, secret) {
    if (!token || !secret || !token.startsWith('sgi_v3.')) return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [, encoded, sig] = parts;
    const expectedSig = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
    if (!constantTimeEquals(sig, expectedSig)) return null;
    try {
        const decoded = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
        if (!decoded || typeof decoded.sub !== 'string' || !decoded.sub) return null;
        if (typeof decoded.exp !== 'number' || decoded.exp <= Math.floor(Date.now() / 1000)) {
            return { expired: true };
        }
        return { valid: true, claims: decoded };
    } catch (_err) {
        return null;
    }
}

function createServerApp(options = {}) {
    const localProps = readLocalPropertiesFallback();
    const env = options.env || process.env;

    const APP_ID = (options.appId ?? env.APP_ID ?? localProps.AGORA_APP_ID ?? '').trim();
    const APP_CERTIFICATE = (
        options.appCertificate ??
        env.APP_CERTIFICATE ??
        localProps.AGORA_APP_CERTIFICATE ??
        localProps.APP_CERTIFICATE ??
        ''
    ).trim();
    const PORT = Number(options.port ?? env.PORT ?? 3001);
    const TOKEN_EXPIRY_SECONDS = clampTokenTtl(options.tokenTtlSeconds ?? env.AGORA_TOKEN_TTL_SECONDS ?? DEFAULT_TOKEN_TTL_SECONDS);

    const ALLOW_DEV_MOCK_AUTH = String(options.allowDevMockAuth ?? env.ALLOW_DEV_MOCK_AUTH ?? 'false').toLowerCase() === 'true';
    const ALLOW_APP_ID_ONLY_TESTING = String(options.allowAppIdOnlyTesting ?? env.ALLOW_APP_ID_ONLY_TESTING ?? 'false').toLowerCase() === 'true';
    const CALLING_APP_KEY = (options.callingAppKey ?? env.CALLING_APP_KEY ?? '').trim();
    const CALLING_API_TOKEN = (options.callingApiToken ?? env.CALLING_API_TOKEN ?? '').trim();
    const SESSION_TOKEN_SECRET = (options.sessionTokenSecret ?? env.SESSION_TOKEN_SECRET ?? '').trim();

    const rawAllowedOrigins = (options.corsAllowedOrigins ?? env.CORS_ALLOWED_ORIGINS ?? 'http://localhost:3000,http://127.0.0.1:3000').trim();
    const allowedOriginSet = new Set(
        rawAllowedOrigins.split(',').map((s) => s.trim()).filter(Boolean)
    );

    const ABLY_API_KEY = (options.ablyApiKey ?? env.ABLY_API_KEY ?? '').trim();
    let ablyRest = null;
    if (ABLY_API_KEY && ABLY_API_KEY !== 'YOUR_ABLY_API_KEY') {
        try {
            ablyRest = new Ably.Rest(ABLY_API_KEY);
        } catch (e) {
            console.warn('[Ably] Init warning:', e.message);
        }
    }

    let geminiApiKey = (options.geminiApiKey ?? env.GEMINI_API_KEY ?? localProps.GEMINI_API_KEY ?? '').trim();
    if (geminiApiKey === 'YOUR_GEMINI_API_KEY') geminiApiKey = '';
    const geminiModel = (options.geminiModel ?? env.GEMINI_MODEL ?? localProps.GEMINI_MODEL ?? 'gemini-2.5-flash').trim();

    let db = options.db ?? null;
    let firebaseInitialized = Boolean(options.firebaseInitialized);
    if (!options.skipFirebaseInit && !firebaseInitialized) {
        try {
            const saPath = path.join(__dirname, 'firebase-service-account.json');
            if (fs.existsSync(saPath)) {
                if (admin.apps.length === 0) {
                    const serviceAccount = require(saPath);
                    admin.initializeApp({
                        credential: admin.credential.cert(serviceAccount)
                    });
                }
                db = admin.firestore();
                firebaseInitialized = true;
            }
        } catch (e) {
            console.warn('[Firebase Admin] Init warning:', e.message);
        }
    }

    const app = express();

    app.use(cors((req, callback) => {
        const origin = req.headers.origin;
        const host = String(req.headers.host || '').trim();
        const isLoopbackHost = /^(?:127\.0\.0\.1|localhost)(?::\d{1,5})?$/i.test(host);
        const isSameOriginLoopback = Boolean(
            origin && isLoopbackHost && (origin === `http://${host}` || origin === `https://${host}`)
        );
        // Native mobile clients (OkHttp / Android) omit Origin; browser requests must match allowlist
        // or exact same-origin loopback (e.g., /companion served directly by this server).
        const allowed = !origin || allowedOriginSet.has(origin) || isSameOriginLoopback;
        return callback(
            allowed ? null : new Error('CORS origin rejected'),
            {
                origin: allowed,
                methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
                allowedHeaders: ['Content-Type', 'Authorization', 'x-calling-app-key', 'x-mock-uid', 'x-participant-uid']
            }
        );
    }));
    app.use(express.json({ limit: '256kb' }));

    // Security Headers
    app.use((req, res, next) => {
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-Frame-Options', 'DENY');
        res.setHeader('X-XSS-Protection', '1; mode=block');
        res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
        res.setHeader('Cache-Control', 'no-store');
        next();
    });

    // Rate Limiting (global IP window + stricter token issuance limit)
    const rateLimitMap = new Map();
    const tokenRateLimitMap = new Map();

    function checkWindowRateLimit(store, key, limit, windowMs) {
        const now = Date.now();
        const record = store.get(key) || { count: 0, resetTime: now + windowMs };
        if (now > record.resetTime) {
            record.count = 0;
            record.resetTime = now + windowMs;
        }
        record.count += 1;
        store.set(key, record);
        return record.count <= limit;
    }

    app.use((req, res, next) => {
        const ip = req.ip || req.socket?.remoteAddress || 'unknown';
        if (!checkWindowRateLimit(rateLimitMap, ip, 120, 60 * 1000)) {
            return res.status(429).json({ error: 'Too many requests. Please try again later.' });
        }
        next();
    });

    const memoryUsers = new Map();
    const memoryCalls = new Map();
    const roomChannels = new Map(); // channelName -> { ownerUid, participants: Map<userId, rtcUid>, createdAt, maxParticipants }
    const familyTokens = new Map(); // userId -> fcmToken

    const verifyTokenWithFirebase = options.verifyFirebaseToken || (async (idToken) => {
        return admin.auth().verifyIdToken(idToken);
    });

    // Strict authentication middleware (never silently falls back when unauthenticated unless ALLOW_DEV_MOCK_AUTH=true)
    async function verifyAuthToken(req, res, next) {
        const authHeader = req.headers.authorization;
        const appKeyHeader = typeof req.headers['x-calling-app-key'] === 'string' ? req.headers['x-calling-app-key'] : '';

        if (!authHeader || !authHeader.startsWith('Bearer ')) {
            if (ALLOW_DEV_MOCK_AUTH) {
                const mockUid = String(req.headers['x-mock-uid'] || '').trim();
                if (mockUid) {
                    req.user = { uid: mockUid, authMethod: 'dev_mock' };
                    return next();
                }
            }
            return res.status(401).json({
                error: 'UNAUTHORIZED',
                message: 'Bearer authentication token is required.'
            });
        }

        const bearer = authHeader.slice('Bearer '.length).trim();
        if (!bearer) {
            return res.status(401).json({ error: 'UNAUTHORIZED', message: 'Empty bearer token.' });
        }

        // 1. Static pre-provisioned service/calling API token (if configured)
        if (CALLING_API_TOKEN && constantTimeEquals(bearer, CALLING_API_TOKEN)) {
            const participantHint = String(req.headers['x-participant-uid'] || '').trim();
            if (!participantHint) {
                return res.status(400).json({
                    error: 'PARTICIPANT_ID_REQUIRED',
                    message: 'x-participant-uid header is required when authenticating with CALLING_API_TOKEN.'
                });
            }
            req.user = {
                uid: participantHint,
                rtcUid: deriveParticipantRtcUid(participantHint),
                authMethod: 'calling_api_token'
            };
            return next();
        }

        // 2. Server-signed HMAC session token (sgi_v3.*)
        if (SESSION_TOKEN_SECRET && bearer.startsWith('sgi_v3.')) {
            const verified = verifySignedSessionToken(bearer, SESSION_TOKEN_SECRET);
            if (verified && verified.valid) {
                req.user = {
                    uid: verified.claims.sub,
                    rtcUid: verified.claims.rtcUid,
                    deviceId: verified.claims.deviceId,
                    authMethod: 'signed_session'
                };
                return next();
            }
            return res.status(401).json({
                error: verified?.expired ? 'SESSION_TOKEN_EXPIRED' : 'INVALID_SESSION_TOKEN',
                message: verified?.expired ? 'Session token expired.' : 'Invalid session token signature.'
            });
        }

        // 3. Firebase Auth ID token
        if (firebaseInitialized || options.verifyFirebaseToken) {
            try {
                const decodedToken = await verifyTokenWithFirebase(bearer);
                req.user = {
                    ...decodedToken,
                    rtcUid: deriveParticipantRtcUid(decodedToken.uid),
                    authMethod: 'firebase'
                };
                return next();
            } catch (_err) {
                return res.status(401).json({ error: 'UNAUTHORIZED', message: 'Invalid Firebase ID token.' });
            }
        }

        // 4. Explicit dev-only fallback (never active by default)
        if (ALLOW_DEV_MOCK_AUTH && (!CALLING_APP_KEY || constantTimeEquals(appKeyHeader, CALLING_APP_KEY))) {
            const mockUid = String(req.headers['x-mock-uid'] || ('dev_' + crypto.createHash('sha256').update(bearer).digest('hex').slice(0, 12)));
            req.user = { uid: mockUid, authMethod: 'dev_mock' };
            return next();
        }

        return res.status(401).json({
            error: 'UNAUTHORIZED',
            message: 'Authentication failed: no valid verifier configured for provided token.'
        });
    }

    function buildRtcTokenPayload(channelName, numericUid, requestedTtlSeconds) {
        if (!APP_ID) {
            return { error: 'AGORA_NOT_CONFIGURED', code: 503, message: 'Agora APP_ID is not configured on server.' };
        }
        const uid = parsePositiveRtcUid(numericUid);
        if (!uid) {
            return { error: 'INVALID_RTC_UID', code: 400, message: 'Participant RTC UID must be an integer between 1 and 2147483647.' };
        }
        const ttlSeconds = clampTokenTtl(requestedTtlSeconds ?? TOKEN_EXPIRY_SECONDS);
        const issuedAtSec = Math.floor(Date.now() / 1000);
        const privilegeExpiredTs = issuedAtSec + ttlSeconds;
        const expiresAt = privilegeExpiredTs * 1000;

        if (!APP_CERTIFICATE) {
            if (!ALLOW_APP_ID_ONLY_TESTING) {
                return {
                    error: 'AGORA_CERTIFICATE_REQUIRED',
                    code: 503,
                    message: 'Agora APP_CERTIFICATE is required for authenticated token issuance.'
                };
            }
            return {
                token: '',
                tokenRequired: false,
                mode: 'app_id_only_testing',
                channelName,
                uid,
                issuedAt: issuedAtSec * 1000,
                expiresAt,
                ttlSeconds
            };
        }

        const token = RtcTokenBuilder.buildTokenWithUid(
            APP_ID,
            APP_CERTIFICATE,
            channelName,
            uid,
            RtcRole.PUBLISHER,
            privilegeExpiredTs
        );

        return {
            token,
            tokenRequired: true,
            mode: 'token_secured',
            channelName,
            uid,
            issuedAt: issuedAtSec * 1000,
            expiresAt,
            ttlSeconds
        };
    }

    const sendDataFcm = options.sendDataFcm || (async (fcmToken, dataPayload) => {
        if (!fcmToken || !firebaseInitialized) {
            return false;
        }
        try {
            await admin.messaging().send({
                token: fcmToken,
                data: dataPayload,
                android: { priority: 'high' }
            });
            return true;
        } catch (err) {
            console.error('[FCM Data Error]', err.message);
            return false;
        }
    });

    // -------------------------------------------------------------
    // 0. POST /auth/session — Mint Participant-Bound Session Token (requires CALLING_APP_KEY)
    // -------------------------------------------------------------
    app.post('/auth/session', (req, res) => {
        const ip = req.ip || req.socket?.remoteAddress || 'unknown';
        if (!checkWindowRateLimit(tokenRateLimitMap, `session:${ip}`, 30, 60 * 1000)) {
            return res.status(429).json({ error: 'RATE_LIMITED', message: 'Too many session issuance requests.' });
        }
        if (!SESSION_TOKEN_SECRET || !CALLING_APP_KEY) {
            return res.status(503).json({
                error: 'SESSION_AUTH_NOT_CONFIGURED',
                message: 'Server session issuance requires SESSION_TOKEN_SECRET and CALLING_APP_KEY.'
            });
        }
        const providedKey = typeof req.headers['x-calling-app-key'] === 'string' ? req.headers['x-calling-app-key'] : '';
        if (!constantTimeEquals(providedKey, CALLING_APP_KEY)) {
            return res.status(401).json({ error: 'INVALID_APP_KEY', message: 'Invalid calling application key.' });
        }
        const { deviceId, participantId } = req.body || {};
        const cleanParticipant = String(participantId || deviceId || '').trim();
        if (!cleanParticipant || cleanParticipant.length < 3 || cleanParticipant.length > 64) {
            return res.status(400).json({ error: 'INVALID_PARTICIPANT_ID', message: 'Valid deviceId or participantId (3-64 chars) is required.' });
        }
        const rtcUid = deriveParticipantRtcUid(cleanParticipant);
        const nowSec = Math.floor(Date.now() / 1000);
        const ttl = 3600;
        const token = signSessionToken(
            {
                sub: cleanParticipant,
                deviceId: String(deviceId || cleanParticipant).slice(0, 64),
                rtcUid,
                iat: nowSec,
                exp: nowSec + ttl,
                jti: crypto.randomUUID()
            },
            SESSION_TOKEN_SECRET
        );
        return res.json({
            sessionToken: token,
            participantId: cleanParticipant,
            rtcUid,
            expiresAt: (nowSec + ttl) * 1000
        });
    });

    // -------------------------------------------------------------
    // 1. POST /users/register — Register/Update User Profile
    // -------------------------------------------------------------
    app.post('/users/register', verifyAuthToken, async (req, res) => {
        const { uid, phoneNumber, displayName, fcmToken, platform } = req.body || {};
        if (uid && uid !== req.user.uid) {
            return res.status(403).json({ error: 'UID_MISMATCH', message: 'Cannot register a different user UID.' });
        }
        const effectiveUid = req.user.uid;
        if (!effectiveUid || !phoneNumber) {
            return res.status(400).json({ error: 'uid and phoneNumber are required' });
        }

        const userData = {
            uid: effectiveUid,
            rtcUid: req.user.rtcUid || deriveParticipantRtcUid(effectiveUid),
            phoneNumber: String(phoneNumber).trim(),
            displayName: String(displayName || 'Guardian User').trim().slice(0, 80),
            fcmToken: String(fcmToken || '').trim(),
            platform: String(platform || 'android').trim(),
            updatedAt: Date.now()
        };

        if (db) {
            await db.collection('users').doc(effectiveUid).set(userData, { merge: true });
        }
        memoryUsers.set(effectiveUid, userData);
        res.json({ success: true, user: userData });
    });

    // -------------------------------------------------------------
    // 2. POST /users/lookup — Lookup Registered Contacts
    // -------------------------------------------------------------
    app.post('/users/lookup', verifyAuthToken, async (req, res) => {
        const { phoneNumbers } = req.body || {};
        if (!Array.isArray(phoneNumbers) || phoneNumbers.length > 100) {
            return res.status(400).json({ error: 'phoneNumbers array (max 100) is required' });
        }

        const registeredUsers = [];
        if (db && phoneNumbers.length > 0) {
            const chunks = [];
            for (let i = 0; i < phoneNumbers.length; i += 30) {
                chunks.push(phoneNumbers.slice(i, i + 30));
            }
            for (const chunk of chunks) {
                const snap = await db.collection('users').where('phoneNumber', 'in', chunk).get();
                snap.forEach((doc) => registeredUsers.push(doc.data()));
            }
        } else {
            memoryUsers.forEach((user) => {
                if (phoneNumbers.includes(user.phoneNumber)) {
                    registeredUsers.push({
                        uid: user.uid,
                        displayName: user.displayName,
                        phoneNumber: user.phoneNumber
                    });
                }
            });
        }

        res.json({ registeredUsers });
    });

    // -------------------------------------------------------------
    // 3. POST /calls — Initiate Call (Mint participant-bound tokens, create call doc, send FCM)
    // -------------------------------------------------------------
    app.post('/calls', verifyAuthToken, async (req, res) => {
        const { calleeUid } = req.body || {};
        const callerUid = req.user.uid;

        if (!calleeUid || typeof calleeUid !== 'string') {
            return res.status(400).json({ error: 'calleeUid is required' });
        }
        if (calleeUid === callerUid) {
            return res.status(400).json({ error: 'SELF_CALL_NOT_ALLOWED', message: 'Cannot initiate call to yourself.' });
        }

        let calleeUser = null;
        let callerUser = null;

        if (db) {
            const calleeSnap = await db.collection('users').doc(calleeUid).get();
            if (calleeSnap.exists) calleeUser = calleeSnap.data();
            const callerSnap = await db.collection('users').doc(callerUid).get();
            if (callerSnap.exists) callerUser = callerSnap.data();
        } else {
            calleeUser = memoryUsers.get(calleeUid);
            callerUser = memoryUsers.get(callerUid);
        }

        const channel = 'call_' + crypto.randomUUID().replace(/-/g, '').slice(0, 16);
        const callId = 'call_' + Date.now() + '_' + crypto.randomBytes(3).toString('hex');
        const createdAt = Date.now();
        const expiresAt = createdAt + 45000;

        const callerRtcUid = req.user.rtcUid || deriveParticipantRtcUid(callerUid);
        let calleeRtcUid = calleeUser?.rtcUid || deriveParticipantRtcUid(calleeUid);
        if (calleeRtcUid === callerRtcUid) {
            calleeRtcUid = callerRtcUid === UID_MAX ? callerRtcUid - 1 : callerRtcUid + 1;
        }

        const callerTokenRes = buildRtcTokenPayload(channel, callerRtcUid);
        if (callerTokenRes.error) {
            return res.status(callerTokenRes.code).json({ error: callerTokenRes.error, message: callerTokenRes.message });
        }
        const calleeTokenRes = buildRtcTokenPayload(channel, calleeRtcUid);
        if (calleeTokenRes.error) {
            return res.status(calleeTokenRes.code).json({ error: calleeTokenRes.error, message: calleeTokenRes.message });
        }

        const callDoc = {
            callId,
            callerUid,
            calleeUid,
            callerRtcUid,
            calleeRtcUid,
            channel,
            state: 'RINGING',
            createdAt,
            expiresAt
        };

        if (db) {
            await db.collection('calls').doc(callId).set(callDoc);
        }
        memoryCalls.set(callId, callDoc);

        if (calleeUser && calleeUser.fcmToken) {
            await sendDataFcm(calleeUser.fcmToken, {
                type: 'incoming_call',
                callId,
                channel,
                callerUid,
                callerName: callerUser?.displayName || 'Guardian User',
                callerNumber: callerUser?.phoneNumber || '',
                rtcToken: calleeTokenRes.token,
                rtcUid: String(calleeRtcUid),
                tokenExpiresAt: String(calleeTokenRes.expiresAt),
                expiresAt: String(expiresAt)
            });
        }

        res.json({
            callId,
            channel,
            rtcToken: callerTokenRes.token,
            uid: callerRtcUid,
            tokenExpiresAt: callerTokenRes.expiresAt,
            tokenRequired: callerTokenRes.tokenRequired,
            expiresAt
        });
    });

    async function handleCallStateTransition(callId, requesterUid, targetState, allowedCurrentStates, fcmSignalType) {
        let callDoc = null;
        if (db) {
            const snap = await db.collection('calls').doc(callId).get();
            if (snap.exists) callDoc = snap.data();
        } else {
            callDoc = memoryCalls.get(callId);
        }

        if (!callDoc) {
            return { error: 'Call not found', code: 404 };
        }
        if (callDoc.callerUid !== requesterUid && callDoc.calleeUid !== requesterUid) {
            return { error: 'Unauthorized: Not a call participant', code: 403 };
        }
        const allowedList = Array.isArray(allowedCurrentStates) ? allowedCurrentStates : [allowedCurrentStates];
        if (!allowedList.includes(callDoc.state)) {
            return { error: `Invalid transition from ${callDoc.state} to ${targetState}`, code: 400 };
        }

        callDoc.state = targetState;
        callDoc.updatedAt = Date.now();

        if (db) {
            await db.collection('calls').doc(callId).update({ state: targetState, updatedAt: callDoc.updatedAt });
        }
        memoryCalls.set(callId, callDoc);

        const otherUid = (requesterUid === callDoc.callerUid) ? callDoc.calleeUid : callDoc.callerUid;
        let otherUser = null;
        if (db) {
            const snap = await db.collection('users').doc(otherUid).get();
            if (snap.exists) otherUser = snap.data();
        } else {
            otherUser = memoryUsers.get(otherUid);
        }

        if (otherUser && otherUser.fcmToken && fcmSignalType) {
            await sendDataFcm(otherUser.fcmToken, {
                type: fcmSignalType,
                callId,
                channel: callDoc.channel,
                updatedAt: String(Date.now())
            });
        }

        return { success: true, call: callDoc };
    }

    // -------------------------------------------------------------
    // 4. POST /calls/:id/accept — Accept Call
    // -------------------------------------------------------------
    app.post('/calls/:id/accept', verifyAuthToken, async (req, res) => {
        const result = await handleCallStateTransition(req.params.id, req.user.uid, 'ACCEPTED', ['RINGING'], 'call_accepted');
        if (result.error) return res.status(result.code).json({ error: result.error });
        res.json(result);
    });

    // -------------------------------------------------------------
    // 5. POST /calls/:id/reject — Reject Call
    // -------------------------------------------------------------
    app.post('/calls/:id/reject', verifyAuthToken, async (req, res) => {
        const result = await handleCallStateTransition(req.params.id, req.user.uid, 'REJECTED', ['RINGING'], 'call_rejected');
        if (result.error) return res.status(result.code).json({ error: result.error });
        res.json(result);
    });

    // -------------------------------------------------------------
    // 6. POST /calls/:id/cancel — Cancel Call
    // -------------------------------------------------------------
    app.post('/calls/:id/cancel', verifyAuthToken, async (req, res) => {
        const result = await handleCallStateTransition(req.params.id, req.user.uid, 'CANCELLED', ['RINGING'], 'call_cancelled');
        if (result.error) return res.status(result.code).json({ error: result.error });
        res.json(result);
    });

    // -------------------------------------------------------------
    // 7. POST /calls/:id/end — End Call
    // -------------------------------------------------------------
    app.post('/calls/:id/end', verifyAuthToken, async (req, res) => {
        const result = await handleCallStateTransition(req.params.id, req.user.uid, 'ENDED', ['RINGING', 'ACCEPTED', 'PAUSED'], 'call_ended');
        if (result.error) return res.status(result.code).json({ error: result.error });
        res.json(result);
    });

    // -------------------------------------------------------------
    // 8. GET /calls/:id/token — Re-mint Participant-Bound Token for Active Call
    // -------------------------------------------------------------
    app.get('/calls/:id/token', verifyAuthToken, async (req, res) => {
        const callId = req.params.id;
        let callDoc = null;
        if (db) {
            const snap = await db.collection('calls').doc(callId).get();
            if (snap.exists) callDoc = snap.data();
        } else {
            callDoc = memoryCalls.get(callId);
        }

        if (!callDoc) return res.status(404).json({ error: 'Call not found' });
        if (callDoc.callerUid !== req.user.uid && callDoc.calleeUid !== req.user.uid) {
            return res.status(403).json({ error: 'Unauthorized: Not a call participant' });
        }
        if (['ENDED', 'REJECTED', 'CANCELLED', 'MISSED'].includes(callDoc.state)) {
            return res.status(409).json({ error: 'CALL_INACTIVE', message: `Cannot issue token for ${callDoc.state} call.` });
        }

        const expectedUid = req.user.uid === callDoc.callerUid ? callDoc.callerRtcUid : callDoc.calleeRtcUid;
        if (req.query.uid !== undefined) {
            const requestedUid = parsePositiveRtcUid(req.query.uid);
            if (!requestedUid || requestedUid !== expectedUid) {
                return res.status(403).json({ error: 'UID_IDENTITY_MISMATCH', message: 'Requested UID does not match bound participant UID.' });
            }
        }

        const tokenRes = buildRtcTokenPayload(callDoc.channel, expectedUid, req.query.ttlSeconds);
        if (tokenRes.error) {
            return res.status(tokenRes.code).json({ error: tokenRes.error, message: tokenRes.message });
        }
        res.json({
            token: tokenRes.token,
            channel: callDoc.channel,
            uid: tokenRes.uid,
            expiresAt: tokenRes.expiresAt,
            ttlSeconds: tokenRes.ttlSeconds,
            tokenRequired: tokenRes.tokenRequired
        });
    });

    // -------------------------------------------------------------
    // 8b. Authenticated Room-Code Agora Token Issuance & Renewal
    // -------------------------------------------------------------
    function handleRoomTokenRequest(req, res, { isRenewal = false } = {}) {
        const ip = req.ip || req.socket?.remoteAddress || 'unknown';
        if (!checkWindowRateLimit(tokenRateLimitMap, `rtc:${req.user.uid}:${ip}`, 40, 60 * 1000)) {
            return res.status(429).json({ error: 'TOKEN_RATE_LIMITED', message: 'Too many token requests.' });
        }

        const source = isRenewal ? (req.body || {}) : (req.query || {});
        const channelName = validateChannelName(source.channelName);
        if (!channelName) {
            return res.status(400).json({
                error: 'INVALID_CHANNEL_NAME',
                message: 'channelName must be 3-64 alphanumeric, underscore, or hyphen characters.'
            });
        }

        // Prevent using private call_* channels via generic room endpoint
        if (channelName.startsWith('call_')) {
            return res.status(403).json({
                error: 'PRIVATE_CALL_CHANNEL',
                message: 'Private call channels must use /calls/:id/token.'
            });
        }

        const authBoundUid = req.user.rtcUid || deriveParticipantRtcUid(req.user.uid);
        const requestedUid = source.uid !== undefined ? parsePositiveRtcUid(source.uid) : authBoundUid;
        if (!requestedUid) {
            return res.status(400).json({
                error: 'INVALID_RTC_UID',
                message: 'uid must be a positive 31-bit integer (1..2147483647).'
            });
        }
        if (req.user.rtcUid && requestedUid !== req.user.rtcUid) {
            return res.status(403).json({
                error: 'UID_IDENTITY_MISMATCH',
                message: 'Requested uid does not match authenticated participant identity.'
            });
        }

        let room = roomChannels.get(channelName);
        if (isRenewal && !room) {
            return res.status(404).json({ error: 'ROOM_SESSION_NOT_FOUND', message: 'Active room session not found for renewal.' });
        }

        if (!room) {
            room = {
                channelName,
                ownerUid: req.user.uid,
                participants: new Map(),
                createdAt: Date.now(),
                maxParticipants: MAX_ROOM_PARTICIPANTS
            };
            roomChannels.set(channelName, room);
        }

        const existingParticipantUid = room.participants.get(req.user.uid);
        if (existingParticipantUid !== undefined) {
            if (existingParticipantUid !== requestedUid) {
                return res.status(403).json({
                    error: 'UID_IDENTITY_MISMATCH',
                    message: 'Participant UID cannot be reassigned mid-session.'
                });
            }
        } else {
            if (isRenewal) {
                return res.status(403).json({
                    error: 'NOT_A_ROOM_PARTICIPANT',
                    message: 'Only authorized channel participants may renew tokens.'
                });
            }
            if (room.participants.size >= room.maxParticipants) {
                return res.status(403).json({
                    error: 'CHANNEL_CAPACITY_REACHED',
                    message: 'Room channel has reached authorized participant limit.'
                });
            }
            // Reject colliding numeric RTC UID claimed by a different user
            for (const [otherUser, otherRtcUid] of room.participants.entries()) {
                if (otherUser !== req.user.uid && otherRtcUid === requestedUid) {
                    return res.status(409).json({
                        error: 'RTC_UID_CONFLICT',
                        message: 'Numeric RTC UID is already bound to another participant in this channel.'
                    });
                }
            }
            room.participants.set(req.user.uid, requestedUid);
        }

        const tokenRes = buildRtcTokenPayload(channelName, requestedUid, source.ttlSeconds);
        if (tokenRes.error) {
            return res.status(tokenRes.code).json({ error: tokenRes.error, message: tokenRes.message });
        }

        return res.json({
            token: tokenRes.token,
            channelName: tokenRes.channelName,
            uid: tokenRes.uid,
            issuedAt: tokenRes.issuedAt,
            expiresAt: tokenRes.expiresAt,
            ttlSeconds: tokenRes.ttlSeconds,
            tokenRequired: tokenRes.tokenRequired,
            mode: tokenRes.mode
        });
    }

    app.get('/agora/token', verifyAuthToken, (req, res) => {
        return handleRoomTokenRequest(req, res, { isRenewal: false });
    });

    app.post('/agora/token/renew', verifyAuthToken, (req, res) => {
        return handleRoomTokenRequest(req, res, { isRenewal: true });
    });

    // Server-side 45s Ring Timeout Checker
    const ringTimeoutInterval = setInterval(async () => {
        const now = Date.now();
        const expiredCalls = [];

        if (db) {
            try {
                const snap = await db.collection('calls').where('state', '==', 'RINGING').where('expiresAt', '<=', now).get();
                snap.forEach((doc) => expiredCalls.push(doc.data()));
            } catch (_e) {}
        } else {
            memoryCalls.forEach((call) => {
                if (call.state === 'RINGING' && call.expiresAt <= now) {
                    expiredCalls.push(call);
                }
            });
        }

        for (const call of expiredCalls) {
            call.state = 'MISSED';
            if (db) {
                await db.collection('calls').doc(call.callId).update({ state: 'MISSED', updatedAt: now });
            }
            memoryCalls.set(call.callId, call);

            const caller = memoryUsers.get(call.callerUid);
            const callee = memoryUsers.get(call.calleeUid);
            if (caller?.fcmToken) sendDataFcm(caller.fcmToken, { type: 'call_timeout', callId: call.callId });
            if (callee?.fcmToken) sendDataFcm(callee.fcmToken, { type: 'call_timeout', callId: call.callId });
        }
    }, 5000);
    if (typeof ringTimeoutInterval.unref === 'function') {
        ringTimeoutInterval.unref();
    }

    // -------------------------------------------------------------
    // 9. POST /family/register — Register device for FCM + Ably Push
    // -------------------------------------------------------------
    app.post('/family/register', verifyAuthToken, async (req, res) => {
        const { fcmToken, token, userId, deviceName } = req.body || {};
        const effectiveToken = fcmToken || token;
        const effectiveUserId = userId || req.user.uid || ('family_member_' + (familyTokens.size + 1));

        if (!effectiveToken) {
            return res.status(400).json({ error: 'fcmToken or token is required' });
        }

        familyTokens.set(effectiveUserId, effectiveToken);

        if (ablyRest) {
            try {
                await ablyRest.push.admin.deviceRegistrations.save({
                    id: effectiveToken,
                    clientId: effectiveUserId,
                    platform: 'android',
                    formFactor: 'phone',
                    push: {
                        recipient: {
                            transportType: 'fcm',
                            registrationToken: effectiveToken
                        }
                    }
                });
            } catch (err) {
                console.error('[Ably] Device registration failed:', err.message);
            }
        }

        res.json({ success: true, totalRegistered: familyTokens.size });
    });

    // -------------------------------------------------------------
    // 10. POST /alerts/family — Publish Scam Alert via Ably + FCM
    // -------------------------------------------------------------
    app.post('/alerts/family', verifyAuthToken, async (req, res) => {
        const {
            protectedUserId,
            familyUserIds,
            callerNumber,
            riskScore,
            scamType,
            transcriptSummary
        } = req.body || {};

        const targets = Array.isArray(familyUserIds) && familyUserIds.length > 0
            ? familyUserIds
            : Array.from(familyTokens.keys());

        let ablyDelivered = 0;
        let fcmDelivered = 0;

        for (const familyUserId of targets) {
            if (ablyRest) {
                try {
                    const channel = ablyRest.channels.get(`family:${familyUserId}`);
                    await channel.publish('alert', {
                        callerNumber: callerNumber || 'Unknown',
                        riskScore: Number(riskScore) || 0,
                        scamType: scamType || 'Scam Call',
                        transcript: transcriptSummary || ''
                    });
                    ablyDelivered++;
                } catch (err) {
                    console.error(`[Ably Alert Error] Failed for ${familyUserId}:`, err.message);
                }
            }

            const fcmToken = familyTokens.get(familyUserId);
            if (fcmToken) {
                const pushSent = await sendDataFcm(fcmToken, {
                    type: 'family_alert',
                    alert_type: 'scam_detected',
                    protected_user: protectedUserId || req.user.uid || 'Family Member',
                    caller_number: callerNumber || 'Unknown',
                    risk_score: String(riskScore || 0),
                    scam_type: scamType || 'Suspicious Call',
                    transcript_summary: transcriptSummary || ''
                });
                if (pushSent) fcmDelivered++;
            }
        }

        res.json({
            success: true,
            ablyDelivered,
            fcmDelivered,
            totalTargets: targets.length
        });
    });

    // -------------------------------------------------------------
    // 11. Trusted-Contact Real SMS Transport, Consent & Webhooks
    // -------------------------------------------------------------
    const trustedAlertsController = createTrustedAlertsController();

    app.post('/alerts/trusted-contact/consent', verifyAuthToken, async (req, res) => {
        try {
            const { phone, displayName, ownerOptIn, consentStatus } = req.body || {};
            const rec = await trustedAlertsController.store.upsertRecipientConsent({
                phone,
                displayName,
                ownerOptIn: Boolean(ownerOptIn),
                consentStatus: consentStatus || ConsentStatus.UNVERIFIED
            });
            return res.json({ success: true, recipient: rec });
        } catch (err) {
            return res.status(400).json({ success: false, error: err.message });
        }
    });

    app.get('/alerts/trusted-contact/:idempotencyKey/status', verifyAuthToken, async (req, res) => {
        const rec = await trustedAlertsController.store.getAlertByKey(req.params.idempotencyKey);
        if (!rec) return res.status(404).json({ error: 'ALERT_NOT_FOUND' });
        return res.json({ success: true, ...rec });
    });

    app.post('/alerts/trusted-contact/webhook/:provider', express.urlencoded({ extended: false }), async (req, res) => {
        const rawBody = typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {});
        const fullUrl = `${req.protocol}://${req.get('host')}${req.originalUrl}`;
        const result = await trustedAlertsController.handleDeliveryWebhook({
            provider: req.params.provider,
            headers: req.headers,
            rawUrl: fullUrl,
            rawBody,
            parsedBody: req.body || {}
        });
        return res.status(result.httpStatus).json(result.body);
    });

    app.post('/alerts/trusted-contact', verifyAuthToken, async (req, res) => {
        const result = await trustedAlertsController.dispatchAlert(req.body);
        let ablyDelivered = false;
        let fcmDelivered = false;

        if (result.body && (result.body.status === DeliveryStatus.PROVIDER_ACCEPTED || result.body.status === DeliveryStatus.DELIVERED)) {
            const { to, contactName, callerNumber, riskScore, signals, timestamp } = req.body || {};
            if (ablyRest) {
                try {
                    const channel = ablyRest.channels.get('alerts:trusted_contact');
                    await channel.publish('scam_alert', {
                        targetName: contactName || 'Trusted Contact',
                        targetPhone: to || '',
                        callerNumber: callerNumber || 'Unknown Caller',
                        riskScore: Number(riskScore) || 0,
                        signals: signals || [],
                        timestamp: timestamp || Date.now()
                    });
                    ablyDelivered = true;
                } catch (err) {
                    console.error('[Ably] Error publishing trusted contact alert:', err.message);
                }
            }
            for (const [_userId, fcmToken] of familyTokens.entries()) {
                const pushSent = await sendDataFcm(fcmToken, {
                    type: 'trusted_contact_alert',
                    alert_type: 'scam_detected',
                    contact_name: contactName || 'Emergency Contact',
                    contact_phone: to || '',
                    caller_number: callerNumber || 'Unknown',
                    risk_score: String(riskScore || 0),
                    signals: JSON.stringify(signals || [])
                });
                if (pushSent) fcmDelivered = true;
            }
        }

        return res.status(result.httpStatus).json({
            ...result.body,
            ablyDelivered,
            fcmDelivered
        });
    });

    // -------------------------------------------------------------
    // 12. GET /health — System Health & Diagnostics
    // -------------------------------------------------------------
    app.get('/health', (req, res) => {
        res.json({
            status: 'ok',
            service: 'SuSagi Guardian Signaling & AI Engine',
            version: '3.0.0',
            port: PORT,
            agora: {
                appIdConfigured: Boolean(APP_ID),
                certificateConfigured: Boolean(APP_CERTIFICATE),
                mode: APP_CERTIFICATE ? 'token_secured' : (ALLOW_APP_ID_ONLY_TESTING ? 'app_id_only_testing' : 'unconfigured_certificate'),
                devRelayAvailable: (!APP_ID || !APP_CERTIFICATE || String(env.ALLOW_DEV_AUDIO_RELAY ?? 'false').toLowerCase() === 'true'),
                devRelayProvider: 'DEV_ONLY_AUDIO_RELAY_NOT_PRODUCTION_AGORA'
            },
            auth: {
                firebaseConfigured: firebaseInitialized,
                signedSessionConfigured: Boolean(SESSION_TOKEN_SECRET && CALLING_APP_KEY),
                staticApiTokenConfigured: Boolean(CALLING_API_TOKEN),
                devMockAuthEnabled: ALLOW_DEV_MOCK_AUTH
            },
            gemini: {
                configured: Boolean(geminiApiKey),
                model: geminiModel,
                keyStatus: geminiApiKey ? 'active' : 'unconfigured'
            },
            ably: {
                configured: Boolean(ablyRest)
            },
            firebase: {
                configured: firebaseInitialized
            },
            stats: {
                activeCalls: memoryCalls.size,
                activeRoomChannels: roomChannels.size,
                registeredUsers: memoryUsers.size,
                registeredFamilyDevices: familyTokens.size
            },
            timestamp: Date.now()
        });
    });

    function evaluateHeuristicBackend(transcript, failureReason = '') {
        const lower = (transcript || '').toLowerCase();
        const scamWords = [
            'police', 'cybercrime', 'cyber crime', 'cbi', 'customs', 'narcotics',
            'digital arrest', 'arrest warrant', 'arrest', 'disconnect', 'do not disconnect',
            'crime branch', 'inspector', 'officer', 'गिरफ्तार', 'वारंट',
            'पुलिस', 'साइबर', 'क्राइम', 'अपराध', 'सीबीआई', 'कस्टम्स', 'नारकोटिक्स',
            'डिजिटल अरेस्ट', 'गिरफ्तारी', 'अरेस्ट', 'काटना मत', 'फोन मत काटना', 'डस्कनेक्ट', 'डिस्कनेक्ट',
            'थाना', 'इस्पेक्टर', 'अफसर'
        ];
        const moneyWords = [
            'transfer', 'transfer money', 'rtgs', 'imps', 'upi', 'otp', 'fifty thousand',
            'rupees', 'bank account', 'safe account', 'रुपये', 'खाते में भेजो',
            'ट्रांसफर', 'रुपीस', 'पैसे', 'रुपए', 'खाता', 'खाते', 'ओटीपी', 'बैंक', 'भेजो', 'रकम',
            'फिफ्टी थाउजेंड', 'पचास हजार', 'वेरिफिकेशन', 'क्लियरेंस', 'फ्रीज'
        ];

        const foundScam = scamWords.filter((w) => lower.includes(w));
        const foundMoney = moneyWords.filter((w) => lower.includes(w));

        let score = 0;
        const tactics = [];

        if (foundScam.length > 0) {
            score += 45 + (foundScam.length * 10);
            tactics.push('authority_impersonation');
            if (foundScam.some((w) => w.includes('arrest') || w.includes('गिरफ्तार') || w.includes('वारंट'))) {
                tactics.push('digital_arrest');
            }
            if (foundScam.some((w) => w.includes('disconnect'))) {
                tactics.push('intimidation');
            }
        }
        if (foundMoney.length > 0) {
            score += 35 + (foundMoney.length * 10);
            tactics.push('financial_coercion');
        }

        const finalScore = Math.min(95, Math.max(0, score));
        const isScam = finalScore >= 60;

        return {
            risk_score: finalScore,
            victim_role: isScam ? 'local' : 'none',
            scammer_role: isScam ? 'remote' : 'none',
            role_confidence: isScam ? 0.85 : 0.40,
            tactics,
            explanation: isScam
                ? '[On-Device Shield] High-risk digital arrest / authority extortion patterns detected.'
                : (failureReason ? `[Degraded / Cloud AI Unavailable] Monitoring call with on-device heuristic (${failureReason})` : 'Normal conversation. No threat detected.'),
            source: 'LOCAL_HEURISTIC',
            is_fallback: true,
            failure_reason: failureReason,
            analyzed_at_ms: Date.now()
        };
    }

    // -------------------------------------------------------------
    // 13. POST /risk/evaluate — Gemini Cloud AI Semantic Analysis
    // -------------------------------------------------------------
    app.post('/risk/evaluate', async (req, res) => {
        const { transcript } = req.body || {};
        if (!transcript || !transcript.trim()) {
            return res.json({
                risk_score: 0,
                victim_role: 'none',
                scammer_role: 'none',
                role_confidence: 1.0,
                tactics: [],
                explanation: 'Quiet channel. Monitoring for speech...',
                source: 'LOCAL_HEURISTIC',
                is_fallback: false
            });
        }

        const trimmed = transcript.trim();
        if (!geminiApiKey) {
            return res.json(evaluateHeuristicBackend(trimmed, 'Gemini API key unconfigured on server'));
        }

        try {
            const url = `https://generativelanguage.googleapis.com/v1beta/models/${geminiModel}:generateContent?key=${geminiApiKey}`;
            const payload = {
                system_instruction: {
                    parts: [{
                        text: 'You are a cybercrime defense analyst. Analyze dialogue between LOCAL and REMOTE. Identify predatory extortion, digital arrest, and financial coercion. Classify scammer_role ("remote"|"local"|"none") and victim_role ("local"|"remote"|"none"). Output strictly valid JSON matching the schema.'
                    }]
                },
                contents: [
                    { parts: [{ text: `Analyze the following phone conversation transcript:\n\n${trimmed}` }] }
                ],
                generationConfig: {
                    temperature: 0.1,
                    responseMimeType: 'application/json',
                    responseSchema: {
                        type: 'OBJECT',
                        properties: {
                            risk_score: { type: 'INTEGER' },
                            victim_role: { type: 'STRING', enum: ['local', 'remote', 'none'] },
                            scammer_role: { type: 'STRING', enum: ['local', 'remote', 'none'] },
                            role_confidence: { type: 'NUMBER' },
                            tactics: { type: 'ARRAY', items: { type: 'STRING' } },
                            explanation: { type: 'STRING' }
                        },
                        required: ['risk_score', 'victim_role', 'scammer_role', 'role_confidence', 'tactics', 'explanation']
                    }
                }
            };

            const response = await fetch(url, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
                signal: AbortSignal.timeout(8000)
            });

            if (response.ok) {
                const data = await response.json();
                const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text || '{}';
                const cleanText = rawText.replace(/```json/g, '').replace(/```/g, '').trim();
                const parsed = JSON.parse(cleanText);
                return res.json({
                    ...parsed,
                    source: 'GEMINI_CLOUD',
                    is_fallback: false,
                    analyzed_at_ms: Date.now()
                });
            }

            const errStatus = response.status;
            const errText = await response.text();
            console.warn(`[Gemini Cloud] HTTP ${errStatus}: ${errText.slice(0, 120)}`);
            return res.json(evaluateHeuristicBackend(trimmed, `HTTP ${errStatus}`));
        } catch (err) {
            console.warn(`[Gemini Cloud Network Error] ${err.message}`);
            return res.json(evaluateHeuristicBackend(trimmed, err.message));
        }
    });

    const { mountProtectiveCallRoutes } = require('./routes/protective_calls');
    mountProtectiveCallRoutes(app, { authVerifier: verifyAuthToken });

    const { mountTrustLedgerRoutes } = require('./routes/trustledger');
    app.locals.trustLedgerEngine = mountTrustLedgerRoutes(app, {
        authVerifier: verifyAuthToken,
        storePath: options.trustledgerStorePath ?? env.TRUSTLEDGER_STORE_PATH,
        checkpointSecret: options.trustledgerCheckpointSecret ?? env.TRUSTLEDGER_CHECKPOINT_SECRET,
        previousCheckpointSecrets: options.trustledgerPreviousCheckpointSecrets ?? env.TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS,
    });

    const devRelayAllowed = () => (!APP_ID || !APP_CERTIFICATE || String(env.ALLOW_DEV_AUDIO_RELAY ?? 'false').toLowerCase() === 'true');
    const devAudioRelay = createDevAudioRelay({
        verifyAuthToken,
        verifyBearerToken: (bearer, req) => {
            if (!bearer) return null;
            if (CALLING_API_TOKEN && constantTimeEquals(bearer, CALLING_API_TOKEN)) {
                const hint = String(req.headers['x-participant-uid'] || '').trim();
                if (!hint) return null;
                return { uid: hint, rtcUid: deriveParticipantRtcUid(hint), authMethod: 'calling_api_token' };
            }
            if (SESSION_TOKEN_SECRET && bearer.startsWith('sgi_v3.')) {
                const verified = verifySignedSessionToken(bearer, SESSION_TOKEN_SECRET);
                if (verified && verified.valid) {
                    return {
                        uid: verified.claims.sub,
                        rtcUid: verified.claims.rtcUid,
                        deviceId: verified.claims.deviceId,
                        authMethod: 'signed_session',
                    };
                }
            }
            return null;
        },
        validateChannelName,
        isRelayAllowed: devRelayAllowed,
    });
    devAudioRelay.mountRoutes(app);

    const { createDevCompanionRouter } = require('./routes/dev_companion');
    app.use(createDevCompanionRouter({ authVerifier: verifyAuthToken }));

    app.use((err, _req, res, _next) => {
        if (err && err.message === 'CORS origin rejected') {
            return res.status(403).json({ error: 'CORS_FORBIDDEN' });
        }
        return res.status(500).json({ error: 'INTERNAL_SERVER_ERROR' });
    });

    app.locals.stopBackgroundTasks = () => {
        clearInterval(ringTimeoutInterval);
        devAudioRelay.cleanup();
    };
    app.locals.attachWebSockets = (httpServer) => {
        httpServer.on('upgrade', (req, socket, head) => {
            const handled = devAudioRelay.handleUpgrade(req, socket, head);
            if (!handled) {
                socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
                socket.destroy();
            }
        });
    };
    app.locals.memoryState = { memoryUsers, memoryCalls, roomChannels, familyTokens };
    app.locals.helpers = {
        validateChannelName,
        parsePositiveRtcUid,
        deriveParticipantRtcUid,
        clampTokenTtl,
        signSessionToken,
        verifySignedSessionToken
    };

    return { app, port: PORT };
}

if (require.main === module) {
    const { app, port } = createServerApp();
    const server = http.createServer(app);
    app.locals.attachWebSockets(server);
    server.listen(port, '0.0.0.0', () => {
        console.log(`Guardian Signaling & Call Server running on http://0.0.0.0:${port}`);
    });
}

module.exports = {
    createServerApp,
    validateChannelName,
    parsePositiveRtcUid,
    deriveParticipantRtcUid,
    clampTokenTtl,
    signSessionToken,
    verifySignedSessionToken
};
