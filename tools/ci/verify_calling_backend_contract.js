#!/usr/bin/env node
/**
 * Read-only calling & alert backend contract verifier for SuSagi V3.
 *
 * Usage:
 *   node tools/ci/verify_calling_backend_contract.js --static-only
 *   node tools/ci/verify_calling_backend_contract.js --base-url https://your-staging-host
 */

const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');

const args = process.argv.slice(2);
const staticOnly = args.includes('--static-only');
const baseUrlIdx = args.indexOf('--base-url');
const baseUrl = baseUrlIdx >= 0 ? args[baseUrlIdx + 1] : '';

const repoRoot = path.resolve(__dirname, '..', '..');
const serverPath = path.join(repoRoot, 'server', 'server.js');
const routesPath = path.join(repoRoot, 'server', 'routes', 'trusted_alerts.js');

function checkStaticContract() {
    if (!fs.existsSync(serverPath)) {
        throw new Error(`Missing backend entrypoint: ${serverPath}`);
    }
    const serverSrc = fs.readFileSync(serverPath, 'utf8');
    const requiredRoutes = [
        "app.post('/users/register'",
        "app.post('/users/lookup'",
        "app.post('/calls'",
        "app.post('/calls/:id/accept'",
        "app.post('/calls/:id/reject'",
        "app.post('/calls/:id/cancel'",
        "app.post('/calls/:id/end'",
        "app.get('/calls/:id/token'",
        "app.get('/agora/token'",
        "app.post('/family/register'",
        "app.post('/alerts/family'",
        "app.post('/alerts/trusted-contact'",
        "app.get('/health'"
    ];

    const missingRoutes = requiredRoutes.filter((sig) => !serverSrc.includes(sig));
    if (missingRoutes.length > 0) {
        throw new Error(`Missing required calling/signaling routes: ${missingRoutes.join(', ')}`);
    }

    const secretPatterns = [
        { name: 'Google API key', regex: /AIza[0-9A-Za-z\-_]{35}/ },
        { name: 'Private key block', regex: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/ }
    ];
    for (const p of secretPatterns) {
        if (p.regex.test(serverSrc)) {
            throw new Error(`Hardcoded secret detected in server/server.js (${p.name})`);
        }
    }

    const findings = [];
    if (/res\.json\(\s*\{\s*token\s*,\s*channelName\s*\}\s*\)/.test(serverSrc) &&
        serverSrc.includes("app.get('/agora/token'")) {
        findings.push('UNAUTHENTICATED_AGORA_TOKEN_ENDPOINT: GET /agora/token serves uid=0 tokens without verifyAuthToken');
    }
    if (/app\.use\(\s*cors\(\s*\)\s*\)/.test(serverSrc)) {
        findings.push('PERMISSIVE_CORS: app.use(cors()) accepts all origins');
    }
    if (!fs.existsSync(routesPath)) {
        findings.push('MISSING_TRUSTED_ALERTS_ROUTE: server/routes/trusted_alerts.js not found');
    }

    return {
        checkedRoutes: requiredRoutes.length,
        findings
    };
}

function httpGetJson(urlString) {
    return new Promise((resolve, reject) => {
        const mod = urlString.startsWith('https://') ? https : http;
        const req = mod.get(urlString, { timeout: 8000 }, (res) => {
            let body = '';
            res.setEncoding('utf8');
            res.on('data', (chunk) => { body += chunk; });
            res.on('end', () => {
                try {
                    resolve({ statusCode: res.statusCode, json: JSON.parse(body) });
                } catch (err) {
                    reject(new Error(`Invalid JSON from ${urlString} (HTTP ${res.statusCode}): ${err.message}`));
                }
            });
        });
        req.on('timeout', () => {
            req.destroy(new Error(`Request timed out: ${urlString}`));
        });
        req.on('error', reject);
    });
}

async function main() {
    const staticReport = checkStaticContract();
    console.log(`[CALLING_BACKEND_STATIC] routes_verified=${staticReport.checkedRoutes} security_findings=${staticReport.findings.length}`);
    for (const f of staticReport.findings) {
        console.log(`[CALLING_BACKEND_FINDING] ${f}`);
    }

    if (staticOnly || !baseUrl) {
        if (!staticOnly && !baseUrl) {
            console.log('[CALLING_BACKEND_LIVE] SKIPPED (no --base-url supplied; zero credentials/live host assumed)');
        }
        process.exit(0);
    }

    const trimmedBase = baseUrl.replace(/\/+$/, '');
    const health = await httpGetJson(`${trimmedBase}/health`);
    if (health.statusCode !== 200 || health.json.status !== 'ok') {
        throw new Error(`Health check failed: HTTP ${health.statusCode}`);
    }

    const tokenResp = await httpGetJson(`${trimmedBase}/agora/token?channelName=susagi_ci_contract`);
    if (tokenResp.statusCode !== 200 || tokenResp.json.channelName !== 'susagi_ci_contract') {
        throw new Error(`Unexpected /agora/token response: HTTP ${tokenResp.statusCode}`);
    }
    const tokenLen = typeof tokenResp.json.token === 'string' ? tokenResp.json.token.length : 0;
    console.log(
        `[CALLING_BACKEND_LIVE] health=ok agora_app_id=${Boolean(health.json.agora?.appIdConfigured)} ` +
        `agora_cert=${Boolean(health.json.agora?.certificateConfigured)} token_len=${tokenLen}`
    );
}

main().catch((err) => {
    console.error(`[CALLING_BACKEND_ERROR] ${err.message}`);
    process.exit(1);
});
