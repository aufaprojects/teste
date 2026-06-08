'use strict';

const express = require('express');
const path    = require('path');
const { randomUUID } = require('crypto');

const rawFetch = require('node-fetch');
const fetch    = rawFetch.default || rawFetch;

const { HttpsProxyAgent } = require('https-proxy-agent');

// ─── App ────────────────────────────────────────────────────────────────────
const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ─── Proxy ──────────────────────────────────────────────────────────────────
const PROXY = {
    host:    'go.proxycove.com',
    user:    '0de54f5a8a29389096c3',
    pass:    'e2590e50f74f3827',
    minPort: 10035,
    maxPort: 10050,
};

function makeAgent(port) {
    const p   = port ?? (PROXY.minPort + Math.floor(Math.random() * (PROXY.maxPort - PROXY.minPort + 1)));
    const url = `http://${PROXY.user}:${PROXY.pass}@${PROXY.host}:${p}`;
    return { agent: new HttpsProxyAgent(url), port: p };
}

// ─── Job store ──────────────────────────────────────────────────────────────
const jobs = new Map();

function jobEmit(id, event) {
    const job = jobs.get(id);
    if (!job) return;
    const line = `data: ${JSON.stringify(event)}\n\n`;
    job.history.push(line);
    for (const client of job.clients) {
        try { client.write(line); } catch (_) {}
    }
    if (event.type === 'done' || event.type === 'error') {
        for (const client of job.clients) {
            try { client.end(); } catch (_) {}
        }
        job.clients  = [];
        job.finished = true;
        setTimeout(() => jobs.delete(id), 10 * 60 * 1000);
    }
}

// ─── SSE ────────────────────────────────────────────────────────────────────
app.get('/api/stream/:id', (req, res) => {
    const job = jobs.get(req.params.id);
    if (!job) return res.status(404).end();

    res.writeHead(200, {
        'Content-Type':      'text/event-stream',
        'Cache-Control':     'no-cache',
        'Connection':        'keep-alive',
        'X-Accel-Buffering': 'no',
    });

    for (const line of job.history) res.write(line);

    if (job.finished) { res.end(); return; }

    job.clients.push(res);
    req.on('close', () => {
        job.clients = job.clients.filter(c => c !== res);
    });
});

// ─── Start jobs ──────────────────────────────────────────────────────────────
app.post('/api/start', (req, res) => {
    const { tasks, captchaKey } = req.body || {};
    if (!Array.isArray(tasks) || !tasks.length || !captchaKey) {
        return res.status(400).json({ error: 'tasks[] e captchaKey são obrigatórios' });
    }

    const ids = tasks.map(task => {
        const id = randomUUID();
        jobs.set(id, { history: [], clients: [], finished: false });
        runJob(id, task, captchaKey);
        return id;
    });

    res.json({ ids });
});

// ─── Token extraction helpers ─────────────────────────────────────────────────

// Decode JWT and return payload if it looks like a page-token {ip, sub}
function decodeJWT(token) {
    try {
        const raw = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
        const pad = raw + '='.repeat((4 - raw.length % 4) % 4);
        return JSON.parse(Buffer.from(pad, 'base64').toString('utf8'));
    } catch (_) { return null; }
}

// Find the first JWT with {ip, sub} in a string
function findPageToken(text) {
    for (const m of text.matchAll(/(eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]*)/g)) {
        const pl = decodeJWT(m[1]);
        if (pl && pl.ip && pl.sub) return m[1];
    }
    return null;
}

// Returns true if s looks like a CSRF token (hex, uuid, or base64, 32+ chars, not a JWT)
function looksLikeCsrf(s) {
    if (typeof s !== 'string') return false;
    if (s.startsWith('eyJ'))   return false; // JWT
    if (s.length < 32)         return false;
    return /^[A-Fa-f0-9]{32,}$/.test(s) ||           // hex
           /^[A-Za-z0-9+/=_\-]{32,}$/.test(s);       // base64/alphanum
}

// Deep-scan any JS object/array for csrf+pageToken values
function deepScan(node, out = { csrf: null, pageToken: null }, depth = 0) {
    if (depth > 8 || out.csrf && out.pageToken) return out;
    if (!node || typeof node !== 'object') return out;
    const vals = Array.isArray(node) ? node : Object.values(node);
    for (const v of vals) {
        if (typeof v === 'string') {
            if (!out.pageToken) out.pageToken = findPageToken(v);
            if (!out.csrf && looksLikeCsrf(v)) out.csrf = v;
        } else if (v && typeof v === 'object') {
            deepScan(v, out, depth + 1);
        }
        if (out.csrf && out.pageToken) break;
    }
    return out;
}

// Extract all response header values as a flat object
function flatHeaders(r) {
    const raw = r.headers.raw ? r.headers.raw() : {};
    const out = {};
    for (const [k, arr] of Object.entries(raw)) out[k] = [].concat(arr).join(', ');
    return out;
}

// ─── Main token-fetch strategy ────────────────────────────────────────────────
async function fetchTokens(base, siteUrl, subdomain, port, log) {
    const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';

    let csrf = null, pageToken = null;
    let sessionCookie = '';

    const baseHdrs = {
        'user-agent':      BROWSER_UA,
        'accept':          'application/json, text/plain, */*',
        'accept-language': 'pt-BR,pt;q=0.9',
        'referer':         siteUrl,
        'origin':          base,
        'x-subdomain':     subdomain,
    };

    // ── Step 1: GET /api/security/csrf ──────────────────────────────────
    try {
        const { agent } = makeAgent(port);
        const r = await fetch(`${base}/api/security/csrf`, {
            agent,
            headers: { ...baseHdrs },
            timeout: 12000,
        });
        const body = await r.text();

        // Pegar cookie de sessão para usar nas próximas chamadas
        const sc = [].concat(r.headers.raw ? (r.headers.raw()['set-cookie'] || []) : []);
        if (sc.length) sessionCookie = sc.map(c => c.split(';')[0]).join('; ');

        let json;
        try { json = JSON.parse(body); } catch (_) {}

        if (json?.csrf && looksLikeCsrf(json.csrf)) {
            csrf = json.csrf;
            log('ok', 'CSRF obtido via /api/security/csrf');
        } else {
            // Fallback: varrer o body por qualquer valor de csrf
            const m = body.match(/"csrf"\s*:\s*"([^"]{32,})"/);
            if (m && looksLikeCsrf(m[1])) { csrf = m[1]; log('ok', 'CSRF obtido via /api/security/csrf (scan)'); }
        }
    } catch (e) {
        log('warn', `csrf endpoint: ${e.message}`);
    }

    // ── Step 2: GET /api/bootstrap ──────────────────────────────────────
    try {
        const hdrs2 = { ...baseHdrs };
        if (sessionCookie) hdrs2['cookie'] = sessionCookie;
        if (csrf) hdrs2['x-csrf'] = csrf;

        const { agent } = makeAgent(port);
        const r = await fetch(`${base}/api/bootstrap`, {
            agent,
            headers: hdrs2,
            timeout: 12000,
        });
        const body = await r.text();

        let json;
        try { json = JSON.parse(body); } catch (_) {}

        if (json?.pageToken) {
            const t = findPageToken(json.pageToken);
            if (t) { pageToken = t; log('ok', 'Page-token obtido via /api/bootstrap'); }
        }
        if (!pageToken) {
            // Fallback: varrer body por qualquer JWT com {ip,sub}
            const t = findPageToken(body);
            if (t) { pageToken = t; log('ok', 'Page-token obtido via /api/bootstrap (scan)'); }
        }
    } catch (e) {
        log('warn', `bootstrap endpoint: ${e.message}`);
    }

    if (!csrf)      log('warn', 'CSRF não encontrado — enviando sem ele');
    if (!pageToken) log('warn', 'Page-token não encontrado — enviando sem ele');

    return { csrf, pageToken, sessionCookie };
}

// ─── Run single job ───────────────────────────────────────────────────────────
async function runJob(id, task, captchaKey) {
    const { siteUrl, subdomain, name, cpf } = task;

    const log   = (level, msg) => jobEmit(id, { type: 'log', level, msg });
    const step  = (n)          => jobEmit(id, { type: 'step', n });
    const done  = ()           => jobEmit(id, { type: 'done' });
    const error = (msg)        => jobEmit(id, { type: 'error', msg });

    // Lock one proxy port for the entire job so token IP === register IP
    const { port } = makeAgent();
    log('info', `Proxy porta ${port} selecionada`);

    const base = siteUrl.replace(/\/publico\/?$/, '');

    try {
        // ── 1. Page tokens ────────────────────────────────────────────────
        step(1);
        log('info', 'Buscando tokens da página...');
        const { csrf, pageToken, sessionCookie } = await fetchTokens(base, siteUrl, subdomain, port, log);

        // ── 2. Solve Turnstile ────────────────────────────────────────────
        step(2);
        log('info', 'Enviando para 2captcha...');
        const turnstileToken = await solveTurnstile(captchaKey, siteUrl, log);

        // ── 3. Register ───────────────────────────────────────────────────
        step(3);
        log('info', 'Cadastrando conta...');

        const { agent } = makeAgent(port); // same port → same exit IP

        const headers = {
            'accept':                        '*/*',
            'content-type':                  'application/json',
            'user-agent':                    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
            'origin':                        base,
            'referer':                       siteUrl,
            'x-subdomain':                   subdomain,
            'x-turnstile-token':             turnstileToken,
            'sec-fetch-dest':                'empty',
            'sec-fetch-mode':                'cors',
            'sec-fetch-site':                'same-origin',
        };
        if (csrf)      { headers['x-csrf'] = csrf; }
        if (pageToken) headers['x-page-token'] = pageToken;
        // Enviar o mesmo cookie de sessão usado ao buscar os tokens
        const cookieParts = [];
        if (sessionCookie) cookieParts.push(sessionCookie);
        if (csrf)          cookieParts.push(`csrf=${csrf}`);
        if (cookieParts.length) headers['cookie'] = cookieParts.join('; ');

        const regRes = await fetch(`${base}/api/public/register`, {
            method:  'POST',
            headers,
            body:    JSON.stringify({ name, credential: cpf }),
            agent,
            timeout: 20000,
        });

        const text = await regRes.text();
        let data;
        try { data = JSON.parse(text); } catch { data = { raw: text }; }

        if (regRes.status >= 200 && regRes.status < 300) {
            const extra = data?.message ? ` — ${data.message}` : '';
            log('ok', `Cadastrado com sucesso! (${regRes.status})${extra}`);
            done();
        } else {
            const msg = data?.message || data?.error || text || `HTTP ${regRes.status}`;
            log('err', msg);
            error(msg);
        }
    } catch (e) {
        error(e.message);
    }
}

// ─── 2captcha Turnstile ───────────────────────────────────────────────────────
const TURNSTILE_SITEKEY = '0x4AAAAAABrUk6T-ECFAP_xA';

async function solveTurnstile(apiKey, pageUrl, log) {
    const target = pageUrl.includes('/publico') ? pageUrl : `${pageUrl}/publico`;

    const subRes  = await fetch(
        `https://2captcha.com/in.php?key=${apiKey}&method=turnstile` +
        `&sitekey=${encodeURIComponent(TURNSTILE_SITEKEY)}` +
        `&pageurl=${encodeURIComponent(target)}&json=1`
    );
    const subData = await subRes.json();
    if (subData.status !== 1) throw new Error(`2captcha envio: ${subData.request}`);

    const taskId = subData.request;
    log('info', `Tarefa #${taskId} criada`);

    for (let i = 0; i < 40; i++) {
        await new Promise(r => setTimeout(r, 4000));
        const r = await fetch(`https://2captcha.com/res.php?key=${apiKey}&action=get&id=${taskId}&json=1`);
        const d = await r.json();
        if (d.status === 1)                   { log('ok', 'Captcha resolvido!'); return d.request; }
        if (d.request !== 'CAPCHA_NOT_READY') throw new Error(`2captcha: ${d.request}`);
        if (i > 0 && i % 5 === 0)            log('info', `Aguardando captcha... ${(i + 1) * 4}s`);
    }
    throw new Error('Timeout: captcha não resolvido em 160s');
}

// ─── Debug endpoint ─────────────────────────────────────────────────────────
// GET /api/debug?site=bianquinha
app.get('/api/debug', async (req, res) => {
    const site = req.query.site || 'bianquinha';
    const url  = `https://lottu-${site}.gorjeta.net/publico`;
    const base = `https://lottu-${site}.gorjeta.net`;

    try {
        const { agent, port } = makeAgent();
        const r = await fetch(url, {
            agent,
            headers: {
                'user-agent':      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
                'accept':          'text/html,application/xhtml+xml,*/*;q=0.8',
                'accept-language': 'pt-BR,pt;q=0.9',
            },
            timeout: 20000,
        });

        const html    = await r.text();
        const hdrs    = flatHeaders(r);
        const cookies = [].concat(r.headers.raw ? (r.headers.raw()['set-cookie'] || []) : []);

        // Parse __NEXT_DATA__
        let nextData  = null;
        const ndMatch = html.match(/<script\b[^>]*\bid=["']__NEXT_DATA__["'][^>]*>([\s\S]*?)<\/script>/i);
        if (ndMatch) {
            try { nextData = JSON.parse(ndMatch[1]); }
            catch (e) { nextData = { parseError: e.message, raw: ndMatch[1].slice(0, 500) }; }
        }

        // Extract buildId from script src tags as fallback
        const buildIdFromScript = (html.match(/\/_next\/static\/([A-Za-z0-9_\-]+)\/_buildManifest\.js/) || [])[1] || null;

        const allJwts = [...html.matchAll(/(eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]*)/g)]
            .map(m => { const pl = decodeJWT(m[1]); return { jwt: m[1].slice(0, 60) + '…', payload: pl }; })
            .slice(0, 5);

        // Run the actual token extraction for a live test
        let liveTokens = null;
        try {
            liveTokens = await fetchTokens(base, url, site, port, () => {});
            liveTokens = {
                csrf_found:        !!liveTokens.csrf,
                csrf_value:        liveTokens.csrf ? liveTokens.csrf.slice(0, 16) + '…' : null,
                pageToken_found:   !!liveTokens.pageToken,
                pageToken_preview: liveTokens.pageToken ? liveTokens.pageToken.slice(0, 40) + '…' : null,
            };
        } catch (e) { liveTokens = { error: e.message }; }

        res.json({
            proxy_port:             port,
            http_status:            r.status,
            html_length:            html.length,
            response_headers:       hdrs,
            set_cookies:            cookies,
            next_data_found:        !!ndMatch,
            build_id_from_script:   buildIdFromScript,
            build_id_from_nd:       nextData?.buildId ?? null,
            page_props_keys:        nextData?.props?.pageProps ? Object.keys(nextData.props.pageProps) : [],
            next_data_top_keys:     nextData && !nextData.parseError ? Object.keys(nextData) : [],
            next_data_props:        nextData?.props?.pageProps ?? null,
            jwts_in_html:           allJwts,
            live_token_test:        liveTokens,
            html_head:              html.slice(0, 1500),
            html_tail:              html.slice(-2500),
        });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// ─── Debug: scan JS bundles for API endpoints ────────────────────────────────
// GET /api/debug-js?site=racha
app.get('/api/debug-js', async (req, res) => {
    const site     = req.query.site || 'bianquinha';
    const siteBase = `https://lottu-${site}.gorjeta.net`;
    const pageUrl  = `${siteBase}/publico`;
    const UA       = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';

    try {
        // 1. Get HTML to extract script URLs
        const { agent: a0, port } = makeAgent();
        const r0 = await fetch(pageUrl, {
            agent: a0,
            headers: { 'user-agent': UA, 'accept': 'text/html' },
            timeout: 20000,
        });
        const html = await r0.text();

        // Extract all JS chunk URLs (strip query params for canonical URL)
        const chunkUrls = [...new Set(
            [...html.matchAll(/(?:src|href)="(\/_next\/static\/chunks\/[^"?]+\.js)/g)]
                .map(m => siteBase + m[1])
        )];

        // 2. Download each chunk in parallel and search for /api/ paths
        const results = await Promise.all(chunkUrls.map(async (url) => {
            try {
                const { agent } = makeAgent(port);
                const r = await fetch(url, {
                    agent,
                    headers: { 'user-agent': UA },
                    timeout: 15000,
                });
                if (!r.ok) return { url, error: `HTTP ${r.status}` };
                const code = await r.text();
                const filename = url.split('/').pop();

                // Find /api/ strings
                const paths = [...new Set(
                    [...code.matchAll(/["'`](\/api\/[a-zA-Z0-9/_\-.]{3,120})["'`]/g)]
                        .map(m => m[1])
                )].sort();

                // Also search for "csrf", "pageToken", "page-token", "x-page-token" context
                const tokenCtx = [];
                for (const kw of ['csrf', 'pageToken', 'page-token', 'x-page-token', 'x-csrf']) {
                    const idx = code.indexOf(kw);
                    if (idx !== -1) {
                        tokenCtx.push({
                            keyword: kw,
                            context: code.slice(Math.max(0, idx - 80), idx + 120).replace(/\s+/g, ' '),
                        });
                    }
                }

                return { filename, size: code.length, api_paths: paths, token_context: tokenCtx };
            } catch (e) {
                return { url, error: e.message };
            }
        }));

        const allPaths = [...new Set(results.flatMap(r => r.api_paths || []))].sort();

        res.json({
            proxy_port:    port,
            chunks_found:  chunkUrls.length,
            all_api_paths: allPaths,
            per_chunk:     results,
        });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// ─── Start ────────────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`\n  ✓  Lottu Tools rodando em http://localhost:${PORT}\n`);
});
