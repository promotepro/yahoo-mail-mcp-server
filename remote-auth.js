// Personal, single-owner OAuth authorization server for the hosted MCP endpoint.
// Secrets are supplied at runtime, never stored in the repository.
import { createHmac, createHash, randomBytes, timingSafeEqual } from 'node:crypto';

const now = () => Math.floor(Date.now() / 1000);
const b64 = b => Buffer.from(b).toString('base64url');
const safeEqual = (a, b) => {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};
const escapeHTML = v => String(v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const nonce = () => randomBytes(32).toString('base64url');
const sha256 = v => createHash('sha256').update(v).digest('base64url');

export function createAuth(env = process.env) {
  const { OAUTH_CLIENT_ID: clientId, OAUTH_CLIENT_SECRET: clientSecret, TOKEN_SIGNING_SECRET: signingKey,
    OWNER_ACCESS_CODE: ownerCode } = env;
  if (!clientId || !clientSecret || !signingKey || !ownerCode ||
      [clientSecret, signingKey, ownerCode].some(v => v.length < 32) ||
      new Set([clientSecret, signingKey, ownerCode]).size !== 3) {
    throw new Error('Remote OAuth configuration is missing or insecure.');
  }
  const base = new URL(env.PUBLIC_BASE_URL || env.RENDER_EXTERNAL_URL || '');
  if (base.protocol !== 'https:' || base.username || base.password || base.pathname !== '/' || base.search || base.hash)
    throw new Error('An HTTPS public base URL is required.');
  const issuer = base.origin;
  const resource = issuer + '/mcp';
  const redirectUri = env.OAUTH_REDIRECT_URI || 'https://chatgpt.com/connector_platform_oauth_redirect';
  const redirect = new URL(redirectUri);
  if (redirect.protocol !== 'https:' || redirect.hostname !== 'chatgpt.com' ||
      redirect.port || redirect.username || redirect.password || redirect.search || redirect.hash ||
      !(/^\/connector\/oauth\/[A-Za-z0-9_-]+$/.test(redirect.pathname) ||
        redirect.pathname === '/connector_platform_oauth_redirect'))
    throw new Error('Invalid registered ChatGPT redirect URI.');
  const sign = payload => {
    const data = b64(JSON.stringify(payload));
    return data + '.' + createHmac('sha256', signingKey).update(data).digest('base64url');
  };
  function verify(token, type) {
    if (typeof token !== 'string' || token.length > 8192) return null;
    const parts = token.split('.');
    if (parts.length !== 2 || !safeEqual(parts[1], createHmac('sha256', signingKey).update(parts[0]).digest('base64url'))) return null;
    try {
      const p = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
      if (p.typ !== type || p.iss !== issuer || p.aud !== resource || p.client_id !== clientId ||
          !Number.isInteger(p.exp) || p.exp <= now()) return null;
      return p;
    } catch { return null; }
  }
  const mint = (typ, seconds, extra = {}) => sign({ ...extra, typ, iss: issuer, aud: resource,
    client_id: clientId, exp: now() + seconds, jti: nonce() });
  const validResource = v => v === undefined || v === resource;
  const validScope = v => v === undefined || v === '' || (typeof v === 'string' &&
    v.split(/\s+/).every(s => ['mcp', 'offline_access'].includes(s)));
  const authorization = q => {
    if (q.response_type !== 'code' || q.client_id !== clientId || q.redirect_uri !== redirectUri ||
        q.code_challenge_method !== 'S256' || typeof q.code_challenge !== 'string' ||
        !/^[A-Za-z0-9_-]{43}$/.test(q.code_challenge) || !validResource(q.resource) || !validScope(q.scope) ||
        (q.state !== undefined && (typeof q.state !== 'string' || q.state.length > 1024))) return null;
    return { redirect_uri: redirectUri, code_challenge: q.code_challenge, state: q.state || '' };
  };
  const codes = new Map();
  let failedAttempts = [];
  const clearExpired = () => { for (const [key, v] of codes) if (v.exp <= now()) codes.delete(key); };
  const metadata = {
    issuer, authorization_endpoint: issuer + '/oauth/authorize', token_endpoint: issuer + '/oauth/token',
    response_types_supported: ['code'], grant_types_supported: ['authorization_code', 'refresh_token'],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
    code_challenge_methods_supported: ['S256'], scopes_supported: ['mcp', 'offline_access'],
    authorization_response_iss_parameter_supported: true,
  };
  const protectedResource = { resource, authorization_servers: [issuer], scopes_supported: ['mcp'] };
  const challenge = 'Bearer resource_metadata="' + issuer + '/.well-known/oauth-protected-resource/mcp"';
  const noStore = res => { res.set('Cache-Control', 'no-store'); res.set('Pragma', 'no-cache'); };
  const jsonError = (res, status, error) => { noStore(res); return res.status(status).json({error}); };
  function page(res, formToken, invalid = false) {
    noStore(res);
    res.set('Content-Security-Policy', "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; style-src 'unsafe-inline'");
    res.set('X-Frame-Options', 'DENY');
    res.set('Referrer-Policy', 'no-referrer');
    return res.status(invalid ? 401 : 200).type('html').send(
      '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">' +
      '<title>Personal Yahoo Mail authorization</title><style>body{font-family:system-ui;max-width:34rem;margin:3rem auto;padding:1rem}input,button{font:inherit;padding:.7rem;margin:.7rem 0;width:100%;box-sizing:border-box}</style>' +
      '<h1>Connect Personal Yahoo Mail</h1><p>Authorize ChatGPT to read and manage your own mailbox. Enter the private owner access code from your Render service settings (not your Yahoo password).</p>' +
      (invalid ? '<p>Incorrect access code. Please try again.</p>' : '') +
      '<form method="post" action="/oauth/authorize"><input type="hidden" name="request" value="' + escapeHTML(formToken) +
      '"><label for="access">Owner access code</label><input id="access" name="access" type="password" autocomplete="current-password" required maxlength="256"><button type="submit">Authorize</button></form></html>');
  }
  function credentials(req) {
    const h = req.get('authorization');
    if (h) {
      if (!h.startsWith('Basic ')) return false;
      try {
        const s = Buffer.from(h.slice(6), 'base64').toString();
        const i = s.indexOf(':');
        if (i < 0) return false;
        return safeEqual(decodeURIComponent(s.slice(0,i)), clientId) && safeEqual(decodeURIComponent(s.slice(i+1)), clientSecret);
      } catch { return false; }
    }
    return safeEqual(req.body?.client_id, clientId) && safeEqual(req.body?.client_secret, clientSecret);
  }
  function issue(res) {
    noStore(res);
    return res.json({access_token: mint('access', 3600, {scope:'mcp'}), token_type:'Bearer',
      expires_in:3600, scope:'mcp', refresh_token:mint('refresh', 30*24*3600, {scope:'mcp'})});
  }
  return {
    resource, metadata, protectedResource,
    authenticate(req, res, next) {
      const h = req.get('authorization');
      const p = typeof h === 'string' && h.startsWith('Bearer ') ? verify(h.slice(7), 'access') : null;
      if (!p || p.scope !== 'mcp') {
        res.set('WWW-Authenticate', challenge);
        return jsonError(res, 401, 'invalid_token');
      }
      return next();
    },
    register(app) {
      app.get(['/.well-known/oauth-authorization-server', '/.well-known/oauth-authorization-server/mcp'], (req,res) => res.json(metadata));
      app.get(['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'], (req,res) => res.json(protectedResource));
      app.get('/oauth/authorize', (req,res) => {
        const request = authorization(req.query);
        if (!request) return jsonError(res, 400, 'invalid_request');
        return page(res, mint('request', 600, request));
      });
      app.post('/oauth/authorize', (req,res) => {
        const q = verify(req.body?.request, 'request');
        if (!q || q.redirect_uri !== redirectUri) return jsonError(res, 400, 'invalid_request');
        failedAttempts = failedAttempts.filter(t => t > now()-600);
        if (failedAttempts.length >= 15) return jsonError(res, 429, 'try_again_later');
        if (!safeEqual(req.body?.access, ownerCode)) {
          failedAttempts.push(now());
          return page(res, req.body.request, true);
        }
        clearExpired();
        if (codes.size >= 100) return jsonError(res, 429, 'try_again_later');
        const code = nonce();
        codes.set(code, { exp:now()+120, challenge:q.code_challenge, redirect_uri:redirectUri });
        const url = new URL(redirectUri);
        url.searchParams.set('code', code);
        if (q.state) url.searchParams.set('state', q.state);
        url.searchParams.set('iss', issuer);
        noStore(res);
        return res.redirect(303, url.toString());
      });
      app.post('/oauth/token', (req,res) => {
        if (!credentials(req)) return jsonError(res, 401, 'invalid_client');
        const b = req.body || {};
        if (!validResource(b.resource) || !validScope(b.scope)) return jsonError(res, 400, 'invalid_target');
        if (b.grant_type === 'authorization_code') {
          clearExpired();
          const c = codes.get(b.code);
          if (!c || c.redirect_uri !== b.redirect_uri || typeof b.code_verifier !== 'string' ||
              !/^[A-Za-z0-9._~-]{43,128}$/.test(b.code_verifier) ||
              !safeEqual(sha256(b.code_verifier), c.challenge)) return jsonError(res, 400, 'invalid_grant');
          codes.delete(b.code);
          return issue(res);
        }
        if (b.grant_type === 'refresh_token') {
          const p = verify(b.refresh_token, 'refresh');
          if (!p || p.scope !== 'mcp') return jsonError(res, 400, 'invalid_grant');
          return issue(res);
        }
        return jsonError(res, 400, 'unsupported_grant_type');
      });
    }
  };
}
