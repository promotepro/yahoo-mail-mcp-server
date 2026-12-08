import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { createAuth } from './remote-auth.js';

const env = {
  PUBLIC_BASE_URL:'https://example.test',
  OAUTH_CLIENT_ID:'example-client',
  OAUTH_CLIENT_SECRET:randomBytes(32).toString('hex'),
  TOKEN_SIGNING_SECRET:randomBytes(32).toString('hex'),
  OWNER_ACCESS_CODE:randomBytes(32).toString('hex')
};
const url = 'https://chatgpt.com/connector_platform_oauth_redirect';
const codeVerifier = randomBytes(32).toString('base64url');
const query = {
  response_type:'code', client_id:env.OAUTH_CLIENT_ID, redirect_uri:url, state:'teststate',
  code_challenge_method:'S256', code_challenge:createHash('sha256').update(codeVerifier).digest('base64url'),
  resource:'https://example.test/mcp',scope:'mcp'
};
function makeRoutes(auth = createAuth(env)) {
  const routes = new Map();
  auth.register(Object.fromEntries(['get','post'].map(method => [method, (paths, fn) => {
    for (const path of Array.isArray(paths) ? paths : [paths]) routes.set(method+' '+path,fn);
  }])));
  return { auth, routes };
}
function execute(fn,{query={},body={},headers={}}={}) {
  const res = {statusCode:200,headers:{},set(k,v){this.headers[k]=v;return this;},
    status(n){this.statusCode=n;return this;},type(){return this;},
    json(v){this.body=v;return this;},send(v){this.body=v;return this;},
    redirect(n,v){this.statusCode=n;this.url=v;return this;}};
  let nextCalled = false;
  fn({query,body,get:k=>headers[k]},res,()=>{nextCalled=true;});
  return {...res,nextCalled};
}
test('fails closed on missing and overlapping secrets',()=>{
  assert.throws(()=>createAuth({...env,OWNER_ACCESS_CODE:''}));
  assert.throws(()=>createAuth({...env,TOKEN_SIGNING_SECRET:env.OAUTH_CLIENT_SECRET}));
});
test('OAuth requires owner, exact redirect, PKCE, client secret, and a one-time code; refresh survives restart',()=>{
  const {auth,routes}=makeRoutes();
  const get=routes.get('get /oauth/authorize');
  const post=routes.get('post /oauth/authorize');
  const token=routes.get('post /oauth/token');
  assert.equal(execute(get,{query:{...query,redirect_uri:'https://evil.test'}}).statusCode,400);
  assert.equal(execute(get,{query:{...query,code_challenge_method:'plain'}}).statusCode,400);
  assert.equal(execute(get,{query:{...query,resource:'https://evil.test'}}).statusCode,400);
  const form=execute(get,{query});
  assert.equal(form.statusCode,200);
  const request=form.body.match(/name="request" value="([^"]+)"/)[1];
  assert.equal(execute(post,{body:{request,access:'wrong'}}).statusCode,401);
  const redirect=execute(post,{body:{request,access:env.OWNER_ACCESS_CODE}});
  assert.equal(redirect.statusCode,303);
  const code=new URL(redirect.url).searchParams.get('code');
  const body={grant_type:'authorization_code',code,redirect_uri:url,code_verifier:codeVerifier,
    client_id:env.OAUTH_CLIENT_ID,client_secret:env.OAUTH_CLIENT_SECRET};
  assert.equal(execute(token,{body:{...body,client_secret:'wrong'}}).statusCode,401);
  assert.equal(execute(token,{body:{...body,code_verifier:'x'.repeat(43)}}).statusCode,400);
  const issued=execute(token,{body});
  assert.equal(issued.statusCode,200);
  assert.equal(execute(token,{body}).statusCode,400);
  assert.equal(execute(auth.authenticate).statusCode,401);
  assert.equal(execute(auth.authenticate,{headers:{authorization:'Bearer '+issued.body.refresh_token}}).statusCode,401);
  assert.equal(execute(auth.authenticate,{headers:{authorization:'Bearer '+issued.body.access_token+'x'}}).statusCode,401);
  assert.equal(execute(auth.authenticate,{headers:{authorization:'Bearer '+issued.body.access_token}}).nextCalled,true);
  const restarted=makeRoutes();
  assert.equal(execute(restarted.auth.authenticate,{headers:{authorization:'Bearer '+issued.body.access_token}}).nextCalled,true);
  const refresh=execute(restarted.routes.get('post /oauth/token'),{body:{
    grant_type:'refresh_token',refresh_token:issued.body.refresh_token,
    client_id:env.OAUTH_CLIENT_ID,client_secret:env.OAUTH_CLIENT_SECRET}});
  assert.equal(refresh.statusCode,200);
});

test('expired authorization codes and access tokens are rejected', () => {
  const savedNow=Date.now;
  let clock=savedNow();
  Date.now=()=>clock;
  try {
    const {auth,routes}=makeRoutes();
    const get=routes.get('get /oauth/authorize'), post=routes.get('post /oauth/authorize'), token=routes.get('post /oauth/token');
    const newCode=()=>{
      const request=execute(get,{query}).body.match(/name="request" value="([^"]+)"/)[1];
      return new URL(execute(post,{body:{request,access:env.OWNER_ACCESS_CODE}}).url).searchParams.get('code');
    };
    const grant=code=>execute(token,{body:{grant_type:'authorization_code',code,redirect_uri:url,code_verifier:codeVerifier,
      client_id:env.OAUTH_CLIENT_ID,client_secret:env.OAUTH_CLIENT_SECRET}});
    const code=newCode();
    clock+=121000;
    assert.equal(grant(code).statusCode,400);
    const issued=grant(newCode());
    assert.equal(issued.statusCode,200);
    clock+=3601000;
    assert.equal(execute(auth.authenticate,{headers:{authorization:'Bearer '+issued.body.access_token}}).statusCode,401);
  } finally { Date.now=savedNow; }
});
