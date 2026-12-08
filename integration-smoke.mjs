import {spawn} from 'node:child_process';
import {randomBytes,createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const cli='test-id',secret=randomBytes(32).toString('hex'),owner=randomBytes(32).toString('hex');
const env={...process.env,PORT:'18081',TRANSPORT_MODE:'http',PUBLIC_BASE_URL:'https://localhost.test',OAUTH_CLIENT_ID:cli,OAUTH_CLIENT_SECRET:secret,OWNER_ACCESS_CODE:owner,TOKEN_SIGNING_SECRET:randomBytes(32).toString('hex')};
const child=spawn(process.execPath,['server.js'],{env,stdio:['ignore','ignore','pipe']});
let stderr='';child.stderr.on('data',d=>stderr+=d);
const host='http://127.0.0.1:18081';
try {
  for(let i=0;i<50;i++){
    try{if((await fetch(host+'/health')).ok)break;}catch{}
    await new Promise(r=>setTimeout(r,100));
  }
  assert.equal((await fetch(host+'/health')).status,200);
  assert.equal((await fetch(host+'/mcp')).status,401);
  const v=randomBytes(32).toString('base64url');
  const redirect='https://chatgpt.com/connector_platform_oauth_redirect';
  const q=new URLSearchParams({response_type:'code',client_id:cli,redirect_uri:redirect,code_challenge_method:'S256',code_challenge:createHash('sha256').update(v).digest('base64url'),scope:'mcp'});
  const form=await(await fetch(host+'/oauth/authorize?'+q)).text();
  const request=form.match(/name="request" value="([^"]+)"/)[1];
  const auth=await fetch(host+'/oauth/authorize',{method:'POST',body:new URLSearchParams({request,access:owner}),redirect:'manual'});
  assert.equal(auth.status,303);
  const code=new URL(auth.headers.get('location')).searchParams.get('code');
  const token=await fetch(host+'/oauth/token',{method:'POST',body:new URLSearchParams({grant_type:'authorization_code',code,redirect_uri:redirect,code_verifier:v,client_id:cli,client_secret:secret})});
  assert.equal(token.status,200);
  const {access_token}=await token.json();
  const headers={Authorization:'Bearer '+access_token,'Content-Type':'application/json',Accept:'application/json, text/event-stream'};
  async function rpc(method,params,id=1){
    const r=await fetch(host+'/mcp',{method:'POST',headers,body:JSON.stringify({jsonrpc:'2.0',id,method,params})});
    assert.equal(r.status,200);
    return await r.json();
  }
  const init=await rpc('initialize',{protocolVersion:'2025-06-18',capabilities:{},clientInfo:{name:'test',version:'1'}});
  assert.equal(init.result.serverInfo.name,'yahoo-mail-mcp');
  const list=await rpc('tools/list',{});
  assert.equal(list.result.tools.length,11);
  assert(list.result.tools.find(x=>x.name==='delete_emails').annotations.destructiveHint);
  console.log('HTTP health, unauthenticated denial, end-to-end OAuth, MCP initialization and 11-tool discovery passed.');
}finally{child.kill(); if(stderr) console.log(stderr.trim().slice(0,800));}
