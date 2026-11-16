'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {Reporter}=require('../src');
const root=path.resolve(__dirname,'..');
async function fixture(t,mode='ok'){const dir=fs.mkdtempSync(path.join(os.tmpdir(),'xhn-'));const socket=path.join(dir,'s');const child=spawn(path.join(root,'build','packet-fixture'),[socket,mode],{stdio:['ignore','pipe','pipe']});let stdout='';child.stdout.on('data',b=>{stdout+=b.toString();});const exit=new Promise(resolve=>child.once('exit',(code,signal)=>resolve({code,signal})));await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(new Error('fixture startup timeout')),2000);child.stdout.on('data',()=>{if(stdout.includes('ready')){clearTimeout(timer);resolve();}});child.once('error',reject);child.once('exit',()=>{if(!stdout.includes('ready'))reject(new Error('fixture startup failure'));});});t.after(async()=>{child.kill('SIGTERM');await exit;fs.rmSync(dir,{recursive:true,force:true});});return {socket,child,exit,stdout:()=>stdout};}
function config(socket,extra={}){return {socket,node_id:'node',boot_id:'boot',scope:{organization:'org',tenant:'tenant',application:'app'},generation:1n,process:{pid:process.pid,process_start_boot_ns:10n,cgroup_id:99n},signer:'adapter',seed:Buffer.alloc(32,7).toString('base64'),expected_daemon_uid:process.geteuid(),timeout_ms:500,...extra};}
test('real packet transport uses same TGID, concurrent explicit handles and correct source sequence',async t=>{const f=await fixture(t);const r=new Reporter(config(f.socket));t.after(()=>r.close());await r.ready();const [a,b]=await Promise.all([r.begin('request','GET /a','module-a'),r.begin('job','job-b','module-b')]);const id=await a.secretAttempt({id:'db',purpose:'query',provider:'broker'});await b.operation({kind:'database',outcome:'success',database:{system:'postgres',database:'shop',principal:'reader',object:'orders',verb:'select'}});await a.secretResult(id,{id:'db',purpose:'query',provider:'broker'});await Promise.all([a.end(),b.end()]);assert.equal(r.errors,0n);await r.close();assert.equal(r.errors,0n,"planned shutdown became a false transport fault");await assert.rejects(()=>a.operation({kind:'secret',outcome:'attempt',secret:{id:'db',purpose:'query',provider:'broker'}}));assert.equal((await f.exit).code,0);});
test('uncertain or malformed acknowledgements permanently fail reporter without replay',async t=>{for(const mode of ['wrong-sequence','denied','drop','oversize','changed-sender'])await t.test(mode,async t=>{const f=await fixture(t,mode);const r=new Reporter(config(f.socket));try{await r.ready();await assert.rejects(r.begin('job','job','module'));await assert.rejects(r.ping());assert.ok(r.errors>=1n);}finally{await r.close();}});});
test('received rights close before rejection',async t=>{const f=await fixture(t,'rights');const r=new Reporter(config(f.socket));try{await r.ready();await assert.rejects(r.ping());assert.equal((await f.exit).code,0);assert.match(f.stdout(),/rights_closed/);}finally{await r.close();}});
test('timeout occurs in worker while event loop remains available',async t=>{const f=await fixture(t,'timeout');const r=new Reporter(config(f.socket,{timeout_ms:80}));let ticks=0;const timer=setInterval(()=>ticks++,5);try{await r.ready();ticks=0;await assert.rejects(r.ping());assert.ok(ticks>=2,'native wait blocked main event loop');}finally{clearInterval(timer);await r.close();}});
test('daemon credential mismatch and malformed challenge reject before any report',async t=>{for(const mode of ['uid','bad-hello'])await t.test(mode,async t=>{const f=await fixture(t,mode);const r=new Reporter(config(f.socket,mode==='uid'?{expected_daemon_uid:(process.geteuid()+1)>>>0}:{}));try{await assert.rejects(r.ready());}finally{await r.close();}});});

test('invalid local operation metadata permanently invalidates original work before success end',async t=>{
 const f=await fixture(t);const r=new Reporter(config(f.socket));
 try{await r.ready();const work=await r.begin('job','job','module');
  await assert.rejects(work.operation({kind:'secret',outcome:'attempt',secret:{id:'db',purpose:'query',provider:'broker',value:'never serialize this'}}));
  await assert.rejects(work.end('success'));await assert.rejects(r.ready());await assert.rejects(r.begin('job','fresh','module'));
  await r.close();assert.ok(r.errors>=1n);assert.match(f.stdout(),/begin_seen/);assert.doesNotMatch(f.stdout(),/end_seen/);
 }finally{await r.close();}
});
test('pending saturation fails all original work rather than permitting a clean success end',async t=>{
 const f=await fixture(t,'hold');const r=new Reporter(config(f.socket,{timeout_ms:300}));
 try{await r.ready();const work=await r.begin('job','job','module');
  const pending=Array.from({length:257},()=>r.ping().then(()=>true,()=>false));
  const results=await Promise.all(pending);assert.ok(results.every(value=>!value));
  await assert.rejects(work.end('success'));await assert.rejects(r.ready());await r.close();
  assert.ok(r.errors>=1n);assert.doesNotMatch(f.stdout(),/end_seen/);
 }finally{await r.close();}
});
test('enqueue-to-result deadline bounds queue wait and clears timers while joining worker',async t=>{
 const f=await fixture(t,'slow');const r=new Reporter(config(f.socket,{timeout_ms:180}));
 try{await r.ready();const work=await r.begin('job','job','module');const start=process.hrtime.bigint();
  const results=await Promise.all(Array.from({length:20},()=>r.ping().then(()=>true,()=>false)));
  const elapsed=Number(process.hrtime.bigint()-start)/1e6;
  assert.ok(results.some(value=>!value),'queued telemetry unexpectedly escaped deadline');
  assert.ok(elapsed<800,`queue exceeded bounded result latency: ${elapsed}ms`);
  await assert.rejects(work.end('success'));await r.close();assert.doesNotMatch(f.stdout(),/end_seen/);
 }finally{await r.close();}
});
test('request deadline includes startup wait and close clears outstanding deadlines',async()=>{
 const r=new Reporter(config('/tmp/xhelix-node-sdk-no-server.sock',{timeout_ms:200}));
 const pending=r.ping().then(()=>false,()=>true);const ready=r.ready().then(()=>false,()=>true);
 await Promise.all([r.close(),r.close()]);assert.equal(await pending,true);assert.equal(await ready,true);
 await new Promise(resolve=>setTimeout(resolve,230));assert.equal(r.errors,0n);
});

test('failure cancels a previously queued success end behind blocked native IO',async t=>{
 const f=await fixture(t,'hold');const r=new Reporter(config(f.socket,{timeout_ms:300}));
 try{await r.ready();const work=await r.begin('job','job','module');
  const ping=r.ping().then(()=>false,()=>true);const end=work.end('success').then(()=>false,()=>true);
  await new Promise(resolve=>setTimeout(resolve,30));
  await assert.rejects(work.operation({kind:'secret',outcome:'attempt',secret:{id:'db',purpose:'query',provider:'broker'}}));
  assert.equal(await ping,true);assert.equal(await end,true);await r.close();
  assert.match(f.stdout(),/ping_seen/);assert.doesNotMatch(f.stdout(),/end_seen/);
 }finally{await r.close();}
});
test('handoff returns opaque ack token and beginWithHandoff transmits it to an exact configured scope',async t=>{
 const source=await fixture(t),destination=await fixture(t);const a=new Reporter(config(source.socket));const targetScope={organization:'org',tenant:'tenant',application:'worker'};const b=new Reporter(config(destination.socket,{scope:targetScope}));t.after(async()=>{await a.close();await b.close();});
 await Promise.all([a.ready(),b.ready()]);const work=await a.begin('job','dispatch','api');const handoffToken=await work.handoff(targetScope);assert.equal(handoffToken,'0123456789abcdef0123456789abcdef');const child=await b.beginWithHandoff('job','process','worker-module',handoffToken);await child.end();await work.end();
 assert.match(source.stdout(),/handoff_seen/);assert.match(source.stdout(),/handoff_target_seen/);assert.match(destination.stdout(),/begin_seen/);assert.match(destination.stdout(),/begin_handoff_token_seen/);assert.equal(a.errors,0n);assert.equal(b.errors,0n);
});
test('handoff tokens and target scopes are validated before transport',async t=>{
 const f=await fixture(t);const r=new Reporter(config(f.socket));try{await r.ready();await assert.rejects(r.beginWithHandoff('job','job','module','0123'));await assert.rejects(r.ready());}finally{await r.close();}
});
