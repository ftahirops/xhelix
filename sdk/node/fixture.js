#!/usr/bin/env node
'use strict';
const c=require('./src/canonical');
const {Reporter}=require('./src');
async function main(){const chunks=[];let size=0;for await(const b of process.stdin){size+=b.length;if(size>65536)throw new Error('fixture input exceeds limit');chunks.push(b);}const input=c.parse(Buffer.concat(chunks));if(input.mode==='sign'){const result=c.sign(input.frame,input.signer,c.key(input.seed));process.stdout.write(c.stringify(result.signed)+'\n');return;}if(input.mode!=='session')throw new Error('unsupported fixture mode');const reporter=new Reporter(input.config);try{await reporter.ready();const handle=await reporter.begin('job',input.workflow,input.module);const secret=input.violation===true?{id:'db/admin',purpose:'dump',provider:'broker'}:{id:'db/reader',purpose:'query',provider:'broker'};const id=await handle.secretAttempt(secret);await handle.secretResult(id,secret);await handle.end('success');process.stdout.write('{"ok":true,"reports":4}\n');}finally{await reporter.close();}}
main().catch(()=>{process.stderr.write('Node runtime fixture failed\n');process.exitCode=1;});
