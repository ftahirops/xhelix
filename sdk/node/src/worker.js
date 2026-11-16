'use strict';
const {parentPort,workerData}=require('node:worker_threads');
const path=require('node:path');
const crypto=require('node:crypto');
const c=require('./canonical');
const native=require(path.join(__dirname,'..','build','packet.node'));
let socket=null,closed=false,sequence=0n,session='',cfg,key;
const active=new Map();
const abort=new Int32Array(workerData.abort);
function stop(){closed=true;active.clear();if(socket){native.close(socket);socket=null;}}
function identity(input){c.object(input,['socket','node_id','boot_id','scope','generation','process','signer','seed','expected_daemon_uid','timeout_ms'],'config');const proc=c.processRef(input.process);if(proc.pid!==process.pid)throw new Error('runtime process PID must match actual sender');return {socket:c.text(input.socket,107,'socket'),node_id:c.text(input.node_id,128,'node id'),boot_id:c.text(input.boot_id,36,'boot id'),scope:c.scope(input.scope),generation:c.u64(input.generation,'generation',false),process:proc,signer:c.text(input.signer,128,'signer'),uid:c.integer(input.expected_daemon_uid,0,0xffffffff,'daemon uid'),timeout:c.integer(input.timeout_ms===undefined?2000:input.timeout_ms,1,10000,'timeout')};}
function reply(id,result,error){parentPort.postMessage({id,result,error});}
try{cfg=identity(workerData.config);key=c.key(workerData.config.seed);const connected=native.open(cfg.socket,cfg.uid,cfg.timeout);socket=connected.handle;const hello=c.parse(connected.hello);c.object(hello,['version','session','max_frame'],'hello');if(hello.version!==1n||hello.max_frame!==65536n)throw new Error('invalid runtime challenge');session=c.text(hello.session,32,'session');if(!/^[0-9a-fA-F]{32}$/u.test(session))throw new Error('invalid session');parentPort.postMessage({ready:true});}catch{stop();parentPort.postMessage({fatal:'runtime connection or source configuration unavailable'});parentPort.close();}
parentPort.on('message',message=>{
 if(message.command==='close'){stop();reply(message.id,{closed:true});parentPort.close();return;}
 if(closed||Atomics.load(abort,0)!==0){stop();reply(message.id,null,'runtime reporter unavailable; construct a new reporter explicitly');return;}
 try{
  if(typeof message.deadline_ns!=='bigint'||process.hrtime.bigint()>=message.deadline_ns)throw new Error('queued report deadline exceeded');
  if(sequence===c.MAX_U64)throw new Error('sequence exhausted');const next=sequence+1n;let context={id:'',begin_sequence:0n,kind:'',workflow:'',module:''};let stage=message.command;
  if(stage==='begin'){if(active.size>=1024)throw new Error('active execution limit');context={id:crypto.randomBytes(16).toString('hex'),begin_sequence:next,kind:message.kind,workflow:message.workflow,module:message.module};}
  else if(stage!=='ping'){context=active.get(message.execution);if(!context)throw new Error('original execution unavailable');}
  const frame={node_id:cfg.node_id,boot_id:cfg.boot_id,scope:cfg.scope,generation:cfg.generation,process:cfg.process,session,sequence:next,event_boot_ns:native.bootNS(),stage,context};
  if(stage==='operation')frame.operation=message.operation;
  if(stage==='handoff')frame.handoff_target=message.target;
  if(stage==='begin'&&message.handoff_token!==undefined)frame.handoff_token=message.handoff_token;
  if(stage==='end'){frame.end_outcome=message.outcome;if(message.http)frame.http=message.http;}
  const signed=c.sign(frame,cfg.signer,key);const remaining=message.deadline_ns-process.hrtime.bigint();if(remaining<=0n||Atomics.load(abort,0)!==0)throw new Error('queued report canceled or deadline exceeded');const timeout=Math.min(cfg.timeout,Number((remaining+999999n)/1000000n));const ack=c.parse(native.exchange(socket,signed.raw,timeout));if(process.hrtime.bigint()>=message.deadline_ns)throw new Error('report result deadline exceeded');c.object(ack,['sequence','accepted','error','handoff_token'],'acknowledgement');
  if(ack.sequence!==next||ack.accepted!==true||(ack.error!==undefined&&typeof ack.error!=='string'))throw new Error('report rejected or acknowledgement uncertain');
  if(stage==='handoff'){if(ack.handoff_token===undefined)throw new Error('handoff acknowledgement missing token');ack.handoff_token=c.hex(ack.handoff_token,32,'handoff token');}else if(ack.handoff_token!==undefined)throw new Error('unexpected handoff token in acknowledgement');
  sequence=next;if(stage==='begin')active.set(context.id,context);if(stage==='end')active.delete(context.id);
  reply(message.id,stage==='begin'?{execution:context.id}:stage==='handoff'?{handoff_token:ack.handoff_token}:{accepted:true});
 }catch{stop();reply(message.id,null,'runtime delivery failed or acknowledgement uncertain; execution cannot be replayed');}
});
