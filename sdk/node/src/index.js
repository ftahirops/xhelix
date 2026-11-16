'use strict';
const {Worker}=require('node:worker_threads');
const path=require('node:path');
const crypto=require('node:crypto');
const c=require('./canonical');
const token=Symbol('execution');
class Execution{
 #owner;#id;#kind;#ended=false;
 constructor(secret,owner,id,kind){if(secret!==token)throw new TypeError('execution must be created by Reporter.begin');this.#owner=owner;this.#id=id;this.#kind=kind;}
 operation(input){if(this.#ended)return this.#owner._reject(new Error('execution already ended'));let normalized;try{normalized=c.operation(input);}catch(e){return this.#owner._reject(e);}return this.#owner._request('operation',{execution:this.#id,operation:normalized});}
 keepAlive(){if(this.#ended)return this.#owner._reject(new Error('execution already ended'));return this.#owner._request('heartbeat',{execution:this.#id});}
 handoff(targetScope){if(this.#ended)return this.#owner._reject(new Error('execution already ended'));let target;try{target=c.handoffScope(targetScope);}catch(e){return this.#owner._reject(e);}return this.#owner._request('handoff',{execution:this.#id,target}).then(result=>result.handoff_token);}
 async secretAttempt(secret){let id;try{id=crypto.randomBytes(16).toString('hex');}catch(e){return this.#owner._reject(e);}await this.operation({id,kind:'secret',outcome:'attempt',secret});return id;}
 secretResult(id,secret,outcome='success'){return this.operation({id,kind:'secret',outcome,secret});}
 async databaseAttempt(database){let id;try{id=crypto.randomBytes(16).toString('hex');}catch(e){return this.#owner._reject(e);}await this.operation({id,kind:'database',outcome:'attempt',database});return id;}
 databaseResult(id,database,outcome='success'){return this.operation({id,kind:'database',outcome,database});}
 end(outcome='success'){if(this.#ended)return this.#owner._reject(new Error('execution already ended'));if(!['success','error','canceled','unknown'].includes(outcome))return this.#owner._reject(new TypeError('invalid completion outcome'));this.#ended=true;return this.#owner._request('end',{execution:this.#id,outcome}).finally(()=>this.#owner._executionEnded());}
 endHTTP(response){if(this.#kind!=='request')return this.#owner._reject(new Error('HTTP completion requires a request handle'));if(this.#ended)return this.#owner._reject(new Error('execution already ended'));let http;try{http=c.httpResponse(response);}catch(e){return this.#owner._reject(e);}this.#ended=true;return this.#owner._request('end',{execution:this.#id,outcome:c.httpOutcome(http),http}).finally(()=>this.#owner._executionEnded());}
}
class Reporter{
 #worker;#ready;#pending=new Map();#next=0;#closed=false;#failure=null;#active=0;#errors=0n;#exit;#timeout;#abort=new Int32Array(new SharedArrayBuffer(4));
 constructor(config){if(process.platform!=='linux')throw new Error('runtime transport requires Linux');config=c.config(config);this.#timeout=config.timeout_ms;this.#ready=new Promise((resolve,reject)=>{this._readyResolve=resolve;this._readyReject=reject;});this.#ready.catch(()=>{});this.#worker=new Worker(path.join(__dirname,'worker.js'),{workerData:{config,abort:this.#abort.buffer}});this.#exit=new Promise(resolve=>this.#worker.once('exit',resolve));this.#worker.on('message',message=>{if(message.ready){if(!this.#closed&&!this.#failure)this._readyResolve();return;}if(message.fatal){this.#fail(new Error(message.fatal));return;}const item=this.#pending.get(message.id);if(!item)return;this.#pending.delete(message.id);clearTimeout(item.timer);if(message.error){const error=new Error(message.error);this.#fail(error);item.reject(error);}else if(process.hrtime.bigint()>=item.deadline){const error=new Error('runtime enqueue-to-result deadline exceeded');this.#fail(error);item.reject(error);}else item.resolve(message.result);});this.#worker.on('error',()=>this.#fail(new Error('runtime worker unavailable')));this.#worker.on('exit',()=>{if(!this.#closed)this.#fail(new Error('runtime worker exited'));});}
 #fail(error){if(this.#failure||this.#closed)return;this.#failure=error;Atomics.store(this.#abort,0,1);if(this.#errors<c.MAX_U64)this.#errors++;this._readyReject(error);for(const p of this.#pending.values()){clearTimeout(p.timer);p.reject(error);}this.#pending.clear();this.#worker.terminate().catch(()=>{});}
 _reject(error){this.#fail(error);return Promise.reject(error);}
 ready(){if(this.#closed)return Promise.reject(new Error('runtime reporter closed'));if(this.#failure)return Promise.reject(this.#failure);return this.#ready;}
 get errors(){return this.#errors;}
 _request(command,payload={}){if(this.#closed)return Promise.reject(new Error('runtime reporter closed'));if(this.#failure)return Promise.reject(this.#failure);if(this.#pending.size>=256)return this._reject(new Error('runtime pending operation limit'));if(this.#next>=Number.MAX_SAFE_INTEGER)return this._reject(new Error('local request sequence exhausted'));const id=++this.#next;const deadline=process.hrtime.bigint()+BigInt(this.#timeout)*1000000n;return new Promise((resolve,reject)=>{const timer=setTimeout(()=>this.#fail(new Error('runtime enqueue-to-result deadline exceeded')),this.#timeout);this.#pending.set(id,{resolve,reject,timer,deadline});this.#ready.then(()=>{if(!this.#pending.has(id)||this.#closed||this.#failure)return;try{this.#worker.postMessage({id,command,...payload,deadline_ns:deadline});}catch{this.#fail(new Error('runtime worker enqueue failed'));}},error=>this.#fail(error));});}
 async begin(kind,workflow,module){return this.#begin(kind,workflow,module,undefined);}
 async beginWithHandoff(kind,workflow,module,handoffToken){let checked;try{checked=c.hex(handoffToken,32,'handoff token');}catch(e){return this._reject(e);}return this.#begin(kind,workflow,module,checked);}
 async #begin(kind,workflow,module,handoffToken){try{if(!['request','job'].includes(kind))throw new TypeError('request or job context required');c.text(workflow,256,'workflow');c.text(module,256,'module');if(this.#active>=1024)throw new Error('active execution limit');}catch(e){return this._reject(e);}this.#active++;try{const result=await this._request('begin',{kind,workflow,module,...(handoffToken?{handoff_token:handoffToken}:{})});return new Execution(token,this,result.execution,kind);}catch(e){this.#active--;throw e;}}
 _executionEnded(){if(this.#active>0)this.#active--;}
 ping(){return this._request('ping');}
 async close(){if(this.#closed){await this.#exit;return;}this.#closed=true;Atomics.store(this.#abort,0,1);for(const p of this.#pending.values()){clearTimeout(p.timer);p.reject(new Error('runtime reporter closed'));}this.#pending.clear();this._readyReject(new Error('runtime reporter closed'));await this.#worker.terminate();await this.#exit;}
}
module.exports={Reporter,Execution};
