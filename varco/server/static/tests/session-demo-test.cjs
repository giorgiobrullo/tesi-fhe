/* No server/socket. Exercise browser controller with real Response streams and a minimal DOM. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
const app = fs.readFileSync(path.join(root, 'session-demo.js'), 'utf8');
const qr = fs.readFileSync(path.join(root, 'qr.js'), 'utf8');
class Element {
  constructor(tag='div') { this.tagName=tag; this.textContent=''; this.className=''; this.hidden=false; this.children=[]; this.attributes={}; this.listeners={}; }
  appendChild(node) { this.children.push(node); return node; }
  replaceChildren(...nodes) { this.children=nodes; }
  setAttribute(key,value) { this.attributes[key]=String(value); }
  addEventListener(key,fn) { this.listeners[key]=fn; }
  set innerHTML(_) { throw new Error('Unsafe innerHTML use'); }
}
async function settle() { for(let i=0;i<6;i++) await new Promise(setImmediate); }
function harness(initialToken, responses=[]) {
  const ids = Object.fromEntries([...html.matchAll(/id="([^"]+)"/g)].map(m=>[m[1],new Element()]));
  ids['session-content'].hidden=true;ids['entry-state'].hidden=true;
  const requests=[],history=[],copied=[],timers=new Map(),events={};let serial=0;
  const document={hidden:false,title:'Varco',getElementById:id=>{assert(ids[id],id);return ids[id];},createElement:tag=>new Element(tag),createElementNS:(_,tag)=>new Element(tag),createDocumentFragment:()=>new Element('fragment'),addEventListener:(key,fn)=>{events[key]=fn;}};
  const context={document,location:{hash:initialToken ? '#token='+initialToken : '',origin:'https://example.com',pathname:'/demo'},history:{replaceState:(_,__,url)=>history.push(url)},navigator:{clipboard:{writeText:async value=>copied.push(value)}},URL,URLSearchParams,Intl,Date,Array,Number,String,TextDecoder,Uint8Array,AbortController,console,
    setTimeout:(fn,ms)=>{const id=++serial;timers.set(id,{fn,ms});return id;},clearTimeout:id=>timers.delete(id),setInterval:()=>++serial,
    fetch:async (url,options)=>{requests.push({url,options});const next=responses.shift();if(next instanceof Error)throw next;if(next===undefined)throw new Error('No response');return new Response(typeof next==='object'?JSON.stringify(next.body):next,{status:next.status||200,headers:{'content-type':'application/json'}});},addEventListener:(key,fn)=>{events[key]=fn;}};
  context.window=context;context.globalThis=context;
  vm.createContext(context);vm.runInContext(qr,context);vm.runInContext(app,context);
  return {ids,requests,history,copied,timers,events,context,poll:async()=>{const pair=[...timers].find(([,value])=>value.ms===2500);assert(pair,'poll scheduled');timers.delete(pair[0]);await pair[1].fn();await settle();}};
}
const observer='O'.repeat(43), invite='I'.repeat(43);
function snapshot(overrides={}) { return {room_id:'room-1',name:'Sessione di prova',closed:false,gallery_version:2,members:[{member_id:'host',device_name:'iPhone',role:'host',approved:true,key_ready:true,synced_version:2,ready:true}],gallery:[{identity_id:'p1',name:'Anna'}],pending:[],events:[{kind:'evaluation',message:'Richiesta elaborata',time:1700000000,duration_ms:1234}],invite:{room_id:'room-1',invite,expires_at:Date.now()/1000+120},...overrides}; }
(async()=>{
  let checks=0;
  let h=harness('');await settle();assert.equal(h.requests.length,0);assert.equal(h.ids['entry-title'].textContent,'Apri la demo dall’app');assert.deepEqual(h.history,['/demo']);checks++;
  h=harness(observer,[{body:snapshot()}]);await settle();assert.equal(h.requests[0].url,'/session/demo');assert.equal(h.requests[0].options.headers.Authorization,'Bearer '+observer);assert.equal(h.requests[0].options.redirect,'error');assert.equal(h.ids['ready-count'].textContent,'1');assert.equal(h.ids['invite-active'].hidden,false);assert.equal(h.ids['invite-qr'].children[0].tagName,'svg');checks++;
  await h.ids['copy-invite'].listeners.click();assert.equal(h.copied[0],'https://example.com/#varco-invite='+invite);assert(!h.copied[0].includes(observer));checks++;
  h=harness(observer,[{body:snapshot({name:'<script>alert(1)</script>',gallery:[{identity_id:'p1',name:'<img src=x onerror=alert(1)>'}]})}]);await settle();assert.equal(h.ids['room-name'].textContent,'<script>alert(1)</script>');assert.equal(h.ids.gallery.children[0].children[0].children[1].textContent,'<img src=x onerror=alert(1)>');checks++;
  h=harness(observer,[{body:snapshot({invite:{room_id:'room-1',invite,expires_at:1}})}]);await settle();assert.equal(h.ids['invite-active'].hidden,true);assert.match(h.ids['invite-empty'].textContent,/scaduto/);checks++;
  h=harness(observer,[{body:snapshot()},{status:401,body:{error:'revoked'}}]);await settle();await h.poll();assert.equal(h.ids['session-content'].hidden,true);assert.equal(h.ids['entry-title'].textContent,'Sessione non disponibile');assert.equal(h.ids['invite-active'].hidden,true);checks++;
  h=harness(observer,[{body:snapshot()},new Error('network')]);await settle();await h.poll();assert.equal(h.ids['session-content'].hidden,false);assert.match(h.ids.notice.textContent,/ultimo aggiornamento/);assert.equal(h.ids['invite-active'].hidden,true);checks++;
  h=harness(observer,[{body:snapshot({closed:true})}]);await settle();assert.equal(h.ids['session-status'].textContent,'Conclusa');assert.equal(h.ids['ready-count'].textContent,'0');assert.equal(h.ids['invite-active'].hidden,true);assert(![...h.timers.values()].some(v=>v.ms===2500));checks++;
  h=harness(observer,[{body:snapshot({members:[{device_name:'Guest',approved:true,key_ready:true,synced_version:1,ready:true}],invite:null})}]);await settle();assert.equal(h.ids['ready-count'].textContent,'0');assert.equal(h.ids['session-status'].textContent,'Sincronizzazione');checks++;
  h=harness(observer,[{body:snapshot({events:[{kind:'evaluating',message:'Elaborazione cifrata in corso'}]})},{body:snapshot()}]);await settle();assert.equal(h.ids['session-status'].textContent,'Verifica in corso');assert.equal(h.ids['connection-text'].textContent,'Collegato');await h.poll();assert.equal(h.ids['session-status'].textContent,'Pronta');checks++;
  h=harness(observer,[{body:snapshot()}]);await settle();h.events.pagehide();assert.equal(h.ids['session-content'].hidden,true);assert.equal(h.ids['invite-active'].hidden,true);checks++;
  h=harness(observer,[{body:{junk:'x'.repeat(2*1024*1024)}}]);await settle();assert.equal(h.ids['entry-title'].textContent,'Connessione non riuscita');checks++;
  console.log(checks+' demo controller checks passed (no sockets, real Response streams).');
})().catch(error=>{console.error(error);process.exitCode=1;});
