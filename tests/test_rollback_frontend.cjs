// Offline JS state/DOM simulation of app.js; no browser or server access.
const vm = require('node:vm'), fs = require('node:fs'), assert = require('node:assert/strict'), crypto = require('node:crypto');
const code = fs.readFileSync(process.argv[2], 'utf8');
const hash = s => crypto.createHash('sha256').update(s).digest('hex');
const A='original\n', B='modificado\n';
function harness(service) {
    const dom = new Map(), calls = []; let disk=B, previous=A, fail=false, modalChoice='cancel';
    class Element {
        constructor() { this.hidden=false; this.disabled=false; this.value=''; this.textContent=''; this.dataset={}; this.style={setProperty(){}}; this.classList={add(){},remove(){},toggle(){}}; this.events={}; }
        addEventListener(name,fn) { (this.events[name]??=[]).push(fn); }
        removeEventListener(name,fn) { this.events[name]=(this.events[name]||[]).filter(x=>x!==fn); }
        async emit(name) { for (const fn of [...(this.events[name]||[])]) await fn({preventDefault(){}}); }
        setAttribute(){} removeAttribute(){} append(){} replaceChildren(){} focus(){}
        showModal(){ this.open=true; queueMicrotask(()=>{this.open=false; this.returnValue=modalChoice; const listeners=this.events.close||[];this.events.close=[]; for(const fn of listeners)fn();}); }
    }
    const el=id=>{ if(!dom.has(id))dom.set(id,new Element()); return dom.get(id); };
    const ctx=vm.createContext({document:{getElementById:el,querySelectorAll:()=>[],createDocumentFragment:()=>new Element(),createElement:()=>new Element()},window:{location:{hash:'#dashboard'},addEventListener(){},confirm:()=>true},console:{error(){},log(){}},setInterval(){},setTimeout,clearTimeout,AbortSignal,AbortController,TextEncoder,fetch:async(url,opts)=>{
        let data={},status=200;
        if(url===`/api/${service}/config`)data={readonly:true,content:disk,sha256:hash(disk),path:'/fixture',lines:1,size_bytes:disk.length};
        else if(url.startsWith(`/api/${service}/config/`)){
            const action=url.split('/config/')[1],payload=JSON.parse(opts.body);calls.push([action,payload]);
            if(action==='rollback/status')data={ok:true,available:previous!==null,sha256:hash(disk),previous_sha256:previous===null?null:hash(previous)};
            else if(action==='rollback'){
                assert.equal(payload.expected_sha256,hash(disk));assert.equal(payload.previous_sha256,hash(previous));assert.equal(payload.confirm,true);
                if(fail){status=409;data={ok:false,error:'conflito'};}
                else{disk=previous;previous=null;data={ok:true,restored:true,saved:true,applied:false,sha256:hash(disk)};}
            }else if(action==='apply'){assert.equal(payload.expected_sha256,hash(disk));data={ok:true,applied:true,reload_succeeded:true,squid_active:true};}
            else throw Error('unexpected '+action);
        }
        return {ok:status===200,status,json:async()=>data};
    }});
    vm.runInContext(code,ctx);
    const run=s=>vm.runInContext(s,ctx);
    const p=service==='squid'?'squid':'ufdb',name=service==='squid'?'Squid':'Ufdb';
    return {run,el,calls,p,name,choose:v=>modalChoice=v,fail:v=>fail=v,disk:()=>disk,backup:()=>previous};
}
(async()=>{
    for(const service of ['squid','ufdbguard']){
        const h=harness(service), {run,el,calls,p,name}=h;
        await run(`load${name}Config()`);
        assert.equal(el(`${p}-config-rollback`).disabled,false);
        h.choose('cancel');await run(`runConfigRollback('${service}')`);assert.equal(h.disk(),B);assert.equal(calls.filter(x=>x[0]==='rollback').length,0);
        h.choose('restore');h.fail(true);await run(`runConfigRollback('${service}')`);assert.equal(h.disk(),B);assert.match(el(`${p}-config-status`).textContent,/não confirmada/);
        h.fail(false);await run(`runConfigRollback('${service}')`);assert.equal(h.disk(),A);assert.equal(h.backup(),null);assert.match(el(`${p}-config-status`).textContent,/Nenhum reload solicitado/);assert.equal(calls.filter(x=>x[0]==='apply').length,0);
        await run(`runConfigRollback('${service}')`);assert.equal(el('config-rollback-confirm').disabled,true);assert.equal(calls.filter(x=>x[0]==='rollback').length,2);
        // Simulate loss of the in-memory pending marker, as after a page reload.
        run(`${p}ConfigPendingApplySha256=null`);await run(`load${name}Config()`);assert.equal(el(`${p}-config-apply`).disabled,false);await el(`${p}-config-apply`).emit('click');assert.equal(calls.filter(x=>x[0]==='apply').length,1);
        run(`${p}ConfigEditing=true; ${p==='squid'?'updateSquidControlState()':'updateUfdbDraftControls()'}`);assert.equal(el(`${p}-config-rollback`).disabled,true);
        console.log(`${service}: cancelamento, conflito, restore sem reload, backup consumido, apply separado, bloqueio durante edicao OK`);
    }
})().catch(e=>{console.error(e);process.exitCode=1});
