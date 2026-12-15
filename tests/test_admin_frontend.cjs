// Offline event/DOM simulation. Run actual application code, not a live server.
const vm = require('node:vm'), fs = require('node:fs'), assert = require('node:assert/strict');
const app = fs.readFileSync(process.argv[2], 'utf8'), bl = fs.readFileSync(process.argv[3], 'utf8');
const A='a'.repeat(64), B='b'.repeat(64), name='Example_Test', original='example.com\n', draft='other.example\n';
const busy={ok:false,lock_busy:true,operation_started:false,status_uncertain:false,recovery_required:false,retry_allowed:false,saved:false,created:false,deleted:false,restored:false,applied:false,reload_requested:false,reload_executed:false,error:'Bloqueio administrativo ocupado; operacao nao iniciada.'};
const response=(status,data)=>({status,ok:status>=200&&status<300,json:async()=>data});
function harness() {
    const dom=new Map(), store=new Map(), calls=[], notices=[];
    class Element {
        constructor(){this.hidden=false;this.disabled=false;this.open=false;this.value='';this.textContent='';this.dataset={};this.style={setProperty(){}};this.classList={add(){},remove(){},toggle(){}};this.events={};}
        addEventListener(n,f){(this.events[n]??=[]).push(f)}
        removeEventListener(n,f){this.events[n]=(this.events[n]||[]).filter(x=>x!==f)}
        async emit(n){for(const f of [...(this.events[n]||[])])await f({preventDefault(){}})}
        setAttribute(){} removeAttribute(){} append(){} appendChild(){} replaceChildren(){} focus(){} after(){} remove(){} replaceWith(){} reset(){}
        querySelector(){return null} querySelectorAll(){return []}
        showModal(){this.open=true;if(this===el('config-rollback-dialog'))queueMicrotask(()=>{this.open=false;this.returnValue='restore';const listeners=this.events.close||[];this.events.close=[];for(const f of listeners)f()})} close(){this.open=false}
    }
    const el=id=>{if(!dom.has(id))dom.set(id,new Element());return dom.get(id)};
    let reply=()=>response(503,busy);
    const ctx=vm.createContext({document:{getElementById:el,querySelector:el,querySelectorAll:()=>[],createDocumentFragment:()=>new Element(),createElement:()=>new Element(),body:new Element()},window:{location:{hash:'#dashboard'},addEventListener(){},confirm:()=>true},console:{error(){},log(){}},setInterval(){},setTimeout,clearTimeout,AbortSignal,AbortController,TextEncoder,localStorage:{getItem:k=>store.get(k)??null,setItem:(k,v)=>store.set(k,v),removeItem:k=>store.delete(k)},fetch:async(url,opts={})=>{if(opts.method==='POST'){calls.push([url,JSON.parse(opts.body)]);return reply(url)}if(url===`/api/ufdbguard/blacklists/${name}`)return response(200,{ok:true,name,configured:false,readonly:true,sha256:A,compiled_sha256:null,domains_count:1});return response(200,{ok:true,blacklists:[],total:0,readonly:true,content:original,sha256:A,path:'/fixture',lines:1,size_bytes:original.length})}});
    const run=s=>vm.runInContext(s,ctx);
    run(app);
    return {ctx,run,el,store,calls,Element,reply:f=>reply=f,notices};
}
async function configs(){
    for(const [service,p] of [['squid','squid'],['ufdbguard','ufdb']]){
        const h=harness(),{run,el,calls}=h;
        const staged=p==='squid'?'squidConfigStagedContent':'ufdbConfigDraftContent';
        run(`${p}ConfigOriginal=${JSON.stringify(original)};${p}ConfigOriginalSha256='${A}';${staged}=${JSON.stringify(draft)};${p}ConfigEditing=false;${p}ConfigPending=null;${p}ConfigOperationPending=false;${p==='squid'?`squidConfigStagedSha256='${A}'`:''}`);
        await el(`${p}-config-apply`).emit('click');
        assert.equal(calls.length,1);assert.match(calls[0][0],/\/save$/);assert.equal(run(staged),draft);assert.equal(run(`${p}ConfigOriginalSha256`),A);assert.match(el(`${p}-config-status`).textContent,/Gravação não iniciada/);
        // A confirmed save followed by busy apply must retain the new disk hash, not repeat save.
        h.reply(url=>url.endsWith('/save')?response(200,{ok:true,saved:true,sha256:B,applied:false}):response(503,busy));
        await el(`${p}-config-apply`).emit('click');assert.equal(calls.length,3);assert.match(calls[2][0],/\/apply$/);assert.equal(run(`${p}ConfigPendingApplySha256`),B);assert.equal(run(staged),null);assert.match(el(`${p}-config-status`).textContent,/Reload não iniciado/);
        // Test rollback status/restore contention without reloading the config or applying.
        run(`${p}ConfigPendingApplySha256=null;${p}ConfigOperationPending=false;${p}ConfigOriginalSha256='${B}'`);
        run(`${p}ConfigPanel.hidden=false`);
        assert.equal(run(`${p}ConfigPending`),null,`${service}: no request pending`);
        assert.equal(el(`${p}-config-rollback`).disabled,false,`${service}: rollback enabled after apply`);
        h.reply(()=>response(503,busy));
        await run(`runConfigRollback('${service}')`);assert.equal(calls.length,4);assert.match(el(`${p}-config-status`).textContent,/Consulta não iniciada/);
        assert.equal(el(`${p}-config-rollback`).disabled,false,`${service}: rollback enabled after busy status`);
        h.reply(url=>url.endsWith('/status')?response(200,{ok:true,available:true,sha256:B,previous_sha256:A}):response(503,busy));
        await run(`runConfigRollback('${service}')`);assert.equal(calls.length,6);assert.match(el(`${p}-config-status`).textContent,/Restauração não iniciada/);assert.equal(run(`${p}ConfigOriginalSha256`),B);
        console.log(`PASS config ${service}: busy save, apply, rollback e status; rascunho/hash preservados`);
    }
}
function blacklists(){
    const h=harness();
    // Expose lexical state only in the test VM; skip initial GET to control fixtures.
    const anchor='    void loadBlacklists();';assert.equal(bl.split(anchor).length,2);
    vm.runInContext(bl.replace(anchor,`globalThis.fixture={setEdit(configured){currentDetail={name:'${name}',sha256:'${A}',original:${JSON.stringify(original)},configured};editorActive=true;editorTextarea.value=${JSON.stringify(draft)};updateEditorInfo()}, state:()=>({editorActive,currentDetail,publishing}), deleteBlacklist, notice:()=>publicationNotice.textContent};`),h.ctx);
    return h;
}
async function blacklistCases(){
    const key='proxy-blacklist-pending-publication';
    for(const mode of ['create','local','configured','delete']){
        for(const [kind,status,data] of [['busy',503,busy],['inconsistent',503,{...busy,saved:true}],['wrong-status',422,busy],['uncertain',502,{ok:false,status_uncertain:true,error:'incerto'}],['recovery',503,{ok:false,recovery_required:true,error:'journal'}]]){
            const h=blacklists(),{el,ctx,store,calls}=h;h.reply(()=>response(status,data));
            if(mode==='create'){
                el('ufdb-blacklist-create-dialog').open=true;el('ufdb-create-name').value=name;el('ufdb-create-domains').value=draft;
                await el('ufdb-blacklist-create-form').emit('submit');
                assert.equal(el('ufdb-create-domains').value,draft);assert.equal(el('ufdb-create-name').value,name);assert.equal(el('ufdb-blacklist-create-dialog').open,true);
                assert.equal(el('ufdb-create-submit').disabled,kind!=='busy');
                assert.match(el('ufdb-create-status').textContent,kind==='busy'?/Criação não iniciada/:/Resultado não confirmado/);
            }else if(mode==='delete'){
                const button=new h.Element();await ctx.fixture.deleteBlacklist({name,configured:false,sha256:A,compilation_status:'apparently_current'},button);
                assert.equal(button.disabled,kind!=='busy');
                assert.match(ctx.fixture.notice(),kind==='busy'?/Exclusão não iniciada/:/Resultado não confirmado/);
            }else{
                ctx.fixture.setEdit(mode==='configured');await el('ufdb-blacklist-draft-save').emit('click');
                assert.equal(el('ufdb-blacklist-textarea').value,draft);assert.equal(ctx.fixture.state().currentDetail.sha256,A);assert.equal(ctx.fixture.state().editorActive,true);
                assert.equal(el('ufdb-blacklist-draft-save').disabled,kind!=='busy');
                assert.match(ctx.fixture.notice(),kind==='busy'?/Atualização não iniciada/:/Resultado não confirmado/);
            }
            assert.equal(calls.length,1);assert.equal(store.has(key),kind!=='busy');
        }
        console.log(`PASS blacklist ${mode}: 5 contratos; marcador e estado preservados`);
    }
}
(async()=>{const h=harness();h.ctx.busy=busy;assert.equal(h.run('isConfirmedAdminBusy(503,busy)'),true);for(const k of Object.keys(busy)){assert.equal(h.run(`isConfirmedAdminBusy(503, Object.fromEntries(Object.entries(busy).filter(([k])=>k!==${JSON.stringify(k)})))`),false)}assert.equal(h.run('isConfirmedAdminBusy(503,{...busy,extra:1})'),false);assert.equal(h.run('isConfirmedAdminBusy(503,{...busy,operation_started:0})'),false);console.log('PASS contrato estrito');await configs();await blacklistCases();console.log('PASS: frontend administrativo 7 grupos')})().catch(e=>{console.error(e);process.exitCode=1});
