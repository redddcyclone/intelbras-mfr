import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';

// Exercise the production readiness predicate in a minimal DOM model.
// This is not a real HA browser or a full installation test.
const source=readFileSync(new URL('../custom_components/intelbras_mfr/page.js',import.meta.url),'utf8');
const anchor='  const delay=()=>';
assert.equal(source.split(anchor).length,2);
const sandbox={window:{},HTMLElement:class {},customElements:{get(){},define(){}}};
vm.runInNewContext(source.replace(anchor,'  window.readiness=readyTree;\n'+anchor),sandbox);
const ready=sandbox.window.readiness;
const node=(localName,{shell=false,children=[],shadowChildren=[],initial=false,hidden=false}={})=>({
    localName,children,hidden,style:{display:''},_initialReady:initial,
    querySelector(){return null;},
    shadowRoot:{children:shadowChildren,childElementCount:shadowChildren.length,querySelector(){return shell?{}:null;}}
});
test('native tile with an empty internal card is ready once its own shell renders',()=>{
    const child=node('hui-placeholder-card');
    assert.equal(ready(node('hui-tile-card',{shell:true,shadowChildren:[child]}),true),true);
});
test('native button with no shell is not ready',()=>{
    assert.equal(ready(node('hui-button-card'),true),false);
});
test('an unfinished custom card is never considered ready',()=>{
    assert.equal(ready(node('intelbras-mfr-people-card'),true),false);
});
test('a completed hidden summary is ready without a rendered child',()=>{
    assert.equal(ready(node('intelbras-mfr-result-summary-card',{initial:true,hidden:true}),true),true);
});
test('vertical stack still checks nested children',()=>{
    assert.equal(ready(node('hui-vertical-stack-card',{shadowChildren:[node('intelbras-mfr-people-card')]}),true),false);
});


test('shared alert card resolves exactly supported preferences and model-specific failure label',()=>{
    const code=readFileSync(new URL('../custom_components/intelbras_mfr/alert-preferences-card.js',import.meta.url),'utf8');
    const anchor='  class MFRAlertPreferencesCard extends HTMLElement {';
    assert.equal(code.split(anchor).length,2);
    const context={window:{},HTMLElement:class {},customElements:{get(){},define(){}}};
    vm.runInNewContext(code.replace(anchor,'  window.alertResolve=resolve;\n'+anchor),context);
    const resolve=context.window.alertResolve;
    const keys=['jammed','tamper','repeated_failures','low_battery','battery_threshold','each_access'];
    const config={preference_keys:keys.slice(2)};
    const state=managed=>{
        const entities={},states={};
        for(const key of managed?keys.slice(2):keys){
            const id=(key==='battery_threshold'?'number.':'switch.')+key;
            entities[id]={platform:'intelbras_mfr',translation_key:managed&&key==='repeated_failures'?'alert_incorrect_credential':'alert_'+key};
            states[id]={state:'on',attributes:{configuration_kind:'alert_preference',preference_key:key}};
        }
        return {entities,states};
    };
    assert.equal(resolve(state(false),{}).length,6);
    assert.equal(resolve(state(true),config).length,4);
    assert.equal(resolve(state(true),{}),null);
    assert.equal(resolve(state(false),config),null);
    assert.equal(resolve(state(true),{preference_keys:['low_battery']}),null);
    const incomplete=state(true);delete incomplete.states['switch.each_access'];
    assert.equal(resolve(incomplete,config),null);
});


test('managed credential route accepts RFID only in verified managed projection',async()=>{
    const anchor='  window.IntelbrasMFRPageUI=';
    const context={window:{},HTMLElement:class {},customElements:{get(){},define(){}},URLSearchParams,setTimeout,clearTimeout};
    vm.runInNewContext(source.replace(anchor,'  window.guardRoute=guardRoute;\n'+anchor),context);
    const record='a'.repeat(32),profile='b'.repeat(32);
    const values={model_id:'LC0001',generation:0,display_truncated:false,registry_storage:{status:'verified'},
        users:[{id:5,profile_id:profile,status:'confirmed',generation:0,credentials:[{kind:'rfid',record_id:record,status:'confirmed',generation:0}]}]};
    const h={connected:true,user:{id:'admin',is_admin:true},callWS:async()=>({response:{available:true,state:'native',transmitted:false,values}})};
    assert.equal((await context.window.guardRoute('credential',h,'?record='+record)).allowed,true);
    assert.equal((await context.window.guardRoute('person',h,'?user=5&generation=0&profile='+profile)).allowed,true);
    values.model_id='4UYLTLTE';
    assert.equal((await context.window.guardRoute('credential',h,'?record='+record)).allowed,false);
    assert.equal((await context.window.guardRoute('credential',h,'?record='+record+'&record='+record)).allowed,false);
    h.user.is_admin=false;
    assert.equal((await context.window.guardRoute('credential',h,'?record='+record)).allowed,false);
});


test('managed enrollment uses the existing mode card and reads the managed projection without CBC registry_state',async()=>{
    const code=readFileSync(new URL('../custom_components/intelbras_mfr/local-forms.js',import.meta.url),'utf8');
    const defined=new Map(),profile='a'.repeat(32);
    const context={window:{},location:{search:'?user=5&generation=0&profile='+profile},URLSearchParams,
        HTMLElement:class {},customElements:{get:n=>defined.get(n),define:(n,c)=>defined.set(n,c)}};
    vm.runInNewContext(code,context);
    const Card=defined.get('intelbras-mfr-enrollment-mode-card');
    const row={id:5,generation:0,profile_id:profile,status:'confirmed',name:'Morador'};
    const response={available:true,state:'native',transmitted:false,values:{model_id:'LC0001',generation:0,display_truncated:false,registry_storage:{status:'verified'},users:[row]}};
    const fake={_config:{model_id:'LC0001'},_call:async name=>{assert.equal(name,'registry_projection_snapshot');return response;}};
    assert.equal(await Card.prototype._readTarget.call(fake),row);
    response.values.model_id='4UYLTLTE';
    await assert.rejects(Card.prototype._readTarget.call(fake),/registry unavailable/);
});

test('managed credential metadata targets the exact permanent identity',async()=>{
    const code=readFileSync(new URL('../custom_components/intelbras_mfr/local-forms.js',import.meta.url),'utf8');
    const defined=new Map();
    const context={window:{},HTMLElement:class {},customElements:{get:n=>defined.get(n),define:(n,c)=>defined.set(n,c)}};
    vm.runInNewContext(code,context);
    const Card=defined.get('intelbras-mfr-people-card');
    const u={profile_id:'a'.repeat(32),generation:2};
    const c={record_id:'b'.repeat(32),kind:'rfid',id:1,label:'Tag'};
    const target=Card.prototype._credentialTarget.call({},u,c);
    assert.equal(JSON.stringify(target),JSON.stringify({record_id:c.record_id,profile_id:u.profile_id,generation:2,kind:'rfid',slot:1,expected_label:'Tag'}));
});

test('intentionally hidden managed navigation is ready for operators',()=>{
    assert.equal(ready(node('intelbras-mfr-quick-navigation-card',{hidden:true,initial:true}),false),true);
    assert.equal(ready(node('intelbras-mfr-quick-navigation-card',{hidden:true,initial:false}),false),false);
});
test('managed pages require matching server model and role even for administrators',async()=>{
    const anchor='  window.IntelbrasMFRPageUI=';
    const context={window:{},HTMLElement:class {},customElements:{get(){},define(){}},URLSearchParams,setTimeout,clearTimeout};
    vm.runInNewContext(source.replace(anchor,'  window.guardRoute=guardRoute;\n'+anchor),context);
    const d={role:'admin',capabilities:{version:1,model_id:'LC0001'}};
    const h={connected:true,user:{id:'admin',is_admin:true},callWS:async()=>({response:d})};
    const guard=(kind)=>context.window.guardRoute(kind,h,'','LC0001');
    assert.equal((await guard('admin')).allowed,true);
    assert.equal((await guard('policy')).allowed,false);
    d.capabilities.model_id='4UYLTLTE';
    assert.equal((await guard('admin')).allowed,false);
    d.capabilities.model_id='LC0001';h.user.is_admin=false;d.role='operator';
    assert.equal((await guard('home')).allowed,true);
    assert.equal((await guard('admin')).allowed,false);
    d.role='viewer';
    assert.equal((await guard('home')).allowed,false);
});

test('enrollment unavailable sentinel is absent from valid model dropdowns and restored on lost state',()=>{
    const code=readFileSync(new URL('../custom_components/intelbras_mfr/local-forms.js',import.meta.url),'utf8');
    const defined=new Map();
    vm.runInNewContext(code,{window:{},HTMLElement:class {},customElements:{get:n=>defined.get(n),define:(n,c)=>defined.set(n,c)}});
    const Card=defined.get('intelbras-mfr-enrollment-mode-card');
    for(const model_id of ['4UYLTLTE','LC0001']){
        const values=['Digital','PIN',...(model_id==='LC0001'?['RFID']:[])];
        const select={options:values.map(value=>({value})),value:null,prepend(option){this.options.unshift(option);option.parentNode=this;}};
        const placeholder={value:'',disabled:true,parentNode:null,remove(){if(this.parentNode){this.parentNode.options=this.parentNode.options.filter(o=>o!==this);this.parentNode=null;}}};
        const fake={_config:{model_id},_select:select,_unavailableOption:placeholder};
        const apply=mode=>Card.prototype._setModeOption.call(fake,mode);
        apply('');
        assert.deepEqual(select.options.map(o=>o.value),['',...values]);
        assert.equal(select.value,'');
        assert.equal(placeholder.disabled,true);
        for(const mode of values){
            apply(mode);
            assert.deepEqual(select.options.map(o=>o.value),values);
            assert.equal(select.value,mode);
        }
        apply(null);apply(null);
        assert.deepEqual(select.options.map(o=>o.value),['',...values]);
        apply('PIN');
        assert.deepEqual(select.options.map(o=>o.value),values);
        assert.equal(select.value,'PIN');
        if(model_id==='4UYLTLTE'){apply('RFID');assert.equal(select.value,'');}
    }
});


test('managed temporal and enrollment notices distinguish disabled, disconnected and pending gates in both languages',()=>{
    for(const [file,anchor] of [['temporary-card-app.js','  class IntelbrasMFRTemporaryCard extends HTMLElement {'],
        ['local-forms.js','  class EnrollmentModeCard extends HTMLElement {']]){
        const code=readFileSync(new URL('../custom_components/intelbras_mfr/'+file,import.meta.url),'utf8');
        assert.equal(code.split(anchor).length,2);
        const context={window:{},HTMLElement:class {},customElements:{get(){},define(){}}};
        vm.runInNewContext(code.replace(anchor,'  window.notice=managedReadinessNotice;\n'+anchor),context);
        const notice=context.window.notice;
        for(const [reason,pt,en] of [
            ['transmission_disabled','Controle da fechadura desativado.','Lock control is disabled.'],
            ['communication_unavailable','Comunicação indisponível. Confira a conexão.','Communication unavailable. Check the connection.'],
            ['operation_pending','Aguarde a conclusão ou revisão da operação pendente.','Wait for completion or review of the pending operation.'],
            [undefined,'Operação indisponível no momento.','Operation currently unavailable.'],
            ['unknown','Operação indisponível no momento.','Operation currently unavailable.']]){
            assert.equal(notice(reason,(pt,en)=>pt),pt);
            assert.equal(notice(reason,(pt,en)=>en),en);
        }
    }
});


test('lock tile preserves telemetry and custom names without showing disabled commands',()=>{
    const anchor='  const settingsNames=';
    const context={window:{},HTMLElement:class {},customElements:{get(){},define(){}}};
    vm.runInNewContext(source.replace(anchor,'  window.tileConfig=tileConfig;\n'+anchor),context);
    const config={type:'tile',entity:'lock.mfr',name_from_entity:true,features:[{type:'lock-commands'}],grid_options:{rows:2}};
    const attrs={friendly_name:'Intelbras MFR 7000 MFR 7000',mfr_control_enabled:false};
    const h={states:{'lock.mfr':{state:'locked',attributes:attrs}},entities:{}};
    const disabled=context.window.tileConfig(config,h);
    assert.equal(disabled.name,'MFR 7000');
    assert.equal(disabled.features,undefined);
    assert.equal(disabled.grid_options.rows,1);
    assert.equal(config.grid_options.rows,2);
    attrs.mfr_control_enabled=true;
    const enabled=context.window.tileConfig(config,h);
    assert.equal(enabled.features.length,1);
    h.entities['lock.mfr']={name:'Entrada'};
    assert.equal(context.window.tileConfig(config,h).name,'Entrada');
});
