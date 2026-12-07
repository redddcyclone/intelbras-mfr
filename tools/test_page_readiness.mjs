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
