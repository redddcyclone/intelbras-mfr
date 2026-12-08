/* Read the verified Registry through the administrator service. Only the
 * attributes requested by the shipped template are embedded in its context. */
(() => {
const registryEvent='intelbras_mfr_projection_changed';
const registryLiteral=value=>{
  if(value===null||value===undefined)return 'none';
  if(typeof value==='string')return "'"+Array.from(value,c=>'\\U'+c.codePointAt(0).toString(16).padStart(8,'0')).join('')+"'";
  if(typeof value==='boolean')return value?'true':'false';
  if(typeof value==='number'&&Number.isFinite(value))return String(value);
  if(Array.isArray(value))return '['+value.map(registryLiteral).join(', ')+']';
  if(typeof value==='object')return '{'+Object.entries(value).map(([k,v])=>registryLiteral(k)+': '+registryLiteral(v)).join(', ')+'}';
  throw Error('Valor de registro inválido');
};
const readRegistry=async h=>{
  const r=await h.callWS({type:'call_service',domain:'intelbras_mfr',service:'registry_projection_snapshot',service_data:{},return_response:true});
  const d=r?.response??r?.service_response??r;
  if(d?.available!==true||d.state!=='native'||d.transmitted!==false||typeof d.registry_state!=='string'||!/^\d+$/.test(d.registry_state)||d.values?.registry_storage?.status!=='verified'||!Number.isSafeInteger(d.values.generation)||d.values.generation<0)throw Error('Registro indisponível');
  return d;
};
const enrollmentEN={"O cadastro foi cancelado.":"Enrollment was cancelled.","Este PIN já está cadastrado. Escolha outro PIN.":"This PIN is already registered. Choose another PIN.","O PIN tem uma quantidade de dígitos inválida. Confira o tamanho e tente novamente.":"The PIN has an invalid number of digits. Check its length and try again.","Os PINs digitados não coincidem. Digite a mesma senha nas duas etapas.":"The PINs do not match. Enter the same PIN in both steps.","Nenhum PIN foi digitado antes da confirmação.":"No PIN was entered before confirmation.","A leitura da digital foi encerrada antes de concluir o cadastro. Complete todas as leituras antes de confirmar.":"Fingerprint scanning ended before enrollment was complete. Complete all scans before confirming.","A fechadura não conseguiu cadastrar a digital. O motivo específico não foi identificado. Confira o leitor e tente novamente.":"The lock could not enroll the fingerprint. Check the reader and try again. The specific reason is unknown.","O cadastro foi encerrado sem ser concluído.":"Enrollment ended without completion.","Não foi possível concluir o cadastro. O motivo específico não foi identificado.":"Could not complete enrollment. The specific reason is unknown.","Tipo de acesso":"Credential type","Indisponível":"Unavailable","Digital":"Fingerprint","PIN":"PIN","Iniciar cadastro":"Start enrollment","Pessoa indisponível":"Person unavailable","Disponível somente para administrador conectado.":"Available only to a connected administrator.","Salvando…":"Saving…","Tipo de acesso indisponível.":"Credential type unavailable.","Aguarde o cadastro em andamento.":"Wait for enrollment to finish.","Atualização indisponível. Recarregue a página.":"Updates unavailable. Reload the page.","Não foi possível carregar o tipo de acesso.":"Could not load the credential type.","Limite de 100 digitais atingido. Exclua uma digital para cadastrar outra.":"The limit of 100 fingerprints has been reached. Delete a fingerprint to enroll another.","Limite de 100 PINs pessoais atingido. Exclua um PIN para cadastrar outro.":"The limit of 100 personal PINs has been reached. Delete a PIN to enroll another.","Não foi possível iniciar. Volte à pessoa e confira se há outro cadastro em andamento.":"Could not start enrollment. Return to the person and check whether another enrollment is in progress.","Escolha não confirmada. Confira a modalidade atual.":"Selection not confirmed. Check the current credential type.","Iniciar cadastro?":"Start enrollment?","Consultando resultados…":"Loading results…","Não foi possível carregar os dados.":"Could not load data.","Não foi possível carregar os dados. Confira a conexão.":"Could not load data. Check the connection.","Confira o resultado do cadastro antes de sair.":"Check the enrollment result before leaving.","O cadastro foi concluído antes do cancelamento.":"Enrollment completed before cancellation.","Não foi possível verificar o cadastro. Aguarde antes de sair.":"Could not verify enrollment. Wait before leaving.","Aguarde o início do cadastro para cancelar.":"Wait for enrollment to start before cancelling.","O cadastro em andamento será cancelado. Deseja continuar?":"The current enrollment will be cancelled. Continue?","Cancelar cadastro?":"Cancel enrollment?","Cancelar cadastro":"Cancel enrollment","Aguarde o encerramento do cadastro.":"Wait for enrollment to end.","Não foi possível cancelar agora. Aguarde o encerramento ou confira a fechadura.":"Could not cancel now. Wait for enrollment to end or check the lock.","Cancelamento solicitado…":"Cancellation requested…"};
const enrollmentEnglish=h=>!/^pt(?:[-_]|$)/i.test(h?.locale?.language||h?.language||'pt-BR');
const enrollmentText=(h,m)=>enrollmentEnglish(h)&&Object.hasOwn(enrollmentEN,m)?enrollmentEN[m]:m;
const registryPrefix=(d,fields,h)=>{
  if(!Array.isArray(fields)||!fields.every(k=>typeof k==='string'&&Object.hasOwn(d.values,k)))throw Error('Registro incompleto');
  if(fields.includes('users')&&!Array.isArray(d.values.users))throw Error('Inventário inválido');
  const values=Object.fromEntries(fields.map(k=>[k,d.values[k]]));
  if(typeof values.enrollment_failure_message==='string')values.enrollment_failure_message=enrollmentText(h,values.enrollment_failure_message);
  return '{% set mfr_registry_state = '+registryLiteral(d.registry_state)+' %}\n{% set mfr_registry = '+registryLiteral(values)+' %}\n';
};
/* Session-local form controls. No HA entity writes or network calls on input. */
(() => {
  const domain='intelbras_mfr';
  const localEN={"Volume":"Volume","Aplicar volume":"Apply volume","Controle da fechadura desativado.":"Lock control disabled.","Ajuste indisponível no momento.":"Adjustment currently unavailable.","Ajustar volume (0 a 5)":"Adjust volume (0 to 5)","Volume desconhecido. Selecione um valor.":"Unknown volume. Select a value.","Volume atualizado.":"Volume updated.","Não foi possível confirmar o ajuste de volume. Confira a fechadura.":"Could not confirm the volume adjustment. Check the lock.","Não foi possível ajustar o volume.":"Could not adjust the volume.","Aplicando volume…":"Applying volume…","Carregando…":"Loading…","Disponível somente para administrador conectado.":"Available to connected administrators only.","Recarregar":"Reload","Atualizar":"Refresh","Descartar alterações não salvas?":"Discard unsaved changes?","Selecione":"Select","Processando…":"Processing…","Não foi possível carregar. Tente recarregar.":"Could not load. Try reloading.","Atualização da seleção indisponível. Recarregue a página.":"Selection update unavailable. Reload the page.","Revisão presencial":"In-person review","Confirmar revisão":"Confirm review","Não foi possível consultar a confirmação. Recarregue.":"Could not retrieve the confirmation. Reload the page.","Nenhuma revisão disponível.":"No review available.","Confirme somente após verificar a fechadura.":"Confirm only after checking the lock.","Você conferiu pessoalmente o resultado na fechadura?":"Have you personally checked the result on the lock?","Revisão solicitada. Confira o resultado.":"Review requested. Check the result.","Confirmação recusada. Confira o resultado antes de repetir.":"Confirmation rejected. Check the result before retrying."};
  const localEnglish=h=>!/^pt(?:[-_]|$)/i.test(h?.locale?.language||h?.language||'pt-BR');
  // Event contains no names, IDs or draft values. Re-read through guarded service.
  const selectionWatch=(card,h,refresh)=>{
    const connection=h?.connected&&h.user?.is_admin&&h.user.id?h.connection:null;
    const key=h?.user?.id;
    if(!card.isConnected)return;
    if(card._selectionConnection===connection&&card._selectionUser===key)return;
    selectionStop(card);card._selectionConnection=connection;card._selectionUser=key;
    refresh(false);
    if(!connection||!card.isConnected)return;
    const token=card._selectionToken;
    if(typeof connection.subscribeEvents!=='function'){refresh(false);card._initialReady=true;return;}
    Promise.resolve().then(()=>connection.subscribeEvents(()=>{
      if(card.isConnected&&token===card._selectionToken)refresh(true);
    },'intelbras_mfr_selection_changed')).then(unsub=>{
      if(token!==card._selectionToken||!card.isConnected){unsub();return;}
      card._selectionUnsub=unsub;refresh(true);
    }).catch(()=>{if(token===card._selectionToken&&card.isConnected){refresh(false);card._initialReady=true;}});
  };
  const selectionStop=card=>{card._selectionToken=(card._selectionToken||0)+1;card._selectionConnection=undefined;card._selectionUser=undefined;
    const unsub=card._selectionUnsub;card._selectionUnsub=null;if(unsub)Promise.resolve().then(()=>unsub()).catch(()=>{});};

  const el=(tag,text)=>{const node=document.createElement(tag);if(text!==undefined)node.textContent=text;return node;};
  const volumeOk=v=>Number.isInteger(v)&&v>=0&&v<=5;
  Object.assign(localEN,{'Ajustar volume (0 a 3)':'Adjust volume (0 to 3)',
    'Autorização remota':'Remote authorization','Consultar autorização':'Inspect authorization',
    'Registrar autorização':'Register authorization','Adotar autorização anterior':'Adopt previous authorization',
    'Renovar autorização':'Renew authorization','Recuperar autorização':'Recover authorization',
    'Confirmar controle encerrado':'Confirm control is idle','Autorização válida até':'Authorization valid until',
    'Consulte a autorização antes de continuar.':'Inspect authorization before continuing.',
    'Operação solicitada. Aguarde a confirmação.':'Operation requested. Await confirmation.',
    'Operação em andamento ou aguardando revisão.':'Operation in progress or awaiting review.',
    'Não foi possível confirmar. Confira o estado antes de repetir.':'Could not confirm. Check status before retrying.',
    'Autorização não cadastrada':'Authorization not registered','Autorização expirada':'Authorization expired',
    'Autorização válida':'Authorization valid','Revisão necessária':'Review required',
    'Novas autorizações gerenciadas solicitam validade de 365 dias.':'New managed authorizations request a validity of 365 days.',
    'A nova autorização pode substituir a autorização anterior da fechadura. Confirme que possui outra forma de acesso.':'New authorization may replace the previous lock authorization. Confirm alternate entry is available.',
    'Confirme que a autorização anterior está válida.':'Confirm the previous authorization is valid.',
    'Confirme que não existe controle em andamento na fechadura.':'Confirm no lock control is in progress.',
    'Renovar a autorização atual?':'Renew the current authorization?',
    'A entrega Zigbee não confirma por si só o ajuste.':'Zigbee delivery alone does not confirm the adjustment.'});
  const managedFormOk=d=>d?.model_id==='LC0001'&&d.transmitted===false&&bindingOk(d.binding)&&Array.isArray(d.actions)&&d.actions.every(a=>typeof a==='string')&&typeof d.busy==='boolean'&&(d.reported_volume===null||Number.isInteger(d.reported_volume)&&d.reported_volume>=0&&d.reported_volume<=3);
  const bindingOk=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
  class LocalForm extends HTMLElement {
    constructor(){super();this.attachShadow({mode:'open'});this._epoch=0;this._busy=false;this._data=null;this._value=null;this._notice='';}
    setConfig(){if(!this._rendered)this._render();}
    getCardSize(){return 3;}
    _t(message){return localEnglish(this._hass)?localEN[message]||message:message;}
    _label(tag,message){const node=el(tag,this._t(message));this._labels.push([node.firstChild,message]);return node;}
    _translateLabels(){for(const [node,message] of this._labels||[])if(node)node.nodeValue=this._t(message);}
    get _allowed(){return !!(this._hass?.connected&&this._hass.user?.is_admin&&this._hass.user.id);}
    set hass(hass){const before=this._hass;this._hass=hass;
      if(!before||before.connected!==hass.connected||before.connection!==hass.connection||before.user?.id!==hass.user?.id||before.user?.is_admin!==hass.user?.is_admin){
        this._epoch++;this._busy=false;this._data=null;this._value=null;this._notice='';this._render();if(this.isConnected&&this._allowed&&!this._usesSelection)this._load();
      }else if(localEnglish(before)!==localEnglish(hass)){this._translateLabels();this._refresh();}
    }
    _watchSelection(){if(this._usesSelection)selectionWatch(this,this._hass,ok=>{this._epoch++;this._busy=false;this._data=null;this._value=null;this._notice=ok?'':'Atualização da seleção indisponível. Recarregue a página.';this._render();if(ok&&this._allowed)this._load();});}
    connectedCallback(){this._render();this._watchSelection();if(this._allowed&&!this._data&&!this._busy&&!this._usesSelection)this._load();}
    disconnectedCallback(){selectionStop(this);this._epoch++;this._busy=false;this._data=null;this._value=null;}
    async _call(service,data={}){const result=await this._hass.callWS({type:'call_service',domain,service,service_data:data,return_response:true});return result?.response??result?.service_response??result;}
    async _task(fn,error){if(!this._allowed||this._busy)return;const epoch=this._epoch;const current=()=>epoch===this._epoch&&this._allowed&&this.isConnected;
      this._busy=true;this._notice='';this._refresh();try{await fn(current);}catch(e){if(current())this._notice=error;}finally{if(current()){this._busy=false;this._render();}}}
    async _load(){const epoch=this._epoch;if(!this._allowed||this._busy)return;await this._task(async current=>{const data=await this._call(this._readService);if(current()){this._accept(data);this._notice='';}},'Não foi possível carregar. Tente recarregar.');if(epoch===this._epoch&&this.isConnected)this._initialReady=true;}
    _render(){this._rendered=true;const card=el('ha-card'),style=el('style',`ha-card{padding:16px;display:grid;gap:12px}h3,p{margin:0}label{display:grid;gap:6px;font-size:14px}input,button{font:inherit;color:var(--primary-text-color);box-sizing:border-box;min-width:0}input[type=text],button{background:var(--card-background-color);border:1px solid var(--divider-color);border-radius:8px;padding:9px}input[type=range]{width:100%;accent-color:var(--primary-color)}button{cursor:pointer}button:disabled{opacity:.5;cursor:default}.actions{display:flex;flex-wrap:wrap;gap:8px}.primary{background:var(--primary-color);color:var(--text-primary-color,white)}.notice{font-size:13px;color:var(--secondary-text-color)}.notice:empty{display:none}input:focus,button:focus-visible{outline:2px solid var(--primary-color);outline-offset:2px}`);
      this._view={};this._labels=[];card.append(this._label('h3',this._title));if(!this._allowed){card.append(this._label('p','Disponível somente para administrador conectado.'));this.shadowRoot.replaceChildren(style,card);return;}
      if(this._data)this._build(card);
      const actions=el('div');actions.className='actions';const reload=this._label('button','Atualizar');reload.type='button';reload.addEventListener('click',async()=>{if(!this._dirty()||await window.IntelbrasMFRPageUI.confirm(this,this._t('Descartar alterações não salvas?')))this._load();});this._view.reload=reload;if(!this._data&&!this._busy) {actions.append(reload);}
      if(this._data){const submit=this._label('button',this._action);submit.type='button';submit.className='primary';submit.addEventListener('click',()=>this._submit());this._view.submit=submit;actions.append(submit);}
      if(actions.childElementCount)card.append(actions);const notice=el('p');notice.className='notice';notice.setAttribute('role','status');this._view.notice=notice;card.append(notice);this.shadowRoot.replaceChildren(style,card);this._refresh();
    }
    _refresh(){const v=this._view||{};if(v.reload)v.reload.disabled=this._busy;if(v.input)v.input.disabled=this._busy;if(v.submit)v.submit.disabled=this._busy||!this._canSubmit();if(v.output)v.output.textContent=this._value===null?this._t('Selecione'):String(this._value);if(v.notice)v.notice.textContent=this._t(this._busy?'Processando…':this._notice||this._hint());}
    _change(value){if(!this._busy){this._value=value;this._notice='';this._refresh();}}
  }
  class VolumeFormCard extends LocalForm {
    get _readService(){return this._managed?'managed_control_form_read':'volume_form_read';}get _title(){return 'Volume';}get _action(){return 'Aplicar volume';}
    _accept(data){if(this._managed){if(!managedFormOk(data))throw Error('invalid response');this._data=data;this._value=data.reported_volume;return;}if(!data||data.source!=='native_volume'||data.diagnostic_only!==true)throw Error('invalid response');this._data=data;this._value=volumeOk(data.reported_volume)?data.reported_volume:null;}
    _dirty(){return !!this._data&&this._value!==this._data.reported_volume;}
    _canSubmit(){if(this._managed)return managedFormOk(this._data)&&this._dirty()&&Number.isInteger(this._value)&&this._value>=0&&this._value<=3&&this._data.actions.includes('volume.set');return !!this._data&&this._dirty()&&volumeOk(this._value)&&bindingOk(this._data.binding)&&this._data.allow_transmit===true&&this._data.operations_idle===true&&this._data.busy===false&&this._data.legacy_present===false;}
    _hint(){if(!this._data)return '';if(this._managed)return this._data.actions.includes('volume.set')?'':'Ajuste indisponível no momento.';if(!this._data.allow_transmit)return 'Controle da fechadura desativado.';if(!bindingOk(this._data.binding)||!this._data.operations_idle||this._data.busy||this._data.legacy_present)return 'Ajuste indisponível no momento.';return '';}
    setConfig(c){this._managed=c.model_id==='LC0001';this._volumeEntity=c.entity;super.setConfig();}
    connectedCallback(){super.connectedCallback();if(this._managed&&!this._poll)this._poll=setInterval(()=>this._pollSettings(),2000);}
    disconnectedCallback(){clearInterval(this._poll);this._poll=null;super.disconnectedCallback();}
    set hass(h){const before=this._hass?.states?.[this._volumeEntity]?.state;super.hass=h;const now=h.states?.[this._volumeEntity]?.state;if(before!==now&&this.isConnected&&this._allowed&&!this._busy&&(!this._dirty()||!this._data?.binding))this._load();}
    async _pollSettings(){
      if(!this.isConnected||!this._allowed||this._busy||this._pollReading||this._dirty())return;
      const epoch=this._epoch,prior=this._data;this._pollReading=true;
      try{
        const fresh=await window.IntelbrasMFRPageUI.readTimeout(this._call(this._readService));
        if(epoch!==this._epoch||!this.isConnected||!this._allowed||this._busy||this._dirty()||this._data!==prior)return;
        if(!managedFormOk(fresh))throw Error('invalid response');
        if(fresh.binding!==prior?.binding){this._accept(fresh);this._render();}
      }catch(_){if(epoch===this._epoch&&this.isConnected&&!this._busy&&!this._dirty()&&this._data===prior){this._data=null;this._value=null;this._render();}}
      finally{this._pollReading=false;}
    }
    _build(card){const label=this._label('label',this._managed?'Ajustar volume (0 a 3)':'Ajustar volume (0 a 5)'),input=el('input'),output=el('output');input.type='range';input.min='0';input.max=this._managed?'3':'5';input.step='1';input.value=String(this._value??0);const update=()=>this._change(Number(input.value));input.addEventListener('input',update);input.addEventListener('change',update);input.addEventListener('click',update);this._view.input=input;this._view.output=output;label.append(input,output);card.append(label);if(this._value===null)card.append(this._label('p','Volume desconhecido. Selecione um valor.'));}
    async _submit(){if(this._managed)return this._submitManaged();if(this._busy||!this._canSubmit())return;const volume=this._value,binding=this._data.binding,previous=this._data.reported_volume;if(!this.isConnected||!this._allowed||this._busy||this._data?.binding!==binding||this._value!==volume)return;
      this._applying=true;try{await this._task(async current=>{let confirmed=false;try{const response=await window.IntelbrasMFRPageUI.readTimeout(this._call('volume_form_apply',{volume,binding}),8000);if(!current())return;if(response?.requested!==true||response.volume!==volume)throw Error('request');const end=Date.now()+12000;while(current()&&Date.now()<end){const fresh=await window.IntelbrasMFRPageUI.readTimeout(this._call('volume_form_read'));if(!current())return;if(fresh?.source==='native_volume'&&fresh.diagnostic_only===true&&fresh.reported_volume===volume){this._accept(fresh);this._notice='Volume atualizado.';confirmed=true;break;}await new Promise(r=>setTimeout(r,500));}if(!confirmed&&current())throw Error('timeout');}catch(e){if(current()){try{const fresh=await window.IntelbrasMFRPageUI.readTimeout(this._call('volume_form_read'));if(current()&&fresh?.source==='native_volume')this._data=fresh;}catch(_){}if(current()){this._value=previous;this._notice='Não foi possível confirmar o ajuste de volume. Confira a fechadura.';if(this._data?.reported_volume!==previous)this._value=this._data.reported_volume;}}}},'Não foi possível ajustar o volume.');}finally{this._applying=false;this._refresh();}}
    async _submitManaged(){
      if(this._busy||!this._canSubmit())return;
      const level=this._value,binding=this._data.binding;
      this._applying=true;
      try{await this._task(async current=>{
        let confirmed=false;
        try{
          const req=await window.IntelbrasMFRPageUI.readTimeout(this._call('managed_volume_form_apply',{level,binding}),8000);
          if(!current()||!/^[a-f0-9]{32}$/.test(req?.operation_id||''))throw Error('request');
          const end=Date.now()+15000;
          while(current()&&Date.now()<end){
            const fresh=await window.IntelbrasMFRPageUI.readTimeout(this._call('managed_control_form_read'));
            if(!current())return;
            if(!managedFormOk(fresh))throw Error('response');
            this._data=fresh;
            if(fresh.operation?.operation_id===req.operation_id&&fresh.volume_confirmed===true&&fresh.reported_volume===level){this._accept(fresh);this._notice='Volume atualizado.';confirmed=true;break;}
            await new Promise(r=>setTimeout(r,500));
          }
        }finally{if(current()&&!confirmed){this._value=this._data?.reported_volume??null;this._data=null;this._notice='Não foi possível confirmar o ajuste de volume. Confira a fechadura.';}}
      },'Não foi possível confirmar o ajuste de volume. Confira a fechadura.');}finally{this._applying=false;this._refresh();}
    }
    _refresh(){super._refresh();if(this._busy&&this._view?.notice)this._view.notice.textContent=this._t(this._applying?'Aplicando volume…':'Carregando…');}

  }
  class AuthorizationFormCard extends LocalForm {
    setConfig(c){if(c?.model_id!=='LC0001')throw Error('unsupported model');super.setConfig();}
    get _readService(){return 'managed_control_form_read';}
    get _title(){return 'Autorização remota';}
    get _action(){return 'Consultar autorização';}
    _accept(d){if(!managedFormOk(d))throw Error('invalid response');this._data=d;if(!d.actions.includes(this._value))this._value=d.actions.includes('authorization.inspect')?'authorization.inspect':null;}
    _dirty(){return false;}
    _canSubmit(){return !!this._data?.actions.includes(this._value);}
    _hint(){return this._data?.busy?'Operação em andamento ou aguardando revisão.':!this._data?.authorization?'Consulte a autorização antes de continuar.':'';}
    connectedCallback(){super.connectedCallback();if(!this._poll)this._poll=setInterval(()=>VolumeFormCard.prototype._pollSettings.call(this),3000);}
    disconnectedCallback(){clearInterval(this._poll);this._poll=null;super.disconnectedCallback();}
    _build(card){
      const d=this._data,auth=d.authorization,labels={'authorization.inspect':'Consultar autorização','authorization.register':'Registrar autorização','authorization.adopt':'Adotar autorização anterior','authorization.renew':'Renovar autorização','authorization.recover':'Recuperar autorização','authorization.resume':'Confirmar controle encerrado'};
      const status={unregistered:'Autorização não cadastrada',registered:'Autorização válida',expired:'Autorização expirada',pending:'Revisão necessária',control_pending:'Revisão necessária',review_required:'Revisão necessária'};
      card.append(this._label('p',status[auth?.state]||'Consulte a autorização antes de continuar.'),this._label('p','Novas autorizações gerenciadas solicitam validade de 365 dias.'));
      card.append(el('p',localEnglish(this._hass)?(d.automatic_renewal?'Automatic renewal enabled':'Automatic renewal disabled'):(d.automatic_renewal?'Renovação automática ativada':'Renovação automática desativada')));
      if(auth?.expires_at){const date=new Date(auth.expires_at*1000);card.append(el('p',this._t('Autorização válida até')+' '+date.toLocaleString(localEnglish(this._hass)?'en-GB':'pt-BR')));}
      const select=el('select');select.style.cssText='font:inherit;padding:8px;background:var(--card-background-color);color:var(--primary-text-color)';
      for(const op of d.actions.filter(op=>op.startsWith('authorization.'))){const opt=el('option',this._t(labels[op]));opt.value=op;select.append(opt);}
      select.value=this._value||'';select.onchange=()=>{this._value=select.value;this._refresh();};this._view.input=select;card.append(select);
      if(d.operation?.operation?.startsWith('authorization.'))card.append(el('p',this._t('Operação em andamento ou aguardando revisão.')+' · '+d.operation.state));
    }
    _refresh(){super._refresh();if(this._view?.submit)this._view.submit.textContent=this._t({'authorization.inspect':'Consultar autorização','authorization.register':'Registrar autorização','authorization.adopt':'Adotar autorização anterior','authorization.renew':'Renovar autorização','authorization.recover':'Recuperar autorização','authorization.resume':'Confirmar controle encerrado'}[this._value]||'Consultar autorização');}
    async _submit(){
      if(!this._canSubmit()||this._busy)return;
      const op=this._value,binding=this._data.binding,auth=this._data.authorization,payload={operation:op,binding};
      const message={'authorization.register':'A nova autorização pode substituir a autorização anterior da fechadura. Confirme que possui outra forma de acesso.',
        'authorization.recover':'A nova autorização pode substituir a autorização anterior da fechadura. Confirme que possui outra forma de acesso.',
        'authorization.adopt':'Confirme que a autorização anterior está válida.',
        'authorization.resume':'Confirme que não existe controle em andamento na fechadura.',
        'authorization.renew':'Renovar a autorização atual?'}[op];
      if(['authorization.register','authorization.recover'].includes(op))payload.confirmation='OWNER_APPROVED_REPLACE_REMOTE_AUTHORIZATION';
      if(op==='authorization.adopt')payload.confirmation='OWNER_VERIFIED_LEGACY_AUTHORIZATION';
      if(op==='authorization.recover')payload.expected_operation_id=auth.registration_operation_id;
      if(op==='authorization.resume'){payload.confirmation='OWNER_VERIFIED_CONTROL_IDLE';payload.expected_operation_id=auth.control_operation_id;}
      const epoch=this._epoch;
      if(message&&!await window.IntelbrasMFRPageUI.confirm(this,this._t(message)))return;
      if(epoch!==this._epoch||!this.isConnected||!this._allowed||this._busy||this._data?.binding!==binding||this._value!==op)return;
      await this._task(async current=>{
        const req=await window.IntelbrasMFRPageUI.readTimeout(this._call('managed_authorization_form_apply',payload),8000);
        if(!current())return;
        if(!/^[a-f0-9]{32}$/.test(req?.operation_id||''))throw Error('request');
        const fresh=await this._call('managed_control_form_read');
        if(current()){this._accept(fresh);this._notice='Operação solicitada. Aguarde a confirmação.';}
      },'Não foi possível confirmar. Confira o estado antes de repetir.');
    }
  }
  if(!customElements.get('intelbras-mfr-authorization-form-card'))customElements.define('intelbras-mfr-authorization-form-card',AuthorizationFormCard);
  Object.assign(localEN,{
    'Operações pendentes':'Pending operations','Nenhuma operação pendente.':'No pending operation.',
    'Operação sem confirmação':'Unconfirmed operation','Finalização no Z2M pendente':'Z2M finalization pending',
    'Revisão de inatividade pendente':'Inactivity review pending','Restauração física preparada':'Physical factory reset prepared',
    'Reconciliação da restauração pendente':'Factory reset reconciliation pending','Aguardando janela de segurança':'Waiting for safety window',
    'Consultar evidência existente':'Retrieve existing evidence','Cancelar cadastro':'Cancel enrollment',
    'Confirmar ausência de efeito':'Confirm no effect','Confirmar inatividade':'Confirm inactivity',
    'Finalizar reconciliação':'Finalize reconciliation','Revisar operação ausente no Z2M':'Review missing Z2M operation',
    'Preparar restauração física':'Prepare physical reset','Confirmar restauração física':'Confirm physical reset',
    'Consultar resultado da restauração':'Retrieve reset result','Reconciliar restauração':'Reconcile reset',
    'Solicitação enviada. Aguarde a atualização.':'Request sent. Await status update.',
    'Aguarde até':'Wait until','Operações bloqueadas enquanto não houver confirmação.':'Operations blocked pending confirmation.',
    'Confirme somente se verificou presencialmente que esta operação não alterou a fechadura.':'Confirm only if you verified in person that this operation did not change the lock.',
    'Confirme somente se verificou que a senha não funciona mais na fechadura.':'Confirm only if you verified the password no longer works on the lock.',
    'Confirme que não houve efeito na fechadura e que a operação correspondente não existe no Z2M.':'Confirm there was no effect on the lock and the corresponding operation does not exist in Z2M.',
    'Preparar o bloqueio administrativo para uma restauração física? Nenhuma restauração será transmitida. Tenha outra forma de acesso.':'Prepare the administrative fence for a physical reset? No reset will be transmitted. Have alternate access.',
    'Confirme somente após restaurar fisicamente a fechadura e verificar que os acessos anteriores foram apagados. O registro local será reiniciado; o histórico será preservado.':'Confirm only after physically resetting the lock and verifying that previous credentials were erased. The local registry will reset; history is preserved.',
    'Cancelar o cadastro atual na fechadura?':'Cancel current enrollment on the lock?'});
  const recoveryActions={
    replay:['Consultar evidência existente','managed_operation_replay'],
    cancel:['Cancelar cadastro','managed_enrollment_cancel','Cancelar o cadastro atual na fechadura?','OWNER_APPROVED'],
    review_no_effect:['Confirmar ausência de efeito','managed_operation_review','Confirme somente se verificou presencialmente que esta operação não alterou a fechadura.','OWNER_VERIFIED_NO_EFFECT'],
    review_inactive:['Confirmar inatividade','managed_operation_review','Confirme somente se verificou que a senha não funciona mais na fechadura.','OWNER_VERIFIED_INACTIVE_CREDENTIAL'],
    reconcile:['Finalizar reconciliação','managed_operation_reconcile'],
    missing_mailbox:['Revisar operação ausente no Z2M','managed_operation_missing_mailbox','Confirme que não houve efeito na fechadura e que a operação correspondente não existe no Z2M.','OWNER_VERIFIED_NO_MAILBOX_EFFECT'],
    inactive_reconcile:['Finalizar reconciliação','managed_inactive_reconcile'],
    reset_prepare:['Preparar restauração física','managed_reset_prepare','Preparar o bloqueio administrativo para uma restauração física? Nenhuma restauração será transmitida. Tenha outra forma de acesso.','OWNER_APPROVED_PREPARE_FACTORY_RESET'],
    reset_verify:['Confirmar restauração física','managed_reset_verify','Confirme somente após restaurar fisicamente a fechadura e verificar que os acessos anteriores foram apagados. O registro local será reiniciado; o histórico será preservado.','OWNER_VERIFIED_FACTORY_RESET'],
    reset_result:['Consultar resultado da restauração','managed_reset_result'],
    reset_reconcile:['Reconciliar restauração','managed_reset_reconcile','Confirme somente após restaurar fisicamente a fechadura e verificar que os acessos anteriores foram apagados. O registro local será reiniciado; o histórico será preservado.','OWNER_VERIFIED_FACTORY_RESET']
  };
  const recoveryPhases={idle:'Nenhuma operação pendente.',uncertain:'Operação sem confirmação',mailbox_pending:'Finalização no Z2M pendente',inactive_pending:'Revisão de inatividade pendente',reset_prepared:'Restauração física preparada',reset_pending:'Reconciliação da restauração pendente',settling:'Aguardando janela de segurança'};
  const recoveryOk=d=>d?.model_id==='LC0001'&&d.transmitted===false&&Number.isSafeInteger(d.generation)&&d.generation>=0&&/^0x[0-9a-f]{16}$/.test(d.ieee_addr)&&Object.hasOwn(recoveryPhases,d.phase)&&Array.isArray(d.actions)&&d.actions.every(a=>Object.hasOwn(recoveryActions,a))&&(d.target===null||/^[a-f0-9]{32}$/.test(d.target?.id||''));
  class ConfirmationFormCard extends LocalForm {
    setConfig(config){this._managed=config.model_id==='LC0001'&&config.kind==='managed_recovery';if(!this._managed&&!['enrollment','credential','user','policy'].includes(config.kind))throw Error('Confirmação inválida');this._kind=config.kind;this._confirmationAction=config.action;this._reviewOnly=config.review_only===true;super.setConfig();}
    get _title(){return this._managed?'Operações pendentes':'Revisão presencial';}get _action(){return this._managed?(recoveryActions[this._value]?.[0]||'Atualizar'):'Confirmar revisão';}
    connectedCallback(){super.connectedCallback();if(this._managed&&!this._poll)this._poll=setInterval(()=>this._pollRecovery(),2000);}
    disconnectedCallback(){clearInterval(this._poll);this._poll=null;super.disconnectedCallback();}
    _acceptRecovery(d){if(!recoveryOk(d))throw Error('invalid response');this._data=d;if(!d.actions.includes(this._value))this._value='';}
    async _pollRecovery(){
      if(!this._allowed||!this.isConnected||this._busy||this._readingRecovery)return;
      const epoch=this._epoch,prior=this._data;this._readingRecovery=true;
      try{
        const d=await window.IntelbrasMFRPageUI.readTimeout(this._call('managed_recovery_dashboard_snapshot'));
        if(epoch!==this._epoch||!this.isConnected||!this._allowed||this._busy||this._data!==prior)return;
        if(JSON.stringify(d)!==JSON.stringify(prior)){this._acceptRecovery(d);this._render();}
      }catch(_){if(epoch===this._epoch&&this.isConnected&&!this._busy&&this._data===prior){this._data=null;this._value='';this._render();}}
      finally{this._readingRecovery=false;}
    }
    _buildRecovery(card){
      const d=this._data;card.append(this._label('p',recoveryPhases[d.phase]));
      if(d.target?.label)card.append(el('p',d.target.label));
      if(d.wait_until)card.append(el('p',this._t('Aguarde até')+' '+new Date(d.wait_until*1000).toLocaleTimeString()));
      if(!d.actions.length&&d.phase!=='idle')card.append(this._label('p','Operações bloqueadas enquanto não houver confirmação.'));
      if(!d.actions.length)return;
      const select=el('select');select.style.cssText='font:inherit;padding:8px;color:var(--primary-text-color);background:var(--card-background-color)';
      const placeholder=el('option',this._t('Selecione'));placeholder.value='';select.append(placeholder);
      for(const a of d.actions){const opt=el('option',this._t(recoveryActions[a][0]));opt.value=a;select.append(opt);}
      select.value=this._value||'';select.onchange=()=>{this._value=select.value;this._refresh();};this._view.input=select;card.append(select);
    }
    async _submitRecovery(){
      if(!this._canSubmit()||this._busy)return;
      const d=this._data,a=this._value,entry=recoveryActions[a],epoch=this._epoch;
      const current=()=>epoch===this._epoch&&this.isConnected&&this._allowed&&this._data===d&&this._value===a&&!this._busy;
      if(entry[2]&&!await window.IntelbrasMFRPageUI.confirm(this,this._t(entry[2])))return;
      if(!current())return;
      const payload={};
      if(a==='reset_prepare'||a==='reset_verify'){payload.ieee_addr=d.ieee_addr;payload.expected_generation=d.generation;if(a==='reset_verify')payload.preparation_id=d.target.id;}
      else if(a==='reset_result'||a==='reset_reconcile')payload.reset_id=d.target.id;
      else if(a==='inactive_reconcile')payload.review_id=d.target.id;
      else payload.operation_id=d.target.id;
      if(entry[3])payload.confirmation=entry[3];
      await this._task(async valid=>{
        try{
          await window.IntelbrasMFRPageUI.readTimeout(this._call(entry[1],payload),12000);
          if(valid())this._notice='Solicitação enviada. Aguarde a atualização.';
        }finally{if(valid()){this._data=null;this._value='';}}
      },'Não foi possível confirmar. Confira o estado antes de repetir.');
      await this._pollRecovery();
    }
    _refresh(){super._refresh();if(this._managed&&this._view?.submit)this._view.submit.textContent=this._t(this._action);}
    get _usesSelection(){return !this._managed&&this._kind!=='enrollment';}
    set hass(hass){super.hass=hass;this._watchSelection();}
    async _load(){if(this._managed){await this._pollRecovery();if(this.isConnected)this._initialReady=true;return;}if(!this._kind||this._busy||!this._allowed)return;const epoch=this._epoch;this._data=null;this._value='';await this._task(async current=>{const data=await this._call('confirmation_form_read',{kind:this._kind});if(current()){if(data?.kind!==this._kind||data.transmitted!==false||typeof data.available!=='boolean'||typeof data.label!=='string'||typeof data.phrase!=='string'||(data.available&&(!bindingOk(data.binding)||!data.phrase)))throw Error('invalid response');this._data=data;this._value='';}},'Não foi possível consultar a confirmação. Recarregue.');if(epoch===this._epoch&&this.isConnected)this._initialReady=true;}
    _dirty(){return !this._managed&&typeof this._value==='string'&&this._value.length>0;}
    _canSubmit(){if(this._managed)return recoveryOk(this._data)&&this._data.actions.includes(this._value);return !!this._data?.available&&bindingOk(this._data.binding)&&(!this._reviewOnly||this._data.phrase==='REVISEI');}
    _hint(){if(this._managed)return '';return this._data&&!this._canSubmit()?'Nenhuma revisão disponível.':'Confirme somente após verificar a fechadura.';}
    _build(card){if(this._managed)return this._buildRecovery(card);if(this._canSubmit())card.append(el('p',this._data.label));}
    _render(){super._render();this.hidden=this._reviewOnly&&!this._canSubmit();this.style.display=this.hidden?'none':'';}
    async _submit(){if(this._managed)return this._submitRecovery();if(!this._canSubmit())return;const binding=this._data.binding,value=this._data.phrase;if(!await window.IntelbrasMFRPageUI.confirm(this,this._t('Você conferiu pessoalmente o resultado na fechadura?')))return;if(!this.isConnected||!this._allowed||this._data?.binding!==binding||this._data?.phrase!==value)return;await this._task(async current=>{const response=await this._call('confirmation_form_save',{kind:this._kind,binding,value});if(current()){if(response?.kind!==this._kind||response.saved!==true||response.transmitted!==false)throw Error('invalid response');const actions={enrollment:'review_enrollment',policy:'review_user_policy_edit'};if(this._confirmationAction===actions[this._kind])await this._hass.callService('intelbras_mfr',this._confirmationAction,{});if(current()){this._data={...this._data,binding:null};this._value='';this._notice='Revisão solicitada. Confira o resultado.';}}},'Confirmação recusada. Confira o resultado antes de repetir.');}
  }
  if(!customElements.get('intelbras-mfr-confirmation-form-card'))customElements.define('intelbras-mfr-confirmation-form-card',ConfirmationFormCard);
  if(!customElements.get('intelbras-mfr-volume-form-card'))customElements.define('intelbras-mfr-volume-form-card',VolumeFormCard);
})();

/* Selection uses the administrator-bound API rather than entity state. */
(() => {
  // Event contains no names, IDs or draft values. Re-read through guarded service.
  const selectionWatch=(card,h,refresh,events=['intelbras_mfr_selection_changed'])=>{
    const connection=h?.connected&&h.user?.is_admin&&h.user.id?h.connection:null;
    const key=h?.user?.id;
    if(!card.isConnected)return;
    if(card._selectionConnection===connection&&card._selectionUser===key&&card._watchEvents===events.join(','))return;
    selectionStop(card);card._selectionConnection=connection;card._selectionUser=key;card._watchEvents=events.join(',');
    refresh(false);
    if(!connection||!card.isConnected)return;
    const token=card._selectionToken;
    if(typeof connection.subscribeEvents!=='function'){refresh(false);card._initialReady=true;return;}
    (async()=>{const unsubs=[];try{for(const event of events){const unsub=await connection.subscribeEvents(()=>{
      if(card.isConnected&&token===card._selectionToken)refresh(true);
    },event);if(token!==card._selectionToken||!card.isConnected){unsub();for(const fn of unsubs)fn();return;}unsubs.push(unsub);}
    card._selectionUnsub=()=>{for(const fn of unsubs)fn();};refresh(true);
    }catch(e){for(const fn of unsubs)fn();if(token===card._selectionToken&&card.isConnected){refresh(false);card._initialReady=true;}}})();
  };
  const selectionStop=card=>{card._selectionToken=(card._selectionToken||0)+1;card._selectionConnection=undefined;card._selectionUser=undefined;
    const unsub=card._selectionUnsub;card._selectionUnsub=null;if(unsub)Promise.resolve().then(()=>unsub()).catch(()=>{});};

  if(customElements.get('intelbras-mfr-registry-gate-card'))return;
  class RegistryGate extends HTMLElement {
    constructor(){super();this.attachShadow({mode:'open'});this._seq=0;}
    setConfig(c){if(!['enrollment_profile_pending','enrollment_credential_pending','enrollment_review_required'].includes(c.attribute)||!['on','off'].includes(c.expected)||!c.card)throw Error('Condição inválida');this._config=c;this._clear();if(this.isConnected){selectionStop(this);this._watch();}}
    getCardSize(){return this._card?.getCardSize?.()||1;}
    getGridOptions(){return this._config?.grid_options||this._card?.getGridOptions?.()||{};}
    set hass(h){this._h=h;this._watch();if(this._card)this._card.hass=h;}
    connectedCallback(){this._watch();}
    disconnectedCallback(){selectionStop(this);this._clear();}
    _clear(){this._seq++;this._card=null;this.inert=true;this.style.display='none';this.shadowRoot.replaceChildren();}
    _watch(){if(!this._config)return;selectionWatch(this,this._h,ok=>{if(!ok){this._clear();return;}this._seq++;this.inert=true;this._load();},[registryEvent]);}
    async _load(){const seq=this._seq,h=this._h,c=this._config;const current=()=>seq===this._seq&&this.isConnected&&this._h?.connected&&this._h.user?.is_admin&&this._h.user.id===h?.user?.id&&c===this._config;
      try{const d=await readRegistry(h);if(!current())return;if(d.values.enrollment_interlocks_ready!==true||d.values[c.attribute]!==c.expected){this._clear();this._initialReady=true;return;}
        if(this._card){this._card.hass=this._h;this.inert=false;this.style.display='';this._initialReady=true;return;}
        const helpers=await window.loadCardHelpers();const card=await helpers.createCardElement(c.card);if(!current())return;this._card=card;card.hass=this._h;this.shadowRoot.replaceChildren(card);this.inert=false;this.style.display='';this._initialReady=true;
      }catch(e){if(current()){this._clear();this._initialReady=true;}}}
  }
  if(!customElements.get('intelbras-mfr-registry-gate-card'))customElements.define('intelbras-mfr-registry-gate-card',RegistryGate);

})();

(() => {
  const TAG='intelbras-mfr-enrollment-mode-card', domain='intelbras_mfr';
  if(customElements.get(TAG))return;
  const valid=m=>['Digital','PIN'].includes(m);
  const managedReadinessNotice=(reason,tr)=>{
    switch(reason){
      case 'transmission_disabled':return tr('Controle da fechadura desativado.','Lock control is disabled.');
      case 'communication_unavailable':return tr('Comunicação indisponível. Confira a conexão.','Communication unavailable. Check the connection.');
      case 'operation_pending':return tr('Aguarde a conclusão ou revisão da operação pendente.','Wait for completion or review of the pending operation.');
      default:return tr('Operação indisponível no momento.','Operation currently unavailable.');
    }
  };
  class EnrollmentModeCard extends HTMLElement {
    constructor(){super();this.attachShadow({mode:'open'});this._epoch=0;this._seq=0;this._saving=false;this._data=null;this._error='';}
    setConfig(c){this._config=c;this._build();this._sync();}
    getCardSize(){return 2;}
    get _allowed(){return !!(this._h?.connected&&this._h.user?.is_admin&&this._h.user.id&&typeof this._h.callWS==='function');}
    set hass(h){const old=this._h;this._h=h;
      if(!old||old.connection!==h.connection||old.connected!==h.connected||old.user?.id!==h.user?.id||old.user?.is_admin!==h.user?.is_admin){this._stop();this._data=null;this._target=null;this._error='';this._build();this._sync();}else if(enrollmentEnglish(old)!==enrollmentEnglish(h)){this._labelNode.firstChild.nodeValue=enrollmentText(h,this._config?.name||'Tipo de acesso');for(const opt of this._select.options)opt.textContent=enrollmentText(h,opt.value||'Indisponível');if(this._startButton)this._startButton.textContent=enrollmentText(h,'Iniciar cadastro');this._paint();}}
    connectedCallback(){this._backGuard=e=>{if(this._starting&&window.IntelbrasMFRPageUI.backClick(e)){e.preventDefault();e.stopImmediatePropagation();}};document.addEventListener('click',this._backGuard,true);this._build();this._sync();}
    disconnectedCallback(){document.removeEventListener('click',this._backGuard,true);this._stop();this._data=null;}
    _stop(){clearInterval(this._managedTimer);this._managedTimer=null;this._managedForm=null;this._managedLabel='';this._managedMode='Digital';this._starting=false;this._epoch++;this._seq++;this._reading=false;this._saving=false;this._watching=false;const unsub=this._unsub;this._unsub=null;if(unsub)Promise.resolve().then(()=>unsub()).catch(()=>{});}
    _sync(){if(!this.isConnected||!this._allowed||!this._config||this._watching)return;this._watching=true;
      if(this._config.model_id==='LC0001'){this._managedLoad();this._managedTimer=setInterval(()=>this._managedLoad(),1200);return;}
const epoch=this._epoch,conn=this._h.connection;
      if(typeof conn?.subscribeEvents!=='function'){this._error='Atualização indisponível. Recarregue a página.';this._paint();this._initialReady=true;return;}
      (async()=>{const unsubs=[];try{for(const event of ['intelbras_mfr_enrollment_mode_changed','intelbras_mfr_projection_changed']){const u=await conn.subscribeEvents(()=>{if(epoch===this._epoch&&this.isConnected&&!this._saving)this._load();},event);
        if(epoch!==this._epoch||!this.isConnected){u();unsubs.forEach(fn=>fn());return;}unsubs.push(u);}
        this._unsub=()=>unsubs.forEach(fn=>fn());this._load();
      }catch(e){unsubs.forEach(fn=>fn());if(epoch===this._epoch){this._error='Atualização indisponível. Recarregue a página.';this._paint();this._initialReady=true;}}})();}
    _build(){const style=document.createElement('style');style.textContent=`ha-card{padding:16px;display:grid;gap:8px}label{display:grid;gap:6px;font-size:14px}select{font:inherit;color:var(--primary-text-color);background:var(--card-background-color);border:1px solid var(--divider-color);border-radius:8px;padding:10px;width:100%;box-sizing:border-box}select:disabled{opacity:.6}p{margin:0;font-size:13px;color:var(--secondary-text-color)}p:empty{display:none}`;
      const card=document.createElement('ha-card'),label=document.createElement('label'),select=document.createElement('select'),notice=document.createElement('p');label.textContent=enrollmentText(this._h,this._config?.name||'Tipo de acesso');this._labelNode=label;if(this._config?.bound_start){this._person=document.createElement('strong');card.append(this._person);}
      for(const value of ['', 'Digital','PIN',...(this._config?.model_id==='LC0001'?['RFID']:[])]){const opt=document.createElement('option');opt.value=value;opt.textContent=enrollmentText(this._h,value||'Indisponível');opt.disabled=!value;if(!value)this._unavailableOption=opt;select.append(opt);}select.addEventListener('change',()=>this._choose(select.value));label.append(select);notice.setAttribute('role','status');card.append(label,notice);if(this._config?.bound_start){const b=document.createElement('button');b.textContent=enrollmentText(this._h,'Iniciar cadastro');b.style.cssText='font:inherit;padding:10px;border:0;border-radius:8px;background:var(--primary-color);color:var(--text-primary-color,white);cursor:pointer';b.onclick=()=>this._startBound();this._startButton=b;card.append(b);}if(this._config?.model_id==='LC0001'){
        const l=document.createElement('label'),input=document.createElement('input');l.textContent=enrollmentEnglish(this._h)?'Credential name':'Nome do acesso';input.type='text';input.maxLength=80;input.value=this._managedLabel||'';input.style.cssText=select.style.cssText;input.oninput=()=>{this._managedLabel=input.value;this._paint();};l.append(input);card.insertBefore(l,notice);this._managedInput=input;
        const progress=document.createElement('p');progress.setAttribute('aria-live','polite');card.append(progress);this._managedProgress=progress;
        const cancel=document.createElement('button');cancel.textContent=enrollmentText(this._h,'Cancelar cadastro');cancel.onclick=()=>this._managedCancel();card.append(cancel);this._managedCancelButton=cancel;
      }
      this.shadowRoot.replaceChildren(style,card);this._select=select;this._notice=notice;this._paint();}
    _setModeOption(mode){
      const select=this._select,placeholder=this._unavailableOption;
      const available=valid(mode)||(this._config?.model_id==='LC0001'&&mode==='RFID');
      if(available){
        // Remove the sentinel from the native dropdown, not merely disable it.
        placeholder.remove();
        select.value=mode;
      }else{
        if(placeholder.parentNode!==select)select.prepend(placeholder);
        placeholder.textContent=enrollmentText(this._h,'Indisponível');
        select.value='';
      }
    }
    _paint(){if(!this._select)return;if(this._config?.model_id==='LC0001'){this._paintManaged();return;}const d=this._data;if(this._config?.bound_start)this.style.display=this._target?'':'none';if(this._person)this._person.textContent=this._target?.name||enrollmentText(this._h,'Pessoa indisponível');if(this._startButton)this._startButton.disabled=!this._target||!d?.editable||this._saving||this._reading||this._starting;this._setModeOption(d?.available?d.mode:'');this._select.disabled=!this._allowed||!this._unsub||this._saving||this._reading||this._starting||!d?.editable;this._notice.textContent=enrollmentText(this._h,!this._allowed?'Disponível somente para administrador conectado.':this._error||(this._saving?'Salvando…':!d?.available?'Tipo de acesso indisponível.':!d.editable?'Aguarde o cadastro em andamento.':''));}
    async _call(service,data={}){const r=await this._h.callWS({type:'call_service',domain,service,service_data:data,return_response:true});return r?.response??r?.service_response??r;}
    _accept(d){if(d?.transmitted!==false||typeof d.available!=='boolean'||typeof d.editable!=='boolean'||(d.available?!valid(d.mode):d.mode!==null)||(!d.available&&d.editable))throw Error('invalid response');this._data=d;}
    async _load(preserveError=false){if(!this.isConnected||!this._allowed||!this._unsub||this._saving)return;const epoch=this._epoch,seq=++this._seq;this._reading=true;this._paint();try{const d=await this._call('enrollment_mode_form_read');if(this._config?.bound_start){this._target=await this._readTarget();}if(epoch===this._epoch&&seq===this._seq){this._accept(d);if(!preserveError)this._error='';}}catch(e){if(epoch===this._epoch&&seq===this._seq){this._data=null;this._error='Não foi possível carregar o tipo de acesso.';}}finally{if(epoch===this._epoch&&seq===this._seq){this._reading=false;this._paint();this._initialReady=true;}}}
    _managedTarget(u){return {profile_id:u.profile_id,generation:u.generation,group_id:u.id,expected_name:u.name};}
    async _managedLoad(){
      if(!this.isConnected||!this._allowed||this._reading||this._starting||this._saving)return;
      const epoch=this._epoch,seq=++this._seq;this._reading=true;
      try{
        const u=await window.IntelbrasMFRPageUI.readTimeout(this._readTarget());
        if(epoch!==this._epoch||seq!==this._seq||!this.isConnected)return;
        if(!u)throw Error('target');
        const d=await window.IntelbrasMFRPageUI.readTimeout(this._call('managed_enrollment_form',this._managedTarget(u)));
        if(epoch!==this._epoch||seq!==this._seq||!this.isConnected)return;
        if(d?.transmitted!==false||d.profile_id!==u.profile_id||d.generation!==u.generation||d.group_id!==u.id||d.name!==u.name||typeof d.can_start!=='boolean')throw Error('target');
        this._target=u;this._managedForm=d;
      }catch(_){if(epoch===this._epoch&&seq===this._seq){this._target=null;this._managedForm=null;}}
      finally{if(epoch===this._epoch&&seq===this._seq){this._reading=false;this._initialReady=true;this._paint();}}
    }
    _paintManaged(){
      const d=this._managedForm,e=d?.enrollment,enabled=this._allowed&&d?.can_start===true&&!this._starting&&!this._saving;
      this.style.display='';if(this._person)this._person.textContent=this._target?.name||enrollmentText(this._h,'Pessoa indisponível');
      this._setModeOption(d?(this._managedMode||'Digital'):'');this._select.disabled=!enabled;
      if(this._managedInput)this._managedInput.disabled=!enabled;
      if(this._startButton)this._startButton.disabled=!enabled||!this._managedLabel?.trim();
      const english=enrollmentEnglish(this._h),msg=(pt,en)=>english?en:pt;
      this._notice.textContent=this._error||(!d?msg('Cadastro indisponível.','Enrollment unavailable.'):!d.can_start?managedReadinessNotice(d.readiness,msg):'');
      let progress='';
      if(e){
        const total=e.expected_readings,n=e.observed_readings;
        if(e.application_confirmed===true&&e.state==='confirmed')progress=msg('Cadastro concluído! A credencial está disponível em Pessoas.','Enrollment complete! The credential is available in People.');
        else if(['awaiting_start','reading'].includes(e.state)){
          progress=Number.isInteger(n)&&Number.isInteger(total)&&n>=0&&n<=total&&total<=3?'●'.repeat(n)+'○'.repeat(total-n)+' · '+n+'/'+total+' · ':'';
          progress+=e.state==='awaiting_start'?msg('Aguardando início na fechadura.','Waiting for the lock to start.'):
            e.kind==='bio'?msg('Coloque o dedo no leitor.','Place your finger on the reader.'):
            e.kind==='pin'?(n===0?msg('Digite o PIN na fechadura.','Enter the PIN on the lock.'):msg('Confirme o mesmo PIN na fechadura.','Confirm the same PIN on the lock.')):
            msg('Aproxime a tag RFID.','Present the RFID tag.');
          if(e.last_reading==='rejected')progress+=' '+msg('Leitura recusada.','Reading rejected.');
        }else if(e.state==='awaiting_application_evidence')progress=msg('Finalizando cadastro…','Finishing enrollment…');
        else if(e.state==='reviewed_no_effect')progress=msg('Operação revisada sem efeito.','Operation reviewed with no effect.');
        else progress=msg('Confira o resultado na fechadura antes de repetir.','Check the result on the lock before retrying.');
      }
      if(this._managedProgress)this._managedProgress.textContent=progress;
      if(this._managedCancelButton){this._managedCancelButton.hidden=e?.cancel_available!==true;this._managedCancelButton.disabled=this._saving||this._starting||!this._allowed;}
    }
    async _managedStart(){
      if(this._startButton?.disabled||this._starting||!this._target)return;
      const target=this._managedTarget(this._target),label=this._managedLabel.trim(),kind={Digital:'bio',PIN:'pin',RFID:'rfid'}[this._managedMode||'Digital'],epoch=this._epoch;
      this._starting=true;this._error='';this._paint();
      try{
        if(!await window.IntelbrasMFRPageUI.confirm(this,enrollmentEnglish(this._h)?'Stay beside the lock to enroll this credential for '+target.expected_name+'.':'Fique ao lado da fechadura para cadastrar este acesso de '+target.expected_name+'.'))return;
        if(epoch!==this._epoch||!this.isConnected||!this._allowed)return;
        const result=await window.IntelbrasMFRPageUI.readTimeout(this._call('managed_enrollment_start',{...target,kind,label,confirmation:'OWNER_APPROVED'}),12000);
        if(epoch!==this._epoch||!this.isConnected)return;
        if(!/^[a-f0-9]{32}$/.test(result?.operation_id||''))throw Error('uncertain');
        this._managedForm=null;this._managedLabel='';if(this._managedInput)this._managedInput.value='';
      }catch(_){if(epoch===this._epoch){this._managedForm=null;this._error=enrollmentEnglish(this._h)?'Request not confirmed. Check the lock and pending operation before retrying.':'Solicitação não confirmada. Confira a fechadura e a operação pendente antes de repetir.';}}
      finally{if(epoch===this._epoch){this._starting=false;this._paint();this._managedLoad();}}
    }
    async _managedCancel(){
      const e=this._managedForm?.enrollment,epoch=this._epoch;
      if(this._saving||!this._allowed||e?.cancel_available!==true)return;
      this._saving=true;this._paint();
      try{
        if(!await window.IntelbrasMFRPageUI.confirm(this,enrollmentEnglish(this._h)?'Cancel this enrollment?':'Cancelar este cadastro?'))return;
        if(epoch!==this._epoch||!this.isConnected||!this._allowed)return;
        await window.IntelbrasMFRPageUI.readTimeout(this._call('managed_enrollment_cancel',{operation_id:e.operation_id,confirmation:'OWNER_APPROVED'}),12000);
      }catch(_){if(epoch===this._epoch)this._error=enrollmentEnglish(this._h)?'Cancellation not confirmed. Check the lock.':'Cancelamento não confirmado. Confira a fechadura.';}
      finally{if(epoch===this._epoch){this._saving=false;this._managedForm=null;this._paint();this._managedLoad();}}
    }
    async _readTarget(){const q=new URLSearchParams(location.search),id=q.get('user'),gen=q.get('generation'),profile=q.get('profile');if(!id||gen===null||!profile)return null;const d=this._config?.model_id==='LC0001'?await this._call('registry_projection_snapshot'):await readRegistry(this._h);if(d?.available!==true||d.state!=='native'||d.transmitted!==false||d.values?.registry_storage?.status!=='verified'||d.values?.display_truncated!==false||(this._config?.model_id==='LC0001'&&d.values.model_id!=='LC0001'))throw Error('registry unavailable');return d.values.users?.find(u=>String(u.id)===id&&String(u.generation)===gen&&u.profile_id===profile&&u.status==='confirmed')||null;}
    async _startBound(){if(this._config?.model_id==='LC0001')return this._managedStart();if(this._startButton?.disabled||this._starting)return;const expected=this._target,mode=this._data.mode,epoch=this._epoch;this._starting=true;this._paint();try{if(!await window.IntelbrasMFRPageUI.confirm(this,(enrollmentEnglish(this._h)?'Stay beside the lock to enroll '+(mode==='Digital'?'the fingerprint':'the PIN')+' for '+expected.name+'.':'Fique ao lado da fechadura para cadastrar '+(mode==='Digital'?'a digital':'o PIN')+' de '+expected.name+'.'),{title:enrollmentText(this._h,'Iniciar cadastro?')}))return;if(epoch!==this._epoch||!this.isConnected)return;const u=await this._readTarget();if(!u||u.id!==expected.id||u.generation!==expected.generation||u.profile_id!==expected.profile_id||u.name!==expected.name)throw Error('Alvo alterado');const option=`#${u.id} · ${u.name}`,sel=await this._call('selection_form_read',{kind:'user'});if(!sel.available||sel.selected!==option||sel.profile_id!==u.profile_id)throw Error('Seleção alterada');const m=await this._call('enrollment_mode_form_read');if(!m.editable||m.mode!==mode||epoch!==this._epoch||!this.isConnected)throw Error('Modalidade alterada');const r=await this._call('start_enrollment_assistant',{expected_selection:option,expected_modality:mode,expected_generation:u.generation,expected_profile_id:u.profile_id});if(r?.requested!==true)throw Error('Cadastro não iniciado');}
      catch(e){if(this.isConnected){const messages=['Limite de 100 digitais atingido. Exclua uma digital para cadastrar outra.','Limite de 100 PINs pessoais atingido. Exclua um PIN para cadastrar outro.'];this._error=messages.find(m=>String(e?.message||e).includes(m))||'Não foi possível iniciar. Volte à pessoa e confira se há outro cadastro em andamento.';}}finally{this._starting=false;this._paint();}}
    async _choose(option){if(this._config?.model_id==='LC0001'){if(!this._select.disabled&&['Digital','PIN','RFID'].includes(option))this._managedMode=option;this._paint();return;}if(this._select.disabled||!valid(option)||!this._data?.editable||option===this._data.mode){this._paint();return;}const epoch=this._epoch,expected=this._data.mode;this._seq++;this._saving=true;this._error='';this._paint();try{const d=await this._call('enrollment_mode_form_choose',{expected,option});if(epoch===this._epoch){this._accept(d);if(d.mode!==option)throw Error('not confirmed');}}catch(e){if(epoch===this._epoch){this._data=null;this._error='Escolha não confirmada. Confira a modalidade atual.';}}finally{if(epoch===this._epoch){this._saving=false;this._paint();await this._load(!!this._error);}}}
  }
  customElements.define(TAG,EnrollmentModeCard);
})();

(() => {
  const TAG='intelbras-mfr-result-summary-card',domain='intelbras_mfr';
  if(customElements.get(TAG))return;
  const keys=['credential_removal_result','profile_result','policy_result','enrollment_physical_result','user_removal_result'];
  // Encode every code point, including quotes and Jinja delimiters, as a string literal.
  const literal=v=>"'"+Array.from(v,c=>'\\U'+c.codePointAt(0).toString(16).padStart(8,'0')).join('')+"'";
  class ResultSummary extends HTMLElement {
    constructor(){super();this.attachShadow({mode:'open'});this._epoch=0;this._seq=0;}
    setConfig(c){if(typeof c.content!=='string')throw Error('Resumo inválido');const sig=JSON.stringify(c);if(sig===this._configSig)return;this._configSig=sig;this._config=c;this._stop();this._notice('Consultando resultados…');this._watch();}
    getCardSize(){return 3;}
    get _allowed(){return !!(this._h?.connected&&this._h.user?.is_admin&&this._h.user.id&&typeof this._h.callWS==='function');}
    set hass(h){const old=this._h;this._h=h;if(!old||old.connection!==h.connection||old.connected!==h.connected||old.user?.id!==h.user?.id||old.user?.is_admin!==h.user?.is_admin){this._stop();this._notice(this._allowed?'Consultando resultados…':'Disponível somente para administrador conectado.');}else if(enrollmentEnglish(old)!==enrollmentEnglish(h)&&this._allowed&&this.isConnected){this._load();}if(this._card)this._card.hass=h;this._watch();}
    connectedCallback(){this._watch();}
    disconnectedCallback(){this._stop();this._entryCaptured=false;this._entryReference=null;this.shadowRoot.replaceChildren();}
    _stop(){this._epoch++;this._seq++;this._watching=false;this._card=null;this._content=null;const unsubs=this._unsubs||[];this._unsubs=[];for(const u of unsubs)Promise.resolve().then(()=>u()).catch(()=>{});}
    _notice(text){this.style.display='';this._card=null;this._content=null;const card=document.createElement('ha-card');card.style.padding='16px';card.textContent=enrollmentText(this._h,text);this.shadowRoot.replaceChildren(card);}
    _watch(){if(!this.isConnected||!this._allowed||!this._config||this._watching)return;this._watching=true;const epoch=this._epoch,conn=this._h.connection;
      const events=this._config.registry_fields&&!this._config.protocol&&!this._config.audit&&!this._config.feedback&&!this._config.enrollment_mode&&!this._config.enrollment_observation&&!this._config.coordinators?[]:[this._config.protocol?'intelbras_mfr_access_alert_presentation_changed':this._config.audit?'intelbras_mfr_audit_presentation_changed':'intelbras_mfr_result_presentation_changed'];if(this._config.feedback)events.push('intelbras_mfr_feedback_changed');if(this._config.enrollment_mode)events.push('intelbras_mfr_enrollment_mode_changed');if(this._config.enrollment_observation)events.push('intelbras_mfr_enrollment_presentation_changed');if(this._config.coordinators)events.push('intelbras_mfr_coordinator_presentation_changed');if(this._config.registry_fields)events.push(registryEvent);
      (async()=>{try{for(const event of events){const u=await conn.subscribeEvents(()=>{if(epoch===this._epoch&&this.isConnected&&this._allowed)this._load();},event);if(epoch!==this._epoch||!this.isConnected){u();return;}this._unsubs.push(u);}await this._load();}
      catch(e){if(epoch===this._epoch){this._stop();this._watching=true;await this._load(false);}}})();}
    async _call(service){const r=await this._h.callWS({type:'call_service',domain,service,service_data:{},return_response:true});return r?.response??r?.service_response??r;}
    async _load(read=true){if(!this.isConnected||!this._allowed||!this._config)return;const seq=++this._seq,epoch=this._epoch;
      if(this._card)this._card.inert=true;
      const current=()=>epoch===this._epoch&&seq===this._seq&&this.isConnected&&this._allowed;
      let state='unavailable',prefs='unavailable',values={},feedback={profile:'unknown',credential:'unknown',last_credential_id:0},mode='unknown',auditState='unavailable',auditValues={},protocolState='unavailable',securityMethod='',securityAt='',enrollmentState='unavailable',enrollmentProgress=0,enrollmentMonitoring=false,enrollmentStatus='';const coordinatorKeys=['credential_removal','user_removal','policy_edit'];const coordinators=Object.fromEntries(coordinatorKeys.map(k=>[k,{state:'unavailable',pending:false,confirmed:false}]));
      if(read&&this._config.protocol){try{const d=await this._call('access_alert_presentation_snapshot');if(d?.available===true&&d.transmitted===false&&d.state==='native'){protocolState='native';const v=d.observations?.security_alert;if(['fingerprint','pin'].includes(v?.method)&&typeof v.observed_at==='string'&&v.observed_at.length<=64){securityMethod=v.method;securityAt=v.observed_at;}}}catch(e){}}
      if(read&&this._config.audit){try{const d=await this._call('audit_presentation_snapshot');if(d?.available===true&&d.transmitted===false&&['native','staged','legacy','legacy_invalid','storage_error'].includes(d.state)){auditState=d.state;for(const k of ['last_access']){const v=d.values?.[k];if(typeof v==='string'&&v.length<=255||Number.isSafeInteger(v)&&v>=0)auditValues[k]=v;}}}catch(e){}}
      if(read&&!this._config.audit&&!this._config.protocol&&(!this._config.registry_fields||this._config.feedback||this._config.enrollment_mode||this._config.enrollment_observation||this._config.coordinators)){try{const d=await this._call('result_presentation_snapshot');if(d?.available!==true||d.transmitted!==false)throw Error('Snapshot indisponível');
          if(['native','legacy','storage_error'].includes(d.preferences_state))prefs=d.preferences_state;
          if(d.administrative_state==='native'&&keys.every(k=>typeof d.values?.[k]==='string'&&d.values[k].length<=510)){state='native';values=Object.fromEntries(keys.map(k=>[k,d.values[k]]));}
          else if(['not_configured','storage_error'].includes(d.administrative_state))state=d.administrative_state;
        }catch(e){}if(!current())return;
        if(this._config.feedback)try{const d=await this._call('enrollment_feedback_snapshot');if(d?.available===true&&d.transmitted===false&&['active','idle'].includes(d.profile)&&['active','idle'].includes(d.credential)&&Number.isInteger(d.last_credential_id)&&d.last_credential_id>=0&&d.last_credential_id<=65535)feedback=d;}catch(e){}if(!current())return;
        if(this._config.enrollment_mode)try{const d=await this._call('enrollment_mode_form_read');if(d?.available===true&&d.transmitted===false&&['Digital','PIN'].includes(d.mode))mode=d.mode;}catch(e){}
      }if(!current())return;
      if(read&&this._config.enrollment_observation){try{const d=await this._call('enrollment_presentation_snapshot');const v=d?.values;if(d?.available===true&&d.transmitted===false&&d.state==='native'&&Number.isInteger(v?.progress)&&v.progress>=0&&v.progress<=5&&typeof v.monitoring==='boolean'&&typeof v.status==='string'&&v.status.length<=255){enrollmentState='native';enrollmentProgress=v.progress;enrollmentMonitoring=v.monitoring;enrollmentStatus=v.status;}}catch(e){}}
      if(!current())return;
      if(read&&this._config.coordinators){try{const d=await this._call('coordinator_presentation_snapshot');if(d?.available===true&&d.transmitted===false){for(const k of coordinatorKeys){const v=d.values?.[k];if(['idle','blocked','confirmed','unavailable'].includes(v?.state)&&typeof v.pending==='boolean'&&typeof v.confirmed==='boolean'&&(v.state!=='confirmed'||(k==='user_removal'&&v.confirmed&&!v.pending)))coordinators[k]=v;}}}catch(e){}}
      if(!current())return;
      let registryContext='', registryValues=null;
      if(this._config.registry_fields){
        if(!read){this._notice('Não foi possível carregar os dados.');this._initialReady=true;return;}
        try{const d=await readRegistry(this._h);registryValues=d.values;registryContext=registryPrefix(d,this._config.registry_fields,this._h);}catch(e){if(current()){this._notice('Não foi possível carregar os dados. Confira a conexão.');this._initialReady=true;}return;}
        if(!current())return;
      }
      const gate=this._config.coordinator_gate;
      if(gate==='enrollment_progress'&&registryValues){
        const target=new URLSearchParams(location.search).get('user');
        if(target){const ref=registryValues.enrollment_references?.credential, id=ref?.operation_id||null, pending=registryValues.enrollment_credential_pending==='on', review=registryValues.enrollment_review_required==='on';
          if(!this._entryCaptured){this._entryCaptured=true;this._entryReference=pending?null:id;}
          if(!pending&&!review&&(!id||id===this._entryReference||String(ref?.user_id)!==target)){feedback={...feedback,credential:'idle',last_credential_id:0};enrollmentMonitoring=false;}
        }
      }
      if(gate){const show=gate==='enrollment_progress'?registryValues?.enrollment_credential_pending==='on'||registryValues?.enrollment_review_required==='on'||feedback.credential==='active'||enrollmentMonitoring:gate==='recovery'?coordinatorKeys.some(k=>coordinators[k].state!=='idle'):gate==='policy_warning'?coordinators.policy_edit.state!=='idle'&&!coordinators.policy_edit.pending:gate==='credential_removal_warning'?coordinators.credential_removal.state!=='idle'&&!coordinators.credential_removal.pending:gate==='user_removal_warning'?coordinators.user_removal.state!=='idle'&&!coordinators.user_removal.pending:gate==='user_finalize'?coordinators.user_removal.state==='confirmed':gate==='credential_finalize'&&coordinators.credential_removal.confirmed===true;
        if(!show){this.style.display='none';this._card=null;this._content=null;this.shadowRoot.replaceChildren();this._initialReady=true;return;}}
      this.style.display='';
      const coordinatorLiteral='{'+coordinatorKeys.map(k=>literal(k)+': {'+literal('state')+': '+literal(coordinators[k].state)+', '+literal('pending')+': '+(coordinators[k].pending?'true':'false')+', '+literal('confirmed')+': '+(coordinators[k].confirmed?'true':'false')+'}').join(',')+'}';
      const prefix=`{% set mfr_coordinators = ${coordinatorLiteral} %}\n{% set mfr_enrollment_state = ${literal(enrollmentState)} %}\n{% set mfr_enrollment_progress = ${enrollmentProgress} %}\n{% set mfr_enrollment_monitoring = ${enrollmentMonitoring?'true':'false'} %}\n{% set mfr_enrollment_status = ${literal(enrollmentStatus)} %}\n{% set mfr_protocol_state = ${literal(protocolState)} %}\n{% set mfr_security_method = ${literal(securityMethod)} %}\n{% set mfr_security_at = ${literal(securityAt)} %}\n{% set mfr_audit_state = ${literal(auditState)} %}\n{% set mfr_audit_values = {${Object.entries(auditValues).map(([k,v])=>literal(k)+': '+(typeof v==='number'?v:literal(v))).join(',')}} %}\n{% set mfr_result_state = ${literal(state)} %}\n{% set mfr_preferences_state = ${literal(prefs)} %}\n{% set mfr_results = {${Object.entries(values).map(([k,v])=>literal(k)+': '+literal(v)).join(',')}} %}\n{% set mfr_feedback_profile = '${feedback.profile}' %}\n{% set mfr_feedback_credential = '${feedback.credential}' %}\n{% set mfr_feedback_id = ${feedback.last_credential_id} %}\n{% set mfr_enrollment_mode = '${mode}' %}\n`;
      const content=registryContext+prefix+this._config.content;
      if(this._card&&this._content===content){this._card.hass=this._h;this._card.inert=false;this._initialReady=true;return;}
      try{const helpers=await window.loadCardHelpers();const card=await helpers.createCardElement(['user_finalize','credential_finalize','recovery'].includes(gate)?this._config.card:{type:'markdown',content});if(!current())return;card.hass=this._h;const staged=await window.IntelbrasMFRPageUI?.stage(this,card,current);if(!current())return;this._card=card;this._content=content;if(!staged)this.shadowRoot.replaceChildren(card);this._initialReady=true;}
      catch(e){if(current()){this._notice('Não foi possível carregar os dados. Confira a conexão.');this._initialReady=true;}}
    }
  }
  customElements.define(TAG,ResultSummary);
})();

/* Dedicated access journal: read-only, administrator-authorized, paginated. */
(() => {
  const TAG='intelbras-mfr-access-history-card', EVENT='intelbras_mfr_access_history_changed';
  if(customElements.get(TAG))return;
  const el=(tag,text)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=text;return e;};
  const EN={"Atualização automática indisponível.": "Automatic updates unavailable.", "Histórico dedicado indisponível. A cópia de compatibilidade pode ser consultada no Logbook do HA.": "Access history unavailable. See the Home Assistant Activity log.", "Apagar todos os acessos deste histórico? O histórico do Home Assistant não será alterado.": "Delete all entries in this history? Home Assistant history will not be changed.", "Limpar histórico?": "Clear history?", "Limpar": "Clear", "Não foi possível limpar o histórico.": "Could not clear history.", "Horário indisponível": "Time unavailable", "Histórico de acessos": "Access history", "Disponível somente para administrador conectado.": "Available only to a connected administrator.", "Consultando acessos…": "Loading access history…", "Nenhum acesso novo registrado.": "No new access recorded.", "Acesso não identificado": "Unidentified access", "Usuário do Home Assistant: ": "Home Assistant user: ", "Credencial de emergência": "Emergency credential", "Registro importado · ": "Imported entry · ", "Mais recentes": "Newest", "Mais antigos": "Older", "Ver histórico completo": "View full history", "Limpando…": "Clearing…", "Limpar histórico": "Clear history"};
  const language=h=>h?.locale?.language||h?.language||"pt-BR";
  const english=h=>!/^pt(?:[-_]|$)/i.test(language(h));
  class AccessHistoryCard extends HTMLElement {
    constructor(){super();this.attachShadow({mode:'open'});this._epoch=0;this._seq=0;this._cursor=null;}
    setConfig(c){this._preview=c?.preview===true;this._modelId=c?.model_id;this._paint();this._watch();}
    getCardSize(){return 5;}
    get _allowed(){return !!(this._h?.connected&&this._h.user?.is_admin&&this._h.user.id&&typeof this._h.callWS==='function');}
    set hass(h){const old=this._h;this._h=h;if(!old||old.connection!==h.connection||old.connected!==h.connected||old.user?.id!==h.user?.id||old.user?.is_admin!==h.user?.is_admin){this._stop();this._paint();}else if(language(old)!==language(h)){this._paint();}this._watch();}
    connectedCallback(){this._paint();this._watch();}
    disconnectedCallback(){this._stop();this.shadowRoot.replaceChildren();}
    _stop(){this._epoch++;this._seq++;this._watching=false;this._data=null;this._error='';this._cursor=null;const u=this._unsub;this._unsub=null;if(u)Promise.resolve().then(()=>u()).catch(()=>{});}
    _watch(){if(!this.isConnected||!this._allowed||this._watching)return;this._watching=true;const epoch=this._epoch;
      (async()=>{try{const u=await this._h.connection.subscribeEvents(event=>{if(epoch===this._epoch&&this.isConnected&&this._allowed&&!this._assigning&&(this._cursor===null||event?.data?.cleared))this._load(null);},EVENT);
        if(epoch!==this._epoch||!this.isConnected){u();return;}this._unsub=u;await this._load(null);
      }catch(e){if(epoch===this._epoch){this._error='Atualização automática indisponível.';await this._load(null);}}})();}
    async _load(cursor){if(!this.isConnected||!this._allowed)return;const epoch=this._epoch,seq=++this._seq;this._cursor=cursor;
      try{const r=await this._h.callWS({type:'call_service',domain:'intelbras_mfr',service:'access_history_snapshot',service_data:cursor===null?{}:{before_id:cursor},return_response:true});const d=r?.response??r?.service_response??r;
        if(d?.available!==true||d.state!=='native'||d.transmitted!==false||!Array.isArray(d.rows)||d.rows.length>50)throw Error('unavailable');
        if(epoch===this._epoch&&seq===this._seq){this._data=d;this._error='';}
      }catch(e){if(epoch===this._epoch&&seq===this._seq){this._data=null;this._error=this._modelId==='LC0001'?'Histórico indisponível. Confira o armazenamento da integração.':'Histórico dedicado indisponível. A cópia de compatibilidade pode ser consultada no Logbook do HA.';}}
      finally{if(epoch===this._epoch&&seq===this._seq){this._paint();this._initialReady=true;}}}
    async _clear(){if(this._clearing||!this._allowed||!this._data?.total)return;this._clearing=true;this._paint();const epoch=this._epoch;try{if(!await window.IntelbrasMFRPageUI.confirm(this,this._t('Apagar todos os acessos deste histórico? O histórico do Home Assistant não será alterado.'),{title:this._t('Limpar histórico?'),confirmText:this._t('Limpar'),destructive:true}))return;if(epoch!==this._epoch||!this.isConnected||!this._allowed)return;const r=await this._h.callWS({type:'call_service',domain:'intelbras_mfr',service:'dashboard_history_clear',service_data:{kind:'access'},return_response:true});if((r?.response??r?.service_response??r)?.transmitted!==false)throw Error('failed');await this._load(null);}catch(_){if(epoch===this._epoch)this._error='Não foi possível limpar o histórico.';}finally{if(epoch===this._epoch){this._clearing=false;this._paint();}}}
    _t(message){return english(this._h)?EN[message]||message:message;}
    _tr(pt,en){return english(this._h)?en:pt;}
    async _assignmentCall(service,data){
      if(!this._allowed||!this.isConnected)throw Error('unavailable');
      const r=await this._h.callWS({type:'call_service',domain:'intelbras_mfr',service,service_data:data,return_response:true});
      return r?.response??r?.service_response??r;
    }
    async _assign(r){
      if(this._assigning||!this._allowed||!r.assignment_token)return;
      const epoch=this._epoch,current=()=>this._allowed&&this.isConnected&&epoch===this._epoch;
      this._assigning=true;
      try{
        const people=this._data?.assignment_people||[],local=[...new Set((this._data?.assignments||[]).filter(x=>!x.profile_id).map(x=>x.label))];
        const choices=[...people,...local.map((name,i)=>({id:'local:'+i,name})),{id:'new',name:this._tr('Outra pessoa…','Another person…')}];
        const id=await window.IntelbrasMFRPageUI.choose(this,this._tr('Quem utilizou este acesso?','Who used this credential?'),choices,'new',{title:this._tr('Atribuir acesso','Assign access'),confirmText:this._tr('Continuar','Continue')});
        if(!current()||id===null)return;
        const selected=people.find(p=>p.id===id);
        const label=selected?'':id==='new'?await window.IntelbrasMFRPageUI.prompt(this,this._tr('Nome da pessoa','Person name'),''):local[Number(id.slice(6))];
        if(!current()||(!selected&&(typeof label!=='string'||!label.trim())))return;
        if(!await window.IntelbrasMFRPageUI.confirm(this,this._tr('Confirme que reconhece este acesso. A atribuição serve para identificar acessos futuros no histórico e não altera a fechadura.','Confirm that you recognize this credential. This assignment names future history entries and does not change the lock.'),{title:this._tr('Atribuir acesso','Assign access'),confirmText:this._tr('Atribuir','Assign')})||!current())return;
        const result=await this._assignmentCall('access_assignment_set',{row_id:r.id,token:r.assignment_token,profile_id:selected?.id||'',label:label?.trim()||''});
        if(result?.saved!==true||result.transmitted!==false)throw Error('not saved');
        if(current())await this._load(this._cursor);
      }catch(_){if(current()){this._error=this._tr('Não foi possível atribuir o acesso. Atualize o histórico.','Could not assign the credential. Refresh history.');this._paint();}}
      finally{this._assigning=false;}
    }
    async _unassign(m){
      if(this._assigning||!this._allowed)return;
      const epoch=this._epoch,current=()=>this._allowed&&this.isConnected&&epoch===this._epoch;
      this._assigning=true;
      try{
        if(!await window.IntelbrasMFRPageUI.confirm(this,this._tr('Remover apenas esta atribuição? A credencial continuará funcionando na fechadura e o histórico anterior será mantido.','Remove only this assignment? The credential will still work on the lock and previous history will be preserved.'),{title:this._tr('Remover atribuição','Remove assignment'),confirmText:this._tr('Remover','Remove')})||!current())return;
        const result=await this._assignmentCall('access_assignment_remove',{assignment_id:m.id});
        if(result?.removed!==true||result.transmitted!==false)throw Error('not removed');
        if(current())await this._load(this._cursor);
      }catch(_){if(current()){this._error=this._tr('Não foi possível remover a atribuição.','Could not remove the assignment.');this._paint();}}
      finally{this._assigning=false;}
    }
    _assignmentPanel(data){
      const mappings=data?.assignments||[];if(!mappings.length)return null;
      const panel=el('section');panel.className='assignment-panel';
      panel.append(el('h3',this._tr('Acessos atribuídos','Assigned credentials')),el('small',this._tr('Identificação declarada por você. Nenhuma alteração na fechadura.','Owner-declared identity. No changes to the lock.')));
      const labels={bio:this._tr('Digital','Fingerprint'),pin:'PIN',rfid:this._tr('Tag RFID','RFID tag')};
      const icons={bio:'mdi:fingerprint',pin:'mdi:dialpad',rfid:'mdi:card-account-details-outline'};
      for(const m of mappings){const row=el('div');row.className='assignment-row';const i=el('ha-icon');i.setAttribute('icon',icons[m.kind]||'mdi:key');const text=el('div');text.append(el('strong',m.person),el('small',(labels[m.kind]||'')+' #'+m.slot+' · '+(m.available?this._tr('Atribuído','Assigned'):this._tr('Indisponível','Unavailable'))));const remove=el('button',this._tr('Remover','Remove'));remove.onclick=()=>this._unassign(m);row.append(i,text,remove);panel.append(row);}return panel;
    }
    _errorText(message){return english(this._h)&&message==='Histórico indisponível. Confira o armazenamento da integração.'?'History unavailable. Check integration storage.':this._t(message);}
    _headingDescription(r){
      const desc=typeof r.description==='string'?r.description:'';
      if(!english(this._h))return desc;
      const fixed={inside:{'Porta aberta por dentro':'Door opened from inside','Fechadura aberta por dentro':'Door opened from inside','Botão interno':'Door opened from inside'},remote:{'Abertura remota':'Remote unlock'},administrator_pin:{'Senha de administrador':'Administrator PIN'},unknown:{'Método não identificado':'Unknown access method'}};
      if(fixed[r.method]&&Object.hasOwn(fixed[r.method],desc))return fixed[r.method][desc];
      if(r.method==='temporary_pin'){
        if(r.identification==='identified')return desc.replace(/^Senha temporária · (Uso único|Programada) · /,(_,mode)=>'Temporary password · '+(mode==='Uso único'?'One-time':'Scheduled')+' · ');
        if(desc==='Senha temporária · Não identificada')return 'Temporary password · Unidentified';
        if(desc==='Senha temporária · Não identificada (IDs coincidentes)')return 'Temporary password · Unidentified (conflicting IDs)';
      }
      if(['fingerprint','bio','biometric','pin','personal_pin','rfid','dynamic_pin','temporary_pin'].includes(r.method)){
        return desc.replace(/^(Digital|PIN|Tag RFID|Senha dinâmica|Senha temporária)( #\d+)?(?: · (Identidade ambígua \(ID compartilhado\)|Identidade não verificada))?$/,(_,method,id='',status)=> ({Digital:'Fingerprint',PIN:'PIN','Tag RFID':'RFID tag','Senha dinâmica':'Dynamic PIN','Senha temporária':'Temporary password'}[method])+id+(status?' · '+(status==='Identidade não verificada'?'Unverified identity':'Ambiguous identity (shared ID)'):''));
      }
      return desc;
    }
    _description(r){
      const desc=typeof r.description==='string'?r.description:'';
      // These are historical snapshots, not a lookup in the current registry.
      // Only remove the generated prefix for a positively identified personal access.
      if(r.identification!=='identified'||!r.person||!['fingerprint','bio','biometric','pin','personal_pin','rfid'].includes(r.method))return desc;
      const match=desc.match(/^(Digital|PIN|Tag RFID) #\d+ · (.+)$/s);
      if(!match)return this._headingDescription(r);
      const label=match[2];
      return /^(Digital|PIN) \d+ \(via Home Assistant\)$/.test(label)?label.replace(/ \(via Home Assistant\)$/,''):label;
    }
    _stamp(value){const dt=new Date(value);if(!Number.isFinite(dt.getTime()))return this._t('Horário indisponível');const l=this._h?.locale||{};const language=l.language||this._h?.language||'pt-BR';const tz=this._h?.config?.time_zone;
      try{const opts={year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'};if(l.time_zone!=='local'&&tz)opts.timeZone=tz;if(l.time_format==='24')opts.hourCycle='h23';if(l.time_format==='12')opts.hour12=true;return new Intl.DateTimeFormat(language,opts).format(dt);}catch(e){return dt.toLocaleString();}}
    _paint(){const style=el('style');style.textContent='ha-card{padding:16px;display:grid;gap:12px}h3,p{margin:0}h3{font-size:16px}small{color:var(--secondary-text-color)}.entry{display:grid;grid-template-columns:28px minmax(0,1fr);column-gap:8px;row-gap:0;align-items:center;border-top:1px solid var(--divider-color);padding-top:10px}.entry>ha-icon{grid-column:1;grid-row:1;align-self:center;display:block;width:24px;height:24px}.entry>.entry-heading{grid-column:2;grid-row:1;min-height:24px}.entry>.entry-body{grid-column:2;grid-row:2;min-width:0}.entry p{overflow-wrap:anywhere}.entry small{display:block;margin-top:4px}.entry-heading{display:flex;align-items:center;justify-content:space-between;gap:8px;min-width:0}.entry-heading strong{min-width:0;overflow-wrap:anywhere}.account-badge{display:inline-flex;align-items:center;gap:4px;flex:none;border:1px solid var(--divider-color);border-radius:18px;padding:4px 9px;font-size:12px;font-weight:600;white-space:nowrap}.account-badge ha-icon{--mdc-icon-size:16px}.actions{display:flex;gap:8px;flex-wrap:wrap}button{font:inherit;color:var(--primary-color);background:transparent;border:1px solid var(--divider-color);border-radius:8px;padding:8px;cursor:pointer}.assign-link{border:0;padding:6px 0;font-weight:600}.assignment-panel{display:grid;gap:10px;padding-top:14px;border-top:1px solid var(--divider-color)}.assignment-row{display:grid;grid-template-columns:24px minmax(0,1fr) auto;align-items:center;gap:10px;border:1px solid var(--divider-color);border-radius:12px;padding:10px}.assignment-row>div{min-width:0;overflow-wrap:anywhere}.assignment-row small{display:block;margin-top:4px}';const card=el('ha-card');card.append(el('h3',this._t('Histórico de acessos')));
      if(!this._allowed){card.append(el('p',this._t('Disponível somente para administrador conectado.')));this.shadowRoot.replaceChildren(style,card);return;}
      const data=this._data;if(!data){card.append(el('p',this._errorText(this._error)||this._t('Consultando acessos…')));}else{card.append(el('small',english(this._h)?`${data.total} ${data.total===1?'entry':'entries'}`:`${data.total} registros`));if(!data.rows.length)card.append(el('p',this._t('Nenhum acesso novo registrado.')));
        const icons={fingerprint:'mdi:fingerprint',bio:'mdi:fingerprint',biometric:'mdi:fingerprint',pin:'mdi:dialpad',personal_pin:'mdi:dialpad',administrator_pin:'mdi:shield-key',temporary_pin:'mdi:key-variant',dynamic_pin:'mdi:timer-outline',rfid:'mdi:card-account-details-outline',inside:'mdi:door-open',remote:'mdi:cellphone-key'};
        for(const r of (this._preview?data.rows.slice(0,5):data.rows)){const entry=el('div');entry.className='entry';const icon=el('ha-icon');icon.setAttribute('icon',r.emergency?'mdi:alert':icons[r.method]||'mdi:lock-open');const body=el('div'),heading=el('div');body.className='entry-body';heading.className='entry-heading';heading.append(el('strong',r.person||this._headingDescription(r)||this._t('Acesso não identificado')));if(typeof r.ha_account_badge==='string'&&r.ha_account_badge&&typeof r.ha_account_name==='string'&&r.ha_account_name){const badge=el('span');badge.className='account-badge';badge.title=this._t('Usuário do Home Assistant: ')+r.ha_account_name;badge.setAttribute('aria-label',badge.title);const avatar=el('ha-icon');avatar.setAttribute('icon','mdi:account-circle-outline');badge.append(avatar,el('span',r.ha_account_badge));heading.append(badge);}if(r.person)body.append(el('p',this._description(r)));if(r.emergency)body.append(el('p',this._t('Credencial de emergência')));if(r.identification==='legacy_logbook')body.append(el('small',this._t('Registro importado · ')));if(r.identification==='assigned')body.append(el('small',this._tr('Identidade atribuída','Owner-assigned identity')));body.append(el('small',this._stamp(r.observed_at)));if(!this._preview&&r.assignment_token){const assign=el('button',this._tr('Atribuir acesso','Assign access'));assign.className='assign-link';assign.onclick=()=>this._assign(r);body.append(assign);}entry.append(icon,heading,body);card.append(entry);}}
      if(!this._preview){const panel=this._assignmentPanel(data);if(panel)card.append(panel);}
      const actions=el('div');actions.className='actions';const latest=el('button',this._t('Mais recentes'));latest.disabled=!!this._clearing;latest.onclick=()=>this._load(null);if(this._cursor!==null)actions.append(latest);if(Number.isSafeInteger(data?.next_before_id)&&data.next_before_id>0){const older=el('button',this._t('Mais antigos'));older.disabled=!!this._clearing;older.onclick=()=>this._load(data.next_before_id);actions.append(older);}if(this._preview){const all=el('button',this._t('Ver histórico completo'));all.onclick=()=>{window.history.pushState({from:window.location.pathname+window.location.search},'','/dashboard-intelbras-mfr/historico');window.dispatchEvent(new CustomEvent('location-changed',{detail:{replace:false}}));};card.append(all);}else{if(data?.total){const clear=el('button',this._clearing?this._t('Limpando…'):this._t('Limpar histórico'));clear.disabled=!!this._clearing;clear.onclick=()=>this._clear();actions.append(clear);}if(actions.childElementCount)card.append(actions);}if(this._error&&data)card.append(el('p',this._errorText(this._error)));this.shadowRoot.replaceChildren(style,card);}
  }
  customElements.define(TAG,AccessHistoryCard);
})();

})();

/* Compact navigation over the verified registry; writes remain in the existing
 * administrator-bound selection and confirmation services. */
(() => {
  const ROOT='/dashboard-intelbras-mfr/', DOMAIN='intelbras_mfr';
  const el=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e;};
  const icon=name=>{const i=el('ha-icon');i.setAttribute('icon',name);return i;};
  const go=path=>{window.history.pushState({from:window.location.pathname+window.location.search},'',ROOT+path);window.dispatchEvent(new CustomEvent('location-changed',{detail:{replace:false}}));};
  const style=`:host{display:block}ha-card{padding:16px;display:grid;gap:12px}h2,h3,p{margin:0}h2{font-size:20px}h3{font-size:16px}.head,.row{display:flex;align-items:center;gap:12px;min-width:0}.head{justify-content:space-between}.section-gap{height:8px}.body{flex:1;min-width:0;overflow-wrap:anywhere}.sub{display:block;color:var(--secondary-text-color);font-size:13px;margin-top:2px;line-height:1.25}.body{display:grid;gap:0}.row{width:100%;text-align:left;padding:12px 0;border:0;border-bottom:1px solid var(--divider-color);border-radius:0}.row:last-child{border-bottom:0}button{font:inherit;color:var(--primary-text-color);background:transparent;border:1px solid var(--divider-color);border-radius:10px;min-height:44px;padding:9px 12px;cursor:pointer}button:disabled{opacity:.5;cursor:default}button:focus-visible{outline:2px solid var(--primary-color)}.primary{color:var(--primary-color)}.danger{color:var(--error-color,#d55)}.chips{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.chip{display:flex;align-items:center;gap:4px;border:1px solid var(--divider-color);border-radius:18px;padding:4px 9px;font-size:12px;white-space:nowrap}.chip ha-icon{--mdc-icon-size:16px}.chip.account-link{font-weight:600}.head h2{min-width:0;overflow-wrap:anywhere}ha-icon{flex:none}.notice{color:var(--secondary-text-color);font-size:13px}.actions{display:grid;gap:8px}`;
  const navigationEN={"Página principal":"Home","Sem sinal":"No signal","Bom":"Good","Regular":"Fair","Fraco":"Weak","Bateria":"Battery","LQI indisponível":"LQI unavailable","Pessoas":"People","Senhas temporárias":"Temporary passwords"};
  const language=h=>h?.locale?.language||h?.language||"pt-BR";
  const english=h=>!/^pt(?:[-_]|$)/i.test(language(h));
  const t=(h,message)=>english(h)?navigationEN[message]||message:message;
  class OverviewHeader extends HTMLElement {
    constructor(){super();this.attachShadow({mode:'open'});}
    setConfig(c){this._c=c;this._paint();}set hass(h){this._h=h;this._paint();}
    _paint(){if(!this._c||!this._h)return;const state=id=>this._h.states?.[id]?.state;
      const rawBattery=state(this._c.battery),rawSignal=state(this._c.signal),b=Number(rawBattery),q=Number(rawSignal);
      const good=rawSignal!=null&&rawSignal!==''&&Number.isFinite(q)&&q>=0&&q<=255;
      const signal=!good?t(this._h,'Sem sinal'):q>=100?t(this._h,'Bom'):q>=50?t(this._h,'Regular'):t(this._h,'Fraco');const bars=!good||q===0?0:q<50?1:q<100?2:q<150?3:4;
      const s=el('style',style+`:host{padding:6px 0}.head{flex-wrap:wrap}h2{font-size:18px}.chip{background:var(--card-background-color)}`),row=el('div',undefined,'head'),chips=el('div',undefined,'chips');row.append(el('h2',t(this._h,'Página principal')));
      for(const [ico,text,title] of [['mdi:battery',rawBattery!=null&&rawBattery!==''&&Number.isFinite(b)&&b>=0&&b<=100?`${b}%`:'—',t(this._h,'Bateria')],['mdi:signal',signal,good?`LQI ${q} / 255 (${english(this._h)?'approximate rating':'classificação aproximada'})`:t(this._h,'LQI indisponível')]]){const chip=el('span',undefined,'chip');chip.title=title;if(ico==='mdi:signal'){const ns='http://www.w3.org/2000/svg',svg=document.createElementNS(ns,'svg');svg.setAttribute('viewBox','0 0 20 18');svg.setAttribute('width','18');svg.setAttribute('height','18');svg.setAttribute('aria-hidden','true');for(let n=0;n<4;n++){const r=document.createElementNS(ns,'rect');r.setAttribute('x',String(1+n*5));r.setAttribute('y',String(16-(n+1)*4));r.setAttribute('width','3');r.setAttribute('height',String((n+1)*4));r.setAttribute('rx','0.6');r.setAttribute('fill','currentColor');r.setAttribute('opacity',n<bars?'1':'.22');svg.append(r);}chip.append(svg);}else chip.append(icon(ico));chip.append(el('span',text));chips.append(chip);}row.append(chips);this.shadowRoot.replaceChildren(s,row);
    }
  }
  const peopleTEN={"Atualização indisponível. Reabra a página.":"Updates unavailable. Reopen the page.","Cadastros indisponíveis. Reabra a página.":"Records unavailable. Reopen the page.","Alteração pendente":"Pending change","Permanente":"Permanent","Por período":"Limited period","Permissão não reconhecida":"Unknown permission","Permissão não informada":"Permission not set","Conta indisponível":"Account unavailable","Não foi possível concluir. Confira o resultado antes de repetir.":"Could not complete. Check the result before retrying.","Excluindo acesso…":"Removing credential…","Excluindo pessoa…":"Removing person…","Não foi possível verificar o resultado da exclusão. Confira a fechadura antes de tentar novamente.":"Could not verify removal. Check the lock before retrying.","Não foi possível confirmar a exclusão. Confira a fechadura antes de tentar novamente.":"Could not confirm removal. Check the lock before retrying.","Nome do acesso":"Credential name","Nome atualizado.":"Name updated.","Nenhum usuário":"No user","Conta indisponível (vínculo atual)":"Account unavailable (current link)","Usuário vinculado.":"User linked.","Vínculo removido.":"Link removed.","Nome da pessoa":"Person name","Pessoas":"People","Disponível para administrador conectado.":"Available to connected administrators.","Carregando cadastros…":"Loading records…","Adicionar":"Add","Nenhuma pessoa cadastrada.":"No people registered.","Usuário do Home Assistant: ":"Home Assistant user: ","Cadastro indisponível":"Record unavailable","Voltar para Pessoas":"Back to people","Ações da credencial":"Credential actions","Editar nome":"Edit name","Excluir credencial":"Remove credential","Este é o último acesso registrado. Para excluí-lo, remova a pessoa inteira.":"This is the last registered credential. To remove it, remove the person.","Voltar para ":"Back to ","Adicionar acesso":"Add credential","Permissões de acesso":"Access permissions","Usuário do Home Assistant":"Home Assistant user","Não vinculado":"Not linked","Credenciais":"Credentials","Digital":"Fingerprint"," · Emergência":" · Emergency","Nenhum acesso cadastrado.":"No credentials registered.","Excluir pessoa":"Remove person","Processando…":"Processing…"};
  const peopleT=(h,m)=>/^pt(?:[-_]|$)/i.test(h?.locale?.language||h?.language||"pt-BR")?m:peopleTEN[m]||m;
  class PeopleCard extends HTMLElement {
    _t(message){return peopleT(this._h,message);}
    constructor(){super();this.attachShadow({mode:'open'});this._epoch=0;this._seq=0;this._busy=false;}
    setConfig(c){if(!['list','person','credential'].includes(c.mode))throw Error('Página inválida');this._mode=c.mode;this._managed=c.model_id==='LC0001';this._paint();}
    get _allowed(){return !!(this._h?.connected&&this._h.user?.is_admin&&this._h.user.id&&typeof this._h.callWS==='function');}
    set hass(h){const old=this._h;this._h=h;if(!old||old.connection!==h.connection||old.connected!==h.connected||old.user?.id!==h.user?.id||old.user?.is_admin!==h.user?.is_admin){this._stop();this._paint();this._watch();}else if(language(old)!==language(h))this._paint();}
    connectedCallback(){this._backGuard=e=>{if(this._busy&&window.IntelbrasMFRPageUI.backClick(e)){e.preventDefault();e.stopImmediatePropagation();}};document.addEventListener('click',this._backGuard,true);this._paint();this._watch();}
    disconnectedCallback(){document.removeEventListener('click',this._backGuard,true);this._stop();this.shadowRoot.replaceChildren();}
    _stop(){this._epoch++;this._seq++;this._busy=false;this._progress='';this._watching=false;this._data=null;this._accounts=null;this._assigned=[];this._message='';const u=this._unsub;this._unsub=null;if(u)Promise.resolve().then(()=>u()).catch(()=>{});}
    _watch(){if(!this.isConnected||!this._allowed||this._watching)return;this._watching=true;const epoch=this._epoch;
      (async()=>{try{const u=await this._h.connection.subscribeEvents(()=>{if(epoch===this._epoch&&!this._busy)this._load();},'intelbras_mfr_projection_changed');if(epoch!==this._epoch||!this.isConnected){u();return;}this._unsub=u;await this._load();}catch(_){if(epoch===this._epoch){this._message=this._t('Atualização indisponível. Reabra a página.');this._paint();this._initialReady=true;}}})();}
    async _call(service,data={},response=true){const result=await this._h.callWS({type:'call_service',domain:DOMAIN,service,service_data:data,...(response?{return_response:true}:{})});return result?.response??result?.service_response??result;}
    async _load(){if(!this._allowed||!this.isConnected)return;const epoch=this._epoch,seq=++this._seq;try{const [d,accountData,historyData]=await Promise.all([this._call('registry_projection_snapshot'),this._call('account_link_accounts').catch(()=>null),this._mode!=='credential'?this._call('access_history_snapshot').catch(()=>null):Promise.resolve(null)]);const a=d?.values;if(d?.available!==true||d.state!=='native'||d.transmitted!==false||a?.registry_storage?.status!=='verified'||!Number.isInteger(a.generation)||a.generation<0||a.display_truncated!==false||!Array.isArray(a.users)||(this._managed?a.model_id!=='LC0001':a.model_id==='LC0001'))throw Error('Registro indisponível');const accounts=Object.fromEntries(((accountData?.accounts)||[]).filter(x=>x&&typeof x.id==='string'&&typeof x.name==='string').map(x=>[x.id,x]));if(epoch===this._epoch&&seq===this._seq){this._data=a;this._accounts=accounts;this._assigned=historyData?.available===true&&historyData.transmitted===false&&Array.isArray(historyData.assignments)?historyData.assignments:[];}}catch(_){if(epoch===this._epoch&&seq===this._seq){this._data=null;this._accounts=null;this._message=this._t('Cadastros indisponíveis. Reabra a página.');}}finally{if(epoch===this._epoch&&seq===this._seq){this._paint();this._initialReady=true;}}}
    _users(){const a=this._data;return (a?.users||[]).filter(u=>u?.status==='confirmed'&&u.generation===a.generation&&Number.isInteger(u.id)&&u.id>0&&typeof u.name==='string'&&Array.isArray(u.credentials));}
    _credentials(u){return u.credentials.filter(c=>c?.status==='confirmed'&&c.generation===this._data.generation&&(['bio','pin'].includes(c.kind)||(this._managed&&c.kind==='rfid'))&&Number.isInteger(c.id)&&c.id>0&&/^[a-f0-9]{32}$/.test(c.record_id||''));}
    _kind(c){return c.kind==='rfid'?(english(this._h)?'RFID tag':'Tag RFID'):c.kind==='bio'?this._t('Digital'):'PIN';}
    _kindIcon(c){return c.kind==='rfid'?'mdi:card-account-details-outline':c.kind==='bio'?'mdi:fingerprint':'mdi:key-variant';}
    _policy(u){if(this._managed)return '';const p=u.policy_evidence;return p?.pending?this._t('Alteração pendente'):p?.status==='confirmed'?(p.policy?.mode==='permanent'?this._t('Permanente'):p.policy?.mode==='period'?this._t('Por período'):this._t('Permissão não reconhecida')):this._t('Permissão não informada');}
    _linkedAccount(u){const id=typeof u.ha_account_id==='string'?u.ha_account_id:'';return id?this._accounts?.[id]||{id,name:this._t('Conta indisponível'),badge:'HA'}:null;}
    _button(text,fn,cls='',ico){const b=el('button',undefined,cls);b.type='button';if(ico)b.append(icon(ico));b.append(el('span',text));b.disabled=this._busy;b.onclick=fn;return b;}
    _row(title,sub,ico,fn){const b=this._button('',fn,'row');b.replaceChildren(icon(ico));const body=el('span',undefined,'body');body.append(el('strong',title),el('span',sub,'sub'));b.append(body,icon('mdi:chevron-right'));return b;}
    _assignedSection(card,profile=null){
      const rows=(this._assigned||[]).filter(x=>profile===null?!x.profile_id:x.profile_id===profile);
      const en=english(this._h);
      if(!rows.length)return;
      card.append(el('div',undefined,'section-gap'),el('h3',en?'Assigned credentials':'Acessos atribuídos'),el('p',en?'Local identification only. Manage assignments in Access history.':'Identificação local. Gerencie as atribuições no histórico de acessos.','notice'));
      const grouped=new Map();
      for(const row of rows){const key=profile===null?row.person:row.kind;const list=grouped.get(key)||[];list.push(row);grouped.set(key,list);}
      for(const [key,list] of grouped){
        const title=profile===null?key:this._kind({kind:key});
        const sub=profile===null?(en?list.length+' assigned credentials':list.length+' acessos atribuídos'):list.map(x=>'#'+x.slot+(x.available?'':(en?' (unavailable)':' (indisponível)'))).join(' · ');
        card.append(this._row(title,sub,profile===null?'mdi:account-circle-outline':this._kindIcon({kind:key}),()=>go('historico')));
      }
    }
    _personPath(u){return `pessoa?user=${u.id}&generation=${u.generation}&profile=${u.profile_id}`;}
    _label(u){return `#${u.id} · ${u.name}`;}
    async _choose(kind,option,current,profile){const r=await this._call('selection_form_read',{kind});if(!current()||r?.available!==true||r.transmitted!==false||!r.options?.includes(option)||!/^[a-f0-9]{64}$/.test(r.binding||''))throw Error('Seleção indisponível');if(r.selected===option&&r.profile_id===profile)return;const d=await this._call('selection_form_choose',{kind,binding:r.binding,option,expected_profile_id:profile});if(!current()||d?.available!==true||d.transmitted!==false||d.selected!==option||d.profile_id!==profile)throw Error('Seleção alterada');}
    async _task(fn){if(!this._allowed||this._busy||!this.isConnected)return;const epoch=this._epoch,current=()=>epoch===this._epoch&&this.isConnected&&this._allowed;this._busy=true;this._message='';this._paint();try{await fn(current);}catch(_){if(current())this._message=this._t('Não foi possível concluir. Confira o resultado antes de repetir.');}finally{if(current()){this._busy=false;this._progress='';await this._load();}}}
    _open(u,path){if(this._managed&&path==='cadastro-acesso'){go(path+'?user='+u.id+'&generation='+u.generation+'&profile='+u.profile_id);return;}return this._task(async current=>{await this._choose('user',this._label(u),current,u.profile_id);if(current())go(path+'?user='+u.id+'&generation='+u.generation+'&profile='+u.profile_id);});}
    _remove(u,c){return this._task(async current=>{const kind=c?'credential':'user';await this._choose('user',this._label(u),current,u.profile_id);if(c)await this._choose('credential',`${c.kind==='bio'?'Digital':'PIN'} #${c.id}`,current,u.profile_id);if(!current())return;
      const r=await this._call('confirmation_form_read',{kind});const label=c?`${u.name} · ${c.kind==='bio'?'Digital':'PIN'} #${c.id}`:u.name;
      // Compare both the selection and the backend's bound confirmation. No
      // destructive action is made from a URL, stale inventory or a mere name.
      const selection=await this._call('selection_form_snapshot');if(!current()||selection?.available!==true||selection.user!==this._label(u)||(c&&selection.credential!==`${c.kind==='bio'?'Digital':'PIN'} #${c.id}`)||r?.available!==true||r.kind!==kind||r.transmitted!==false||r.label!==label||!/^[a-f0-9]{64}$/.test(r.binding||'')||r.target?.user_id!==u.id||r.target?.generation!==u.generation||(!c&&r.target?.profile_id!==u.profile_id)||(c&&r.target?.record_id!==c.record_id)||r.phrase!==(c?'REMOVER':'EXCLUIR '+u.name))throw Error('Alvo alterado');
      if(!await window.IntelbrasMFRPageUI.confirm(this,english(this._h)?(c?`Remove ${c.label||(c.kind==='bio'?'this fingerprint':'this PIN')} for ${u.name}? This credential will no longer work.`:`Remove ${u.name} and all their credentials from the lock?`):(c?`Excluir ${c.label|| (c.kind==='bio'?'esta digital':'este PIN')} de ${u.name}? Este acesso deixará de funcionar.`:`Excluir ${u.name} e todos os seus acessos da fechadura?`)))return;
      if(!current())return;const saved=await this._call('confirmation_form_save',{kind,binding:r.binding,value:r.phrase});if(!current()||saved?.saved!==true||saved.transmitted!==false)throw Error('Confirmação recusada');
      // Coordinator rechecks the bound target, administrator and interlocks.
      this._progress=c?this._t('Excluindo acesso…'):this._t('Excluindo pessoa…');this._paint();
      // The write is never retried. A transport error can still mean the lock received it.
      let dispatchError=false;
      try{await window.IntelbrasMFRPageUI.readTimeout(this._call(c?'request_credential_removal':'request_user_removal',{binding:r.binding},false),12000);}catch(_){dispatchError=true;}
      const finish=()=>{if(!current())return;const path=c?this._personPath(u):'pessoas',target=ROOT+path;
        const replace=()=>{history.replaceState({from:ROOT+(c?'pessoas':'pagina-principal')},'',target);window.dispatchEvent(new CustomEvent('location-changed',{detail:{replace:true}}));};
        // Keep the ordinary one-level back stack; direct entries use an explicit destination.
        if(history.state?.from===target){const origin=location.pathname+location.search;window.IntelbrasMFRPageUI.goBack();setTimeout(()=>{if(current()&&location.pathname+location.search===origin)replace();},350);}else replace();};
      const read=service=>window.IntelbrasMFRPageUI.readTimeout(this._call(service)).catch(()=>null);
      const check=async()=>{
        const [d,co]=await Promise.all([read('registry_projection_snapshot'),c?Promise.resolve(null):read('coordinator_presentation_snapshot')]);
        if(!current())return false;
        const completion=co?.values?.user_removal?.completion;
        if(!c&&co?.available===true&&co.transmitted===false&&completion?.user_id===u.id&&completion.generation===u.generation&&completion.profile_id===u.profile_id&&Number.isInteger(completion.started_at)&&completion.started_at>0)return true;
        const a=d?.values;
        if(d?.available!==true||d.state!=='native'||d.transmitted!==false||a?.registry_storage?.status!=='verified'||a.generation!==u.generation||!Array.isArray(a.users))return false;
        const row=a.users.find(x=>x.id===u.id&&x.generation===u.generation&&x.profile_id===u.profile_id);
        // A full verified registry can also reconcile a confirmed removal after reconnect.
        // Do not treat an incomplete projection or the absence of a credential as success.
        return c?row?.credentials?.some(x=>x.record_id===c.record_id&&x.status==='retired')===true:(a.display_truncated===false&&!row)||(row?.status==='retired'&&co?.available===true&&co.transmitted===false&&co?.values?.user_removal?.state==='idle');
      };
      const end=Date.now()+65000;
      do{if(!current())return;if(await check()){finish();return;}if(!current())return;await new Promise(r=>setTimeout(r,700));}while(Date.now()<end);
      // One final read prevents a just-completed commit from displaying a false timeout.
      if(current()&&await check()){finish();return;}
      if(current())this._message=dispatchError?this._t('Não foi possível verificar o resultado da exclusão. Confira a fechadura antes de tentar novamente.'):this._t('Não foi possível confirmar a exclusão. Confira a fechadura antes de tentar novamente.');
    });}

    _credentialTarget(u,c){return {record_id:c.record_id,profile_id:u.profile_id,generation:u.generation,kind:c.kind,slot:c.id,expected_label:c.label};}
    _managedRenameCredential(u,c){return this._task(async current=>{
      const name=await window.IntelbrasMFRPageUI.prompt(this,this._t('Nome do acesso'),c.label);
      if(!current()||name===null||!name.trim()||name.trim()===c.label)return;
      const r=await this._call('managed_credential_label_set',{...this._credentialTarget(u,c),label:name.trim()});
      if(!current()||r?.transmitted!==false||r.record_id!==c.record_id||r.label!==name.trim())throw Error('not saved');
      this._message=this._t('Nome atualizado.');
    });}
    _managedRemove(u,c){return this._task(async current=>{
      const message=c?(english(this._h)?'Remove this credential from the lock? Keep another way to enter.':'Excluir esta credencial da fechadura? Mantenha outra forma de acesso.'):
        (english(this._h)?'Verify in person that this group has no credentials, including credentials not listed here, before removing it.':'Verifique presencialmente que este grupo não possui nenhuma credencial, inclusive acessos não exibidos aqui, antes de excluí-lo.');
      if(!await window.IntelbrasMFRPageUI.confirm(this,message)||!current())return;
      const target=c?{...this._credentialTarget(u,c),confirmation:'OWNER_APPROVED'}:
        {profile_id:u.profile_id,generation:u.generation,group_id:u.id,expected_name:u.name,confirmation:'OWNER_VERIFIED_EMPTY_GROUP'};
      const r=await this._call(c?'managed_credential_remove':'managed_person_remove',target);
      if(!current()||r?.state!=='awaiting_application_evidence'||!/^[a-f0-9]{32}$/.test(r.operation_id||''))throw Error('not confirmed');
      go('operacoes-pendentes');
    });}
    _renameCredential(c){return this._task(async current=>{const name=await window.IntelbrasMFRPageUI.prompt(this,this._t('Nome do acesso'),c.label||'');if(!current()||name===null||!name.trim())return;const r=await this._call('credential_label_set',{record_id:c.record_id,expected_label:c.label||'',label:name.trim()});if(!current()||r?.local_only!==true||r.record_id!==c.record_id||r.label!==name.trim())throw Error('not saved');this._message=this._t('Nome atualizado.');});}
    _accountLink(u){return this._task(async current=>{
      const target={profile_id:u.profile_id,generation:u.generation};
      const d=await this._call('account_link_read',target);
      if(!current()||d?.transmitted!==false||d.profile_id!==u.profile_id||d.generation!==u.generation||d.name!==u.name||!/^[a-f0-9]{64}$/.test(d.binding||'')||!Array.isArray(d.accounts)||d.accounts.some(a=>!a||!/^[a-f0-9]{32}$/.test(a.id)||typeof a.name!=='string'))throw Error('Cadastro alterado');
      const choices=[{id:'',name:this._t('Nenhum usuário')},...d.accounts];
      if(d.account_id&&!choices.some(a=>a.id===d.account_id))choices.push({id:d.account_id,name:this._t('Conta indisponível (vínculo atual)')});
      const account_id=await window.IntelbrasMFRPageUI.choose(this,english(this._h)?`Identify ${this._managed?'fingerprint, PIN or RFID':'fingerprint or PIN'} accesses by ${u.name} in Home Assistant activity. Linking does not grant permissions.`:('Identifique os acessos por '+(this._managed?'digital, PIN ou RFID':'digital ou PIN')+' de '+u.name+' na atividade do Home Assistant. O vínculo não concede permissões.'),choices,d.account_id||'');
      if(!current()||account_id===null||account_id===d.account_id)return;
      if(!choices.some(a=>a.id===account_id))throw Error('Conta inválida');
      const r=await this._call('account_link_save',{...target,binding:d.binding,account_id});
      if(!current()||r?.transmitted!==false||r.profile_id!==u.profile_id||r.account_id!==account_id)throw Error('Vínculo não confirmado');
      this._message=account_id?this._t('Usuário vinculado.'):this._t('Vínculo removido.');
    });}
    _rename(u){if(this._managed)return this._task(async current=>{const name=await window.IntelbrasMFRPageUI.prompt(this,this._t('Nome da pessoa'),u.name);if(!current()||name===null||!name.trim()||name.trim()===u.name)return;const r=await this._call('managed_person_rename',{profile_id:u.profile_id,generation:u.generation,expected_name:u.name,label:name.trim()});if(!current()||r?.transmitted!==false||r.profile_id!==u.profile_id||r.name!==name.trim())throw Error('not saved');});return this._task(async current=>{await this._choose('user',this._label(u),current,u.profile_id);const d=await this._call('rename_form_read');if(!current()||d?.available!==true||d.transmitted!==false||d.name!==u.name||d.profile_id!==u.profile_id||d.selection!==this._label(u)||!/^[a-f0-9]{64}$/.test(d.binding||''))throw Error('Seleção alterada');const name=await window.IntelbrasMFRPageUI.prompt(this,this._t('Nome da pessoa'),u.name);if(name===null||!name.trim()||name.trim()===u.name)return;if(!current())return;await this._call('rename_form_save',{binding:d.binding,name:name.trim()});});}
    _paint(){if(!this._mode)return;const card=el('ha-card'),s=el('style',style);const header=el('div',undefined,'head');card.append(header);const params=new URLSearchParams(window.location.search),users=this._users();
      if(!this._allowed||!this._data){header.append(el('h3',this._t('Pessoas')));card.append(el('p',!this._allowed?this._t('Disponível para administrador conectado.'):this._message||this._t('Carregando cadastros…'),'notice'));this.shadowRoot.replaceChildren(s,card);return;}
      if(this._mode==='list'){header.append(el('h2',this._t('Pessoas')));header.append(this._button(this._t('Adicionar'),()=>go('adicionar-pessoa'),'primary','mdi:plus'));if(!users.length)card.append(el('p',this._t('Nenhuma pessoa cadastrada.'),'notice'));for(const u of users){const cs=this._credentials(u),row=this._row(u.name,this._policy(u),'mdi:account-circle-outline',()=>go(this._personPath(u)));const chips=el('span',undefined,'chips');const linked=this._linkedAccount(u);if(linked){const chip=el('span',undefined,'chip account-link');chip.title=this._t('Usuário do Home Assistant: ')+linked.name;chip.append(icon('mdi:account-circle-outline'),el('span',linked.badge||'HA'));chips.append(chip);}for(const [kind,ico] of [['bio','mdi:fingerprint'],['pin','mdi:key-variant'],...(this._managed?[['rfid','mdi:card-account-details-outline']]:[])]){const n=cs.filter(c=>c.kind===kind).length;if(n){const chip=el('span',undefined,'chip');chip.append(icon(ico),el('span',String(n)));chips.append(chip);}}row.insertBefore(chips,row.lastChild);card.append(row);}this._assignedSection(card);}
      else{const record=params.get('record'), matches=this._mode==='person'?users.filter(u=>String(u.id)===params.get('user')&&String(u.generation)===params.get('generation')&&u.profile_id===params.get('profile')).map(u=>({u,c:null})):users.flatMap(u=>this._credentials(u).filter(c=>c.record_id===record).map(c=>({u,c})));const r=matches.length===1?matches[0]:null;
        if(!r){header.append(el('h3',this._t('Cadastro indisponível')));card.append(this._button(this._t('Voltar para Pessoas'),()=>go('pessoas')));}
        else{const {u,c}=r,cs=this._credentials(u);if(c){header.append(el('h3',this._t('Ações da credencial')));if(this._managed){card.append(this._button(this._t('Editar nome'),()=>this._managedRenameCredential(u,c),'','mdi:pencil-outline'),this._button(this._t('Excluir credencial'),()=>this._managedRemove(u,c),'danger','mdi:delete-outline'));}else{card.append(this._button(this._t('Editar nome'),()=>this._renameCredential(c),'','mdi:pencil-outline'));if(cs.length>1)card.append(this._button(this._t('Excluir credencial'),()=>this._remove(u,c),'danger','mdi:delete-outline'));else card.append(el('p',this._t('Este é o último acesso registrado. Para excluí-lo, remova a pessoa inteira.'),'notice'));}card.append(this._button(this._t('Voltar para ')+u.name,()=>go(this._personPath(u))));}
          else{const linked=this._linkedAccount(u);header.append(el('h2',u.name));header.append(this._button(this._t('Adicionar acesso'),()=>this._open(u,'cadastro-acesso'),'primary','mdi:plus'));card.append(el('div',undefined,'section-gap'));if(!this._managed)card.append(this._row(this._t('Permissões de acesso'),this._policy(u),'mdi:calendar-lock',()=>this._open(u,'permissoes')));card.append(this._row(this._t('Usuário do Home Assistant'),linked?linked.name:this._t('Não vinculado'),'mdi:account-circle-outline',()=>this._accountLink(u)),el('h3',this._t('Credenciais')));for(const c of cs)card.append(this._row(c.label||this._kind(c),this._kind(c)+(c.emergency?this._t(' · Emergência'):''),this._kindIcon(c),()=>go('credencial?record='+encodeURIComponent(c.record_id))));if(!cs.length)card.append(el('p',this._t('Nenhum acesso cadastrado.'),'notice'));this._assignedSection(card,u.profile_id);const actions=el('div',undefined,'actions');actions.append(this._button(this._t('Editar nome'),()=>this._rename(u),'','mdi:pencil-outline'));if(!this._managed)actions.append(this._button(this._t('Excluir pessoa'),()=>this._remove(u,null),'danger','mdi:delete-outline'));else if(!cs.length)actions.append(this._button(this._t('Excluir pessoa'),()=>this._managedRemove(u,null),'danger','mdi:delete-outline'));else card.append(el('p',english(this._h)?'Remove all credentials before removing this person.':'Exclua todas as credenciais antes de excluir a pessoa.','notice'));card.append(actions);}}}
      if(this._busy||this._message){const status=el('p',this._busy?(this._progress||this._t('Processando…')):this._message,'notice');status.setAttribute('role','status');card.append(status);}this.shadowRoot.replaceChildren(s,card);
    }
  }
  class QuickNavigation extends HTMLElement {
    constructor(){super();this.attachShadow({mode:'open'});}
    setConfig(c){this._managed=c?.model_id==='LC0001';this._render();} set hass(h){const admin=h?.user?.is_admin===true;const changed=language(this._h)!==language(h);this._h=h;if(admin!==this._admin||changed){this._admin=admin;this._render();}}
    _render(){const css=el('style',style+`:host{display:block;padding:0!important;box-sizing:border-box; margin-block:0; }.links{display:grid;margin:14px 0;grid-template-columns:repeat(2,minmax(0,1fr));align-items:stretch;gap:8px}.links button{box-sizing:border-box;display:flex;align-items:center;justify-content:center;align-self:stretch;width:100%;height:100%;min-height:50px;margin:0;gap:8px;background:var(--card-background-color);text-align:center;line-height:1.3;padding:10px 8px}.links ha-icon{display:block;flex:0 0 24px;width:24px;height:24px;--mdc-icon-size:24px}.links span{display:block;min-width:0;overflow-wrap:anywhere}`),links=el('div',undefined,'links');
      for(const [label,ico,path] of [['Pessoas','mdi:account-group-outline','pessoas'],['Senhas temporárias','mdi:key','senhas-temporarias'],...(this._managed&&this._admin===true?[['Operações pendentes','mdi:clipboard-check-outline','operacoes-pendentes']]:[])]){if(path==='pessoas'&&this._admin!==true)continue;const b=el('button');b.type='button';b.append(icon(ico),el('span',path==='operacoes-pendentes'&&english(this._h)?'Pending operations':t(this._h,label)));b.onclick=()=>go(path);links.append(b);}if(this._admin!==true)links.style.gridTemplateColumns='1fr';if(this._managed&&this._admin!==true){this.hidden=true;this.shadowRoot.replaceChildren();this._initialReady=true;return;}this.hidden=false;this.shadowRoot.replaceChildren(css,links);this._initialReady=true;}
  }
  if(!customElements.get('intelbras-mfr-quick-navigation-card'))customElements.define('intelbras-mfr-quick-navigation-card',QuickNavigation);
  if(!customElements.get('intelbras-mfr-overview-header-card'))customElements.define('intelbras-mfr-overview-header-card',OverviewHeader);
  if(!customElements.get('intelbras-mfr-people-card'))customElements.define('intelbras-mfr-people-card',PeopleCard);
})();

(() => {
const TAG='intelbras-mfr-enrollment-exit-card';if(customElements.get(TAG))return;
const enrollmentEN={"Confira o resultado do cadastro antes de sair.":"Check the enrollment result before leaving.","O cadastro foi concluído antes do cancelamento.":"Enrollment completed before cancellation.","Não foi possível verificar o cadastro. Aguarde antes de sair.":"Could not verify enrollment. Wait before leaving.","Aguarde o início do cadastro para cancelar.":"Wait for enrollment to start before cancelling.","O cadastro em andamento será cancelado. Deseja continuar?":"The current enrollment will be cancelled. Continue?","Cancelar cadastro?":"Cancel enrollment?","Cancelar cadastro":"Cancel enrollment","Aguarde o encerramento do cadastro.":"Wait for enrollment to end.","Não foi possível cancelar agora. Aguarde o encerramento ou confira a fechadura.":"Could not cancel now. Wait for enrollment to end or check the lock.","Cancelamento solicitado…":"Cancellation requested…"};
const enrollmentEnglish=h=>!/^pt(?:[-_]|$)/i.test(h?.locale?.language||h?.language||'pt-BR');
const enrollmentText=(h,m)=>enrollmentEnglish(h)&&Object.hasOwn(enrollmentEN,m)?enrollmentEN[m]:m;
class EnrollmentExit extends HTMLElement{
 constructor(){super();this.attachShadow({mode:'open'});this._seq=0;this._back=e=>{if(window.IntelbrasMFRPageUI.backClick(e)&&(this._pending||this._profile||this._busy)){e.preventDefault();e.stopImmediatePropagation();this._cancel(true);}};}
 setConfig(){} set hass(h){const old=this._h;this._h=h;if(!old||old.connection!==h.connection||old.connected!==h.connected||old.user?.id!==h.user?.id){this._stop();this._watch();}else if(enrollmentEnglish(old)!==enrollmentEnglish(h))this._paint();}
 connectedCallback(){document.addEventListener('click',this._back,true);this._watch();} disconnectedCallback(){document.removeEventListener('click',this._back,true);this._stop();}
 _stop(){this._seq++;const u=this._unsub;this._unsub=null;this._watching=false;this._pending=false;this._profile=false;this._operation=null;this._leave=false;this._error='';this._busy=false;if(u)Promise.resolve().then(()=>u()).catch(()=>{});}
 async _watch(){if(!this.isConnected||!this._h?.connected||!this._h.user?.is_admin||this._watching)return;this._watching=true;const h=this._h;try{const u=await h.connection.subscribeEvents(()=>this._load(),'intelbras_mfr_projection_changed');if(!this.isConnected||this._h.connection!==h.connection){u();return;}this._unsub=u;await this._load();}catch(_){this._initialReady=true;this._paint();}}
 async _load(){const n=++this._seq;try{const r=await this._h.callWS({type:'call_service',domain:'intelbras_mfr',service:'registry_projection_snapshot',service_data:{},return_response:true});const d=r.response??r.service_response??r;if(n!==this._seq||!this.isConnected)return;if(d.available!==true||d.transmitted!==false||d.values?.registry_storage?.status!=='verified'||d.values?.enrollment_interlocks_ready!==true)throw Error('unavailable');const v=d.values;this._profile=v.enrollment_profile_pending==='on';this._pending=v.enrollment_credential_pending==='on';this._operation=v.enrollment_references?.credential?.operation_id;this._attempted=v.enrollment_cancel_attempted==='on';if(this._leave&&!this._pending&&!this._profile){this._leave=false;if(v.enrollment_review_required==='on')this._error='Confira o resultado do cadastro antes de sair.';else if(v.enrollment_outcome==='success')this._error='O cadastro foi concluído antes do cancelamento.';else{this._error='';window.IntelbrasMFRPageUI.goBack();}}else if(!this._pending&&!this._profile&&!this._leave)this._error='';}catch(_){if(n===this._seq)this._error='Não foi possível verificar o cadastro. Aguarde antes de sair.';}finally{if(n===this._seq){this._initialReady=true;this._paint();}}}
 async _cancel(leave){if(this._busy)return;if(this._profile){this._error='Aguarde o início do cadastro para cancelar.';this._paint();return;}if(!this._pending)return;if(this._attempted){this._leave=leave;this._paint();return;}const op=this._operation,h=this._h;if(!/^[a-f0-9]{32}$/.test(op||''))return;this._busy=true;this._paint();try{if(!await window.IntelbrasMFRPageUI.confirm(this,enrollmentText(this._h,'O cadastro em andamento será cancelado. Deseja continuar?'),{title:enrollmentText(this._h,'Cancelar cadastro?'),confirmText:enrollmentText(this._h,'Cancelar cadastro'),destructive:true}))return;if(!this.isConnected||this._h?.connection!==h.connection||this._h?.user?.id!==h.user?.id||this._operation!==op||!this._pending)return;const r=await this._h.callWS({type:'call_service',domain:'intelbras_mfr',service:'cancel_enrollment',service_data:{expected_operation_id:op},return_response:true});const d=r.response??r.service_response??r;if(d.requested!==true)throw Error('not sent');this._leave=leave;this._error='Aguarde o encerramento do cadastro.';await this._load();}catch(_){this._error='Não foi possível cancelar agora. Aguarde o encerramento ou confira a fechadura.';}finally{this._busy=false;this._paint();}}
 _paint(){this.style.display=this._pending||this._error?'block':'none';const c=document.createElement('ha-card');c.style.cssText='padding:12px 16px;display:grid;gap:8px';if(this._error){const p=document.createElement('span');p.textContent=enrollmentText(this._h,this._error);c.append(p);}if(this._pending){const b=document.createElement('button');b.textContent=enrollmentText(this._h,this._attempted?'Cancelamento solicitado…':'Cancelar cadastro');b.disabled=this._busy||this._attempted;b.style.cssText='font:inherit;padding:10px;border:1px solid var(--divider-color);border-radius:8px;background:transparent;color:var(--error-color);cursor:pointer';b.onclick=()=>this._cancel(false);c.append(b);}this.shadowRoot.replaceChildren(c);}
}customElements.define(TAG,EnrollmentExit);
})();

(()=>{const tag='intelbras-mfr-position-card';if(customElements.get(tag))return;const EN={"Trancada":"Locked","Destrancada":"Unlocked","Falha no travamento":"Locking failure","Comunicação indisponível.":"Communication unavailable.","Última posição conhecida: ":"Last known position: ","Aguardando informação da fechadura.":"Waiting for lock status.","Falha no travamento. Confira a fechadura.":"Locking failure. Check the lock."};const t=(h,m)=>/^pt(?:[-_]|$)/i.test(h?.locale?.language||h?.language||"pt-BR")?m:EN[m]||m;class PositionCard extends HTMLElement{constructor(){super();this.attachShadow({mode:'open'});}setConfig(c){this._entity=c.entity;this._paint();}set hass(h){this._h=h;this._paint();}_paint(){const st=this._h?.states?.[this._entity],a=st?.attributes||{},s=st?.state,known={locked:t(this._h,'Trancada'),unlocked:t(this._h,'Destrancada'),jammed:t(this._h,'Falha no travamento')};let text='';if(s==='unavailable'||!st)text=t(this._h,'Comunicação indisponível.');if(a.mfr_state_source!=='mqtt_report'||!known[s]||s==='unavailable'){const last=known[a.mfr_last_known_state]||known[s];if(last)text+=(text?' ':'')+t(this._h,'Última posição conhecida: ')+last+'.';else if(!text)text=t(this._h,'Aguardando informação da fechadura.');}else if(s==='jammed')text=t(this._h,'Falha no travamento. Confira a fechadura.');this.style.display=text?'':'none';const c=document.createElement('ha-card');c.style.cssText='padding:16px;font-size:14px';c.textContent=text;this.shadowRoot.replaceChildren(c);}}customElements.define(tag,PositionCard);})();
