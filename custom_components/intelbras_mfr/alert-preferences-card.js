/* Keep child cards stable across unrelated HA updates and equivalent setConfig calls. */
(() => {
  function canonical(value) {
    if (Array.isArray(value)) return value.map(canonical);
    if (value && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]));
    return value;
  }
  function fingerprint(value) { return JSON.stringify(canonical(value)); }
  function forwardHass(wrapper, ids) {
    const hass = wrapper._hass;
    if (!wrapper._card || !hass) return;
    const signature = fingerprint([ids.map(id => {
      const state = hass.states?.[id];
      return [id, state?.state, state?.attributes, hass.entities?.[id]];
    }), hass.locale, hass.language, hass.themes, hass.user?.id, hass.user?.is_admin]);
    if (wrapper._forwardedCard === wrapper._card && wrapper._forwardedSignature === signature &&
        wrapper._forwardedConnection === hass.connection && wrapper._forwardedConnected === hass.connected) return;
    wrapper._forwardedCard = wrapper._card;
    wrapper._forwardedSignature = signature;
    wrapper._forwardedConnection = hass.connection;
    wrapper._forwardedConnected = hass.connected;
    wrapper._card.hass = hass;
  }
  function configChanged(wrapper, config) {
    const signature = fingerprint(config);
    if (signature === wrapper._configSignature) return false;
    wrapper._configSignature = signature;
    wrapper._config = config;
    wrapper._signature = undefined;
    return true;
  }
/* Dynamic wrapper around HA's native entities card. No custom service calls. */
(() => {
  const TAG = 'intelbras-mfr-alert-preferences-card';
  const alertsEN={"Notificações":"Notifications","Lingueta bloqueada":"Blocked bolt","Possível arrombamento":"Possible tampering","Falhas consecutivas de acesso":"Repeated access failures","Bateria baixa":"Low battery","Limite do aviso de bateria":"Low battery warning threshold","Aviso a cada acesso":"Notify on every access","Aguardando os controles de avisos. Confira se as entidades estão habilitadas na integração.":"Waiting for notification controls. Check that the entities are enabled in the integration.","Carregando controles de avisos…":"Loading notification controls…","Não foi possível carregar o cartão. Os controles continuam disponíveis na página da integração.":"Could not load the card. The controls remain available on the integration page."};
  const alertsEnglish=h=>!/^pt(?:[-_]|$)/i.test(h?.locale?.language||h?.language||'pt-BR');
  const alertsT=(h,message)=>alertsEnglish(h)?alertsEN[message]||message:message;
  if (customElements.get(TAG)) return;
  const SPECS = [ ['switch', 'jammed'], ['switch', 'tamper'], ['switch', 'repeated_failures'], ['switch', 'low_battery'], ['number', 'battery_threshold'], ['switch', 'each_access'] ];
  const LABELS={jammed:'Lingueta bloqueada',tamper:'Possível arrombamento',
    repeated_failures:'Falhas consecutivas de acesso',low_battery:'Bateria baixa',
    battery_threshold:'Limite do aviso de bateria',each_access:'Aviso a cada acesso'};
  const MANAGED_KEYS=['repeated_failures','low_battery','battery_threshold','each_access'];
  alertsEN['Tentativa de acesso incorreta']='Incorrect access attempt';
  function selectedSpecs(config) {
    if(config?.preference_keys===undefined)return SPECS;
    const keys=config.preference_keys;
    if(!Array.isArray(keys)||JSON.stringify(keys)!==JSON.stringify(MANAGED_KEYS))return null;
    return SPECS.filter(([,key])=>keys.includes(key));
  }
  function resolve(hass,config) {
    if (!hass?.entities || !hass?.states) return null;
    const specs=selectedSpecs(config);
    if(!specs)return null;
    const managed=config?.preference_keys!==undefined;
    const entries = Object.entries(hass.entities);
    const result = specs.map(([domain, key]) => {
      const matches = entries.filter(([id, meta]) => {
        const state = hass.states[id];
        return id.startsWith(domain + '.') && meta?.platform === 'intelbras_mfr' &&
          meta.translation_key === (managed&&key==='repeated_failures'?'alert_incorrect_credential':'alert_' + key) && state?.attributes?.configuration_kind === 'alert_preference' &&
          state.attributes.preference_key === key;
      });
      return matches.length === 1 ? matches[0][0] : null;
    });
    return result.every(Boolean) ? result : null;
  }
  class MFRAlertPreferencesCard extends HTMLElement {
    constructor() { super(); this.attachShadow({mode:'open'}); this._revision = 0; }
    setConfig(config) { if (configChanged(this, config) && this._hass) this._update(); }
    getCardSize() { return 6; }
    set hass(hass) { this._hass = hass; this._update(); }
    connectedCallback() { if (this._hass) this._update(); }
    _message(message) {
      const card = document.createElement('ha-card');
      const p = document.createElement('div'); p.style.padding = '16px'; p.textContent = alertsT(this._hass,message);
      card.append(p); this.shadowRoot.replaceChildren(card); this._card = null;
    }
    async _update() {
      const ids = resolve(this._hass,this._config); const signature = fingerprint([ids,this._config?.preference_keys,alertsEnglish(this._hass)]);
      if (signature === this._signature) { forwardHass(this, ids || []); return; }
      this._signature = signature; const revision = ++this._revision;
      if (!ids) { this._message('Aguardando os controles de avisos. Confira se as entidades estão habilitadas na integração.'); this._initialReady=true; return; }
      this._message('Carregando controles de avisos…');
      try {
        const helpers = await window.loadCardHelpers();
        if (revision !== this._revision) return;
        const card = await helpers.createCardElement({type:'entities', show_header_toggle:false, entities:ids.map((entity,i) => {const key=selectedSpecs(this._config)[i][1];return {entity,name:alertsT(this._hass,this._config?.preference_keys&&key==='repeated_failures'?'Tentativa de acesso incorreta':LABELS[key])};})});
        if (revision !== this._revision) return;
        this._card = card; forwardHass(this, ids); const heading=document.createElement('h3');heading.textContent=alertsT(this._hass,'Notificações');heading.style.cssText='font-size:16px;font-weight:600;margin:0;padding:16px 16px 0';const wrapper=document.createElement('div');wrapper.style.cssText='background:var(--card-background-color);border:1px solid var(--divider-color);border-radius:var(--ha-card-border-radius,12px);overflow:hidden;--ha-card-border-width:0px;--ha-card-box-shadow:none';wrapper.append(heading,card);this.shadowRoot.replaceChildren(wrapper);this._initialReady=true;
      } catch (error) {
        if (revision !== this._revision) return;
        this._message('Não foi possível carregar o cartão. Os controles continuam disponíveis na página da integração.');
        // A later HA update may retry after the frontend finishes loading.
        this._signature = undefined;this._initialReady=true;
      }
    }
  }
  customElements.define(TAG, MFRAlertPreferencesCard);
})();

/* Independent profile and permission forms. Draft writes are local-only; physical actions require
 * an explicit review bound to the coordinator's exact operational snapshot. */
(() => {
  const TAG='intelbras-mfr-new-profile-policy-card', EDIT_TAG='intelbras-mfr-edit-profile-policy-card';
  const DAYS=[['seg','Seg','Segunda-feira'],['ter','Ter','Terça-feira'],['qua','Qua','Quarta-feira'],['qui','Qui','Quinta-feira'],['sex','Sex','Sexta-feira'],['sab','Sáb','Sábado'],['dom','Dom','Domingo']];
  const FIELDS=['mode',...DAYS.map(([key])=>key),'start_time','end_time','start_date','end_date'];
  function valid(fields) {
    return !!fields && Object.keys(fields).length===FIELDS.length && FIELDS.every(k=>Object.hasOwn(fields,k)) &&
      ['Permanente','Por período'].includes(fields.mode) && DAYS.every(([k])=>typeof fields[k]==='boolean') &&
      ['start_date','end_date'].every(k=>typeof fields[k]==='string' && /^\d{4}-\d{2}-\d{2}$/.test(fields[k])) &&
      ['start_time','end_time'].every(k=>typeof fields[k]==='string' && /^\d{2}:\d{2}:\d{2}$/.test(fields[k]));
  }
  function same(a,b){return valid(a)&&valid(b)&&FIELDS.every(k=>a[k]===b[k]);}
  function el(tag,text){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;return n;}
  // Reuse HA's own registered controls. A detached Lovelace row only triggers
  // the normal lazy import; it never receives hass, mounts or calls a service.
  const haTemporalTags=['ha-date-input','ha-time-input'];
  const haTemporalReady=()=>haTemporalTags.every(tag=>!!customElements.get(tag));
  let temporalLoading;
  async function loadHATemporal(){
    if(haTemporalReady())return true;
    if(typeof window.loadCardHelpers!=='function'||typeof customElements.whenDefined!=='function')return false;
    if(!temporalLoading){
      temporalLoading=(async()=>{
        let timer;
        try{
          return await Promise.race([
            (async()=>{const helpers=await window.loadCardHelpers();
              if(!haTemporalReady())await helpers.createRowElement({type:'input-datetime-entity',entity:'input_datetime.intelbras_mfr_component_loader'});
              await Promise.all(haTemporalTags.map(tag=>customElements.whenDefined(tag)));return haTemporalReady();})(),
            new Promise(resolve=>{timer=setTimeout(()=>resolve(false),4000);})
          ]);
        }catch(error){return false;}finally{clearTimeout(timer);}
      })().finally(()=>{temporalLoading=undefined;});
    }
    return temporalLoading;
  }
  function temporalValue(key,input){
    const raw=typeof input.value==='string'?input.value:'';
    return key.endsWith('_time')&&raw.length===5?raw+':00':raw;
  }
  function temporalValid(key,value){
    if(key.endsWith('_time'))return /^(?:[01]\d|2[0-3]):[0-5]\d:00$/.test(value);
    if(!/^\d{4}-\d{2}-\d{2}$/.test(value))return false;
    const parsed=new Date(value+'T00:00:00Z');
    return Number.isFinite(parsed.getTime())&&parsed.toISOString().slice(0,10)===value;
  }
  const policyTEN={"Permanente":"Permanent","Por período":"Limited period","Digital":"Fingerprint","Nova pessoa":"New person","Permissão de acesso":"Access permission","Permissão atual: ":"Current permission: ","Não informada":"Not set","Formulário disponível somente para administrador conectado.":"Form available to connected administrators only.","Nome da pessoa":"Person name","Usuário do Home Assistant":"Home Assistant user","Nenhum usuário":"No user","Data inicial":"Start date","Data final":"End date","A partir das":"From","Até às (inclusive)":"Until (inclusive)","Confira as datas e horários.":"Check the dates and times.","Dias permitidos":"Allowed days","Todos os dias":"Every day","Segunda a sexta":"Monday to Friday","Fim de semana":"Weekend","Acesso permitido todos os dias, sem restrição de horário.":"Access allowed every day, without time restrictions.","Primeiro acesso":"First credential","Tentar novamente":"Try again","Descartar alterações não salvas?":"Discard unsaved changes?","Criar pessoa e cadastrar acesso":"Create person and enroll credential","Salvar permissões":"Save permissions","Salvar rascunho":"Save draft","Salvando permissões…":"Saving permissions…","Criando pessoa…":"Creating person…","Carregando…":"Loading…","Complete os campos de data e horário.":"Complete the date and time fields.","Alterações não salvas. Salve o rascunho antes de aplicar.":"Unsaved changes. Save the draft before applying.","Selecione pelo menos um dia para aplicar.":"Select at least one day to apply.","Todos os dias selecionados.":"All days selected.","Rascunho carregado. Nenhum comando enviado.":"Draft loaded. No command sent.","Não foi possível carregar o formulário. Tente novamente.":"Could not load the form. Try again.","Rascunho salvo. Nenhum comando enviado à fechadura.":"Draft saved. No command sent to the lock.","Não foi possível salvar. O rascunho pode ter mudado; recarregue antes de tentar novamente.":"Could not save. The draft may have changed; reload before retrying.","Os dados mudaram. Volte à pessoa e abra o formulário novamente.":"The data has changed. Return to the person and reopen the form.","Fique ao lado da fechadura.":"Stay next to the lock.","Mantenha uma forma alternativa de acesso.":"Keep an alternative means of access.","Criar pessoa?":"Create person?","Alterar permissões?":"Change permissions?","Cadastrar":"Enroll","Salvar":"Save","Alteração cancelada.":"Change cancelled.","Permissões salvas com sucesso.":"Permissions saved successfully.","Não foi possível confirmar a alteração. Confira a fechadura antes de repetir.":"Could not confirm the change. Check the lock before retrying.","Solicitação enviada.":"Request sent.","Não foi possível iniciar. Confira se há outra operação em andamento.":"Could not start. Check whether another operation is in progress.","Não foi possível concluir. Confira a fechadura antes de tentar novamente.":"Could not complete. Check the lock before retrying.","Seg":"Mon","Ter":"Tue","Qua":"Wed","Qui":"Thu","Sex":"Fri","Sáb":"Sat","Dom":"Sun","Segunda-feira":"Monday","Terça-feira":"Tuesday","Quarta-feira":"Wednesday","Quinta-feira":"Thursday","Sexta-feira":"Friday","Sábado":"Saturday","Domingo":"Sunday","a":"to","às":"to"};
  policyTEN['Grupo']='Group';policyTEN['Confirme que este grupo não contém acessos externos à integração.']='Confirm that this group contains no credentials outside the integration.';
  const policyT=(h,m)=>/^pt(?:[-_]|$)/i.test(h?.locale?.language||h?.language||"pt-BR")?m:policyTEN[m]||m;
  class PolicyFormCard extends HTMLElement {
    _t(message){return policyT(this._hass,message);}
    constructor(){super();this.attachShadow({mode:'open'});this._epoch=0;this._busy=false;this._notice='';}
    get _kind(){return 'cd';}
    setConfig(config){this._config=config;}
    getCardSize(){return this._fields?.mode==='Por período'?7:4;}
    get _allowed(){return !!this._hass?.user?.is_admin && this._hass.connected!==false && typeof this._hass.callWS==='function';}
    set hass(hass){
      const changed=!this._hass||this._hass.connection!==hass.connection||this._hass.user?.id!==hass.user?.id||this._hass.user?.is_admin!==hass.user?.is_admin||this._hass.connected!==hass.connected;
      const localeChanged=fingerprint(this._hass?.locale)!==fingerprint(hass.locale);
      this._hass=hass;
      if(!changed&&localeChanged&&this._haTemporal&&hass.locale){for(const input of Object.values(this._view?.inputs||{}))input.locale=hass.locale;}
      if(changed){this._epoch++;this._busy=false;this._base=this._fields=null;this._name=this._nameBase=null;this._accountOptions=[];this._accountId='';this._notice='';this._render();if(this._allowed&&this.isConnected)this._load();}
    }
    connectedCallback(){this._backGuard=e=>{if(this._submitting&&window.IntelbrasMFRPageUI.backClick(e)){e.preventDefault();e.stopImmediatePropagation();}};document.addEventListener('click',this._backGuard,true);this._render();if(this._allowed&&!this._fields&&!this._busy)this._load();}
    disconnectedCallback(){document.removeEventListener('click',this._backGuard,true);this._epoch++;this._busy=false;this._submitting=false;this._base=this._fields=null;this._accountOptions=[];this._accountId='';}
    async _call(service,data){
      const response=await this._hass.callWS({type:'call_service',domain:'intelbras_mfr',service,service_data:data,return_response:true});
      return response?.response??response?.service_response??response;
    }
    _accept(response){if(response?.kind!==this._kind||response.transmitted!==false||!valid(response.fields))throw Error('Resposta inválida');this._base={...response.fields};this._fields={...response.fields};}
    async _task(fn, failure){
      if(!this._allowed||this._busy)return;
      const epoch=this._epoch;this._busy=true;this._notice='';this._render();
      try{await fn(()=>epoch===this._epoch&&this._allowed);}
      catch(error){if(epoch===this._epoch)this._notice=failure;}
      finally{if(epoch===this._epoch){this._busy=false;this._render();}}
    }
    async _load(){
      if(this._config?.model_id==='LC0001')return this._loadManaged();
      const epoch=this._epoch;if(!this._allowed||this._busy)return;await this._task(async current=>{const response=await this._call('policy_form_read',{kind:this._kind});if(current()){const ready=!!this._hass.locale&&await loadHATemporal();if(current()){this._haTemporal=ready;this._accept(response);if(this._config?.compact&&this._kind==='cd'){const n=await this._call('name_form_read',{});if(!current()||n?.transmitted!==false||typeof n.name!=='string')throw Error('Nome indisponível');this._nameBase=n.name;this._name=n.name==='Informe o nome'?'':n.name;const m=await this._call('enrollment_mode_form_read',{});if(!current()||!m.available)throw Error('Modalidade indisponível');this._modeBase=this._mode=m.mode;this._modeEditable=m.editable;const accounts=await this._call('account_link_accounts',{});if(!current()||accounts?.transmitted!==false||!Array.isArray(accounts.accounts))throw Error('Usuários indisponíveis');this._accountOptions=accounts.accounts.filter(a=>a&&typeof a.id==='string'&&typeof a.name==='string');if(!this._accountOptions.some(a=>a.id===this._accountId))this._accountId='';if(this._hass.config?.time_zone)this._fields=this._freshFields(this._base);}else if(this._config?.compact&&this._kind==='ce'){const d=await this._call('registry_projection_snapshot',{}),q=new URLSearchParams(location.search);if(!current()||d.available!==true||d.transmitted!==false||d.values?.registry_storage?.status!=='verified')throw Error('Pessoa indisponível');this._person=d.values.users?.find(u=>String(u.id)===q.get('user')&&String(u.generation)===q.get('generation')&&u.profile_id===q.get('profile')&&u.status==='confirmed')||null;const fresh=this._freshFields(this._base);const evidence=this._person?.policy_evidence,p=evidence?.policy;if(evidence?.status==='confirmed'&&p?.mode==='period'){const stamp=n=>this._dateAt(new Date(n*1000));const time=(h,m)=>String(h).padStart(2,'0')+':'+String(m).padStart(2,'0')+':00';this._fields={...fresh,mode:'Por período',start_date:stamp(p.start_epoch),end_date:stamp(p.end_epoch),start_time:time(p.from_hh,p.from_mm),end_time:time(p.to_hh,p.to_mm),...Object.fromEntries(DAYS.map(([k],i)=>[k,!!(p.days_mask&(1<<i))]))};if(!valid(this._fields))throw Error('Permissão indisponível');}else this._fields=fresh;}this._notice=this._config?.compact?'':this._t('Rascunho carregado. Nenhum comando enviado.');}}},this._t('Não foi possível carregar o formulário. Tente novamente.'));if(epoch===this._epoch&&this.isConnected)this._initialReady=true;
    }
    async _loadManaged(){
      const epoch=this._epoch;
      this._managedCreate=null;this._fields=null;
      await this._task(async current=>{
        const [d,a]=await Promise.all([this._call('managed_person_create_form',{}),this._call('account_link_accounts',{})]);
        if(!current()||!this.isConnected)return;
        if(d?.transmitted!==false||!Number.isSafeInteger(d.generation)||typeof d.available!=='boolean'||a?.transmitted!==false||!Array.isArray(a.accounts))throw Error('unavailable');
        this._managedCreate=d;this._managedGroup=d.suggested_group_id;this._fields=this._base={mode:'Permanente'};
        this._accountOptions=a.accounts.filter(x=>x&&typeof x.id==='string'&&typeof x.name==='string');
        this._modeEditable=d.available;this._notice=d.available?'':this._t('Não foi possível iniciar. Confira se há outra operação em andamento.');
      },this._t('Não foi possível carregar o formulário. Tente novamente.'));
      if(epoch===this._epoch&&this.isConnected)this._initialReady=true;
    }
    async _submitManaged(){
      if(this._busy||this._view?.submit?.disabled||!this._managedCreate?.available)return;
      const label=this._name.trim(),group_id=this._managedGroup,generation=this._managedCreate.generation,account_id=this._accountId||'';
      this._submitting=true;let attempted=false;
      try{await this._task(async current=>{
        const message=this._t('Confirme que este grupo não contém acessos externos à integração.')+'\n'+label+' · #'+group_id;
        if(!await window.IntelbrasMFRPageUI.confirm(this,message,{title:this._t('Criar pessoa?'),confirmText:this._t('Cadastrar')}))return;
        if(!current()||!this.isConnected)return;
        attempted=true;
        const d=await this._call('managed_person_create',{generation,group_id,label,account_id,confirmation:'OWNER_VERIFIED_UNUSED_GROUP'});
        if(!current()||!this.isConnected)return;
        const u=d?.user;if(d.transmitted!==false||u?.generation!==generation||u?.group_id!==group_id||u?.label!==label||!/^[a-f0-9]{32}$/.test(u.profile_id||''))throw Error('unconfirmed');
        window.history.replaceState({from:'/dashboard-intelbras-mfr/pessoas'},'','/dashboard-intelbras-mfr/cadastro-acesso?user='+group_id+'&generation='+generation+'&profile='+u.profile_id);
        window.dispatchEvent(new CustomEvent('location-changed',{detail:{replace:true}}));
      },this._t('Não foi possível concluir. Confira a fechadura antes de tentar novamente.'));}
      finally{this._submitting=false;if(attempted){this._managedCreate=null;this._modeEditable=false;}this._refreshStatus();}
    }
    _dateAt(d){const f=new Intl.DateTimeFormat('en-CA',{timeZone:this._hass.config.time_zone,year:'numeric',month:'2-digit',day:'2-digit'}).formatToParts(d),parts=Object.fromEntries(f.map(x=>[x.type,x.value]));return `${parts.year}-${parts.month}-${parts.day}`;}
    _freshFields(base){const now=new Date();return {...base,mode:'Permanente',start_date:this._dateAt(now),end_date:this._dateAt(new Date(now.getTime()+86400000)),start_time:'00:00:00',end_time:'23:59:00',...Object.fromEntries(DAYS.map(([k])=>[k,true]))};}
    async _save(){
      if(this._busy||this._submitting||!this._syncTemporal()||!valid(this._fields)||same(this._base,this._fields))return;
      const expected={...this._base},fields={...this._fields};
      await this._task(async current=>{const response=await this._call('policy_form_replace',{kind:this._kind,expected,fields});if(current()){this._accept(response);this._notice=this._t('Rascunho salvo. Nenhum comando enviado à fechadura.');}},this._t('Não foi possível salvar. O rascunho pode ter mudado; recarregue antes de tentar novamente.'));
    }
    async _submit(){
      if(this._config?.model_id==='LC0001')return this._submitManaged();
      if(!this._syncTemporal()||(!this._config?.compact&&!same(this._base,this._fields))||!valid(this._fields)||this._periodInvalid(this._fields)||(this._config?.compact&&this._kind==='cd'&&!this._name?.trim()))return;
      const fields={...this._fields};
      const name=this._name?.trim(),mode=this._mode,person=this._person,accountId=this._accountId||'';
      this._submitting=true;try{await this._task(async current=>{
        if(this._config?.compact){
          if(this._kind==='ce'){if(!person)throw Error('Pessoa indisponível');const sel=await this._call('selection_form_read',{kind:'user'});if(!current()||!sel.available||sel.selected!==`#${person.id} · ${person.name}`||sel.profile_id!==person.profile_id)throw Error('Seleção alterada');}
          if(this._kind==='cd'&&mode!==this._modeBase){const m=await this._call('enrollment_mode_form_choose',{expected:this._modeBase,option:mode});if(!current()||m.mode!==mode||!m.available)throw Error('Modalidade alterada');this._modeBase=mode;}
          if(this._kind==='cd'&&name!==this._nameBase){const n=await this._call('name_form_save',{expected:this._nameBase,name});if(!current()||n?.name!==name||n.transmitted!==false)throw Error('Nome alterado');this._nameBase=name;}
          if(!same(this._base,fields)){const saved=await this._call('policy_form_replace',{kind:this._kind,expected:{...this._base},fields});if(!current()||saved?.transmitted!==false||!same(saved.fields,fields))throw Error('Proposta alterada');this._accept(saved);}
        }
        const accountParams=this._kind==='cd'?{account_id:accountId}:{};
        const review=await this._call('policy_form_review',{kind:this._kind,...accountParams});
        if(!current())return;
        if(review?.kind!==this._kind||(this._kind==='cd'&&(review.account_id!==accountId||(accountId&&typeof review.account_name!=='string')))||review.transmitted!==false||!same(fields,review.fields)||!Array.isArray(review.target)||review.target.length!==(this._kind==='cd'?2:1)||!review.target.every(x=>typeof x==='string')||(this._config?.compact&&this._kind==='cd'&&(review.target[0]!==name||review.target[1]!==mode))||(this._config?.compact&&this._kind==='ce'&&(review.target[0]!==`#${person.id} · ${person.name}`||review.profile_id!==person.profile_id))||!/^[a-f0-9]{64}$/.test(review.binding??'')){
          this._notice=this._t('Os dados mudaram. Volte à pessoa e abra o formulário novamente.');return;
        }
        const desc=fields.mode==='Permanente'?this._t('Permanente'):`${fields.start_date.split('-').reverse().join('/')} ${this._t('a')} ${fields.end_date.split('-').reverse().join('/')}; ${fields.start_time.slice(0,5)} ${this._t('às')} ${fields.end_time.slice(0,5)}; ${DAYS.filter(([k])=>fields[k]).map(([,n])=>this._t(n)).join(', ')}`;
        const target=this._kind==='cd'?`${name} · ${this._t(mode)}`:person?.name||review.target[0].replace(/^#[1-9][0-9]* · /,'');
        if(!await window.IntelbrasMFRPageUI.confirm(this,`${target}\n${desc}${this._kind==='cd'&&accountId?'\n'+this._t('Usuário do Home Assistant')+': '+review.account_name:''}\n\n${this._kind==='cd'?this._t('Fique ao lado da fechadura.'):this._t('Mantenha uma forma alternativa de acesso.')}`,{title:this._kind==='cd'?this._t('Criar pessoa?'):this._t('Alterar permissões?'),confirmText:this._kind==='cd'?this._t('Cadastrar'):this._t('Salvar')})){this._notice=this._t('Alteração cancelada.');return;}
        if(!current())return;
        if(this._config?.compact&&this._kind==='ce'){const r=await this._call('confirmation_form_read',{kind:'policy'});if(!current()||r?.available!==true||r.transmitted!==false||r.label!==review.target[0]||r.phrase!=='ALTERAR'||!/^[a-f0-9]{64}$/.test(r.binding||''))throw Error('Alvo alterado');const saved=await this._call('confirmation_form_save',{kind:'policy',binding:r.binding,value:r.phrase});if(!current()||saved?.saved!==true||saved.transmitted!==false)throw Error('Confirmação recusada');}
        const result=await this._call('policy_form_submit',{kind:this._kind,binding:review.binding,...accountParams});
        if(!current())return;
        if(result?.started===true&&this._config?.compact&&this._kind==='cd'){const profile=result.operation_id;if(!/^[a-f0-9]{32}$/.test(profile||''))throw Error('operation unavailable');window.history.replaceState({from:'/dashboard-intelbras-mfr/pessoas',mfrCreatedProfile:profile},'','/dashboard-intelbras-mfr/cadastro-acesso');window.dispatchEvent(new CustomEvent('location-changed',{detail:{replace:true}}));return;}
        if(result?.started===true&&this._config?.compact&&this._kind==='ce'){const operation=result.operation_id;if(!/^[a-f0-9]{32}$/.test(operation||''))throw Error('operation unavailable');const end=Date.now()+50000;this._notice=this._t('Salvando permissões…');this._refreshStatus();while(current()&&Date.now()<end){const d=await window.IntelbrasMFRPageUI.readTimeout(this._call('registry_projection_snapshot',{}));if(!current())return;const u=d?.available===true&&d.values?.registry_storage?.status==='verified'&&d.values.users?.find(x=>x.id===person.id&&x.generation===person.generation&&x.profile_id===person.profile_id&&x.status==='confirmed');const p=u?.policy_evidence;if(p?.status==='confirmed'&&p.operation_id===operation&&!p.pending){this._person=u;this._notice=this._t('Permissões salvas com sucesso.');return;}await new Promise(r=>setTimeout(r,700));}if(current())this._notice=this._t('Não foi possível confirmar a alteração. Confira a fechadura antes de repetir.');return;}
        this._notice=result?.started===true?this._t('Solicitação enviada.'):(result?.reason||this._t('Não foi possível iniciar. Confira se há outra operação em andamento.'));
      },this._t('Não foi possível concluir. Confira a fechadura antes de tentar novamente.'));}finally{this._submitting=false;}
    }
    _periodInvalid(f){return f?.mode==='Por período'&&(!DAYS.some(([k])=>f[k])||f.start_date>f.end_date||f.start_time>=f.end_time||!f.start_time.endsWith(':00')||!f.end_time.endsWith(':00'));}
    _syncTemporal(){
      if(!this._fields||this._busy)return false;
      if(this._fields.mode!=='Por período')return true;
      let ok=true;
      for(const [key,input] of Object.entries(this._view?.inputs||{})){
        const value=temporalValue(key,input);
        if(this._fields[key]!==value){this._fields={...this._fields,[key]:value};this._notice='';}
        if(!temporalValid(key,value)||input.validity?.badInput||input.validity?.valid===false||input.reportValidity?.()===false)ok=false;
      }
      this._refreshStatus();return ok;
    }
    _refreshStatus(){
      const f=this._fields,v=this._view;if(!f||!v)return;
      if(this._config?.model_id==='LC0001'){
        if(v.submit)v.submit.disabled=this._busy||!this._name?.trim()||!this._managedCreate?.available||!Number.isInteger(this._managedGroup)||this._managedGroup<1||this._managedGroup>998;
        if(v.notice)v.notice.textContent=this._notice;return;
      }
      const dirty=!same(this._base,f);
      const invalidInput=f.mode==='Por período'&&Object.entries(v.inputs).some(([key,input])=>!temporalValid(key,temporalValue(key,input))||input.validity?.badInput||input.validity?.valid===false);
      if(v.save)v.save.disabled=this._busy||!dirty||!valid(f)||invalidInput;
      if(v.submit)v.submit.disabled=this._busy||(!this._config?.compact&&dirty)||!valid(f)||invalidInput||this._periodInvalid(f)||(this._config?.compact&&this._kind==='cd'&&(!this._name?.trim()||!this._modeEditable))||(this._config?.compact&&this._kind==='ce'&&!this._person);
      if(v.notice)v.notice.textContent=this._busy?(this._submitting?(this._kind==='ce'?this._t('Salvando permissões…'):this._t('Criando pessoa…')):this._t('Carregando…')):this._notice||(invalidInput?this._t('Complete os campos de data e horário.'):dirty&&!this._config?.compact?this._t('Alterações não salvas. Salve o rascunho antes de aplicar.'):'');
      if(v.dayWarning){const selected=DAYS.filter(([k])=>f[k]).length;v.dayWarning.textContent=selected===0?this._t('Selecione pelo menos um dia para aplicar.'):selected===7?this._t('Todos os dias selecionados.'):(this._t('Todos os dias')==='Every day'?`${selected} of 7 days selected.`:`${selected} de 7 dias selecionados.`);v.dayWarning.classList.toggle('warning',selected===0);}
      for(const [key,b] of Object.entries(v.days))b.setAttribute('aria-pressed',String(f[key]));
    }
    _setDays(mask){
      if(this._busy||!this._fields)return;
      this._fields={...this._fields,...Object.fromEntries(DAYS.map(([key],i)=>[key,!!(mask&(1<<i))]))};this._notice='';this._refreshStatus();
    }
    _change(key,value){
      if(this._busy||!this._fields)return;
      this._fields={...this._fields,[key]:value};this._notice='';
      if(key==='mode'){
        const focused=this.shadowRoot.activeElement===this._view?.mode;
        this._render();if(focused)this._view?.mode?.focus?.({preventScroll:true});
      }else this._refreshStatus();
    }
    _render(){
      const view=this._view={inputs:{},days:{}};
      const card=el('ha-card');const style=el('style',`ha-card{padding:16px;display:grid;gap:12px}h3,p{margin:0} .fields{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.fields label{grid-template-rows:1fr auto;min-width:0}.fields input,.fields ha-date-input,.fields ha-time-input{width:100%;min-width:0;display:block}label{display:grid;gap:5px;font-size:13px}select,input,button{font:inherit;color:var(--primary-text-color);background:var(--card-background-color);border:1px solid var(--divider-color);border-radius:8px;padding:9px;box-sizing:border-box;min-width:0}button{cursor:pointer}button:disabled{opacity:.5;cursor:default}.days{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:4px}.days button{padding:8px 0;font-size:13px;min-height:44px}.day-presets{display:flex;flex-wrap:wrap;gap:6px}.day-presets button{font-size:12px;padding:7px 9px}.day-summary{font-size:13px;color:var(--secondary-text-color)}.day-summary.warning{color:var(--error-color)}.days button[aria-pressed=true],.primary{background:var(--primary-color);color:var(--text-primary-color,white)}.actions{display:flex;flex-wrap:wrap;gap:8px}.notice{font-size:13px;color:var(--secondary-text-color)}.notice:empty{display:none}select:focus,input:focus,button:focus-visible{outline:2px solid var(--primary-color);outline-offset:2px}`);
      card.append(el('h3',this._config?.compact&&this._kind==='cd'?this._t('Nova pessoa'):this._t('Permissão de acesso')));if(this._config?.compact&&this._kind==='ce'&&this._person){card.append(el('p',this._person.name));const p=this._person.policy_evidence;card.append(el('p',this._t('Permissão atual: ')+(p?.status==='confirmed'?(p.policy?.mode==='permanent'?this._t('Permanente'):this._t('Por período')):this._t('Não informada'))));}
      if(!this._allowed){card.append(el('p',this._t('Formulário disponível somente para administrador conectado.')));this.shadowRoot.replaceChildren(style,card);return;}
      const button=(label,fn,disabled=false,primary=false)=>{const b=el('button',label);b.type='button';b.disabled=disabled||this._busy;if(primary)b.className='primary';b.addEventListener('click',fn);return b;};
      const f=this._fields;
      if(f){
        if(this._config?.compact&&this._kind==='cd'){const label=el('label',this._t('Nome da pessoa')),input=el('input');input.type='text';input.maxLength=80;input.value=this._name||'';input.disabled=this._busy;input.addEventListener('input',()=>{this._name=input.value;this._refreshStatus();});label.append(input);card.append(label);const accountLabel=el('label',this._t('Usuário do Home Assistant'));const account=el('select');const none=el('option',this._t('Nenhum usuário'));none.value='';account.append(none);for(const row of this._accountOptions||[]){const opt=el('option',row.name);opt.value=row.id;account.append(opt);}account.value=this._accountId||'';account.disabled=this._busy;account.addEventListener('change',()=>{this._accountId=account.value;this._refreshStatus();});accountLabel.append(account);card.append(accountLabel);}
        if(this._config?.model_id==='LC0001'){
          const l=el('label',this._t('Grupo')),input=el('input');input.type='number';input.min='1';input.max='998';input.step='1';input.value=String(this._managedGroup??'');input.disabled=this._busy;input.oninput=()=>{this._managedGroup=input.valueAsNumber;this._refreshStatus();};l.append(input);card.append(l,el('p',this._t('Confirme que este grupo não contém acessos externos à integração.')));
        }else{
        const label=el('label',this._t('Permissão de acesso')),select=el('select');select.disabled=this._busy;view.mode=select;
        for(const mode of ['Permanente','Por período']){const opt=el('option',this._t(mode));opt.value=mode;select.append(opt);}select.value=f.mode;select.addEventListener('change',()=>this._change('mode',select.value));label.append(select);card.append(label);
        if(f.mode==='Por período'){
          const grid=el('div');grid.className='fields';
          for(const [key,title,type] of [['start_date',this._t('Data inicial'),'date'],['end_date',this._t('Data final'),'date'],['start_time',this._t('A partir das'),'time'],['end_time',this._t('Até às (inclusive)'),'time']]){
            const l=el('label',title),input=el(this._haTemporal?(type==='date'?'ha-date-input':'ha-time-input'):'input');
            if(this._haTemporal){
              input.locale=this._hass.locale;input.accessibleLabel=title;input.required=true;
              if(type==='time'){input.enableSecond=false;input.autoValidate=true;}
            }else{input.type=type;const lang=this._hass?.locale?.language;if(typeof lang==='string'&&lang)input.lang=lang;if(type==='time')input.step='60';}
            input.value=f[key];input.disabled=this._busy;view.inputs[key]=input;
            const update=()=>this._change(key,temporalValue(key,input));
            if(this._haTemporal)input.addEventListener('value-changed',update);
            else{input.addEventListener('input',update);input.addEventListener('change',update);}
            l.append(input);grid.append(l);
          }
          card.append(grid);if(!this._haTemporal)card.append(el('p',this._t('Confira as datas e horários.')));card.append(el('p',this._t('Dias permitidos')));const presets=el('div');presets.className='day-presets';for(const [label,mask] of [[this._t('Todos os dias'),127],[this._t('Segunda a sexta'),31],[this._t('Fim de semana'),96]])presets.append(button(label,()=>this._setDays(mask)));card.append(presets);const days=el('div');days.className='days';days.setAttribute('role','group');days.setAttribute('aria-label',this._t('Dias permitidos'));for(const [key,name,full] of DAYS){const b=button(this._t(name),()=>this._change(key,!this._fields[key]));view.days[key]=b;b.title=this._t(full);b.setAttribute('aria-label',this._t(full));b.setAttribute('aria-pressed',String(f[key]));days.append(b);}card.append(days);
          view.dayWarning=el('p');view.dayWarning.className='day-summary';view.dayWarning.setAttribute('aria-live','polite');card.append(view.dayWarning);
        }else card.append(el('p',this._t('Acesso permitido todos os dias, sem restrição de horário.')));
        }
      }
      if(f&&this._config?.compact&&this._kind==='cd'&&this._config?.model_id!=='LC0001'){const label=el('label',this._t('Primeiro acesso')),select=el('select');for(const m of ['Digital','PIN']){const o=el('option',this._t(m));o.value=m;select.append(o);}select.value=this._mode||'';select.disabled=this._busy||!this._modeEditable;select.onchange=()=>{this._mode=select.value;this._refreshStatus();};label.append(select);card.append(label);}
      const actions=el('div');actions.className='actions';
      if(!f||!this._config?.compact||(this._kind==='cd'&&!this._modeEditable&&this._notice)||(this._kind==='ce'&&!this._person&&this._notice))actions.append(button(this._t('Tentar novamente'),async()=>{if(!this._fields||same(this._base,this._fields)||await window.IntelbrasMFRPageUI.confirm(this,this._t('Descartar alterações não salvas?')))this._load();}));
      if(f){view.submit=button(this._kind==='cd'?this._t('Criar pessoa e cadastrar acesso'):this._t('Salvar permissões'),()=>this._submit(),false,true);if(!this._config?.compact){view.save=button(this._t('Salvar rascunho'),()=>this._save());actions.append(view.save);}actions.append(view.submit);}
      card.append(actions);const notice=view.notice=el('p',this._busy?(this._submitting?(this._kind==='ce'?this._t('Salvando permissões…'):this._t('Criando pessoa…')):this._t('Carregando…')):this._notice);notice.className='notice';notice.setAttribute('role','status');card.append(notice);this.shadowRoot.replaceChildren(style,card);this._refreshStatus();
    }
  }
  class EditPolicyFormCard extends PolicyFormCard {get _kind(){return 'ce';}}
  if(!customElements.get(TAG))customElements.define(TAG,PolicyFormCard);
  if(!customElements.get(EDIT_TAG))customElements.define(EDIT_TAG,EditPolicyFormCard);
})();

})();
