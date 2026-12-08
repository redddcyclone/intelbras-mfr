/* Keep a view mounted but invisible until its first read and render complete.
 * The gate owns no data, subscriptions, or authorization. Children retain their
 * normal HA context and lifecycle, including disconnection on navigation. */
(() => {
  const TAG='intelbras-mfr-page-card', PREFIX='intelbras-mfr-';
  if(customElements.get(TAG))return;
  const TIMEOUT=15000;
  const EN={"Abra esta página pela lista de pessoas.":"Open this page from the people list.","Conecte-se para acessar a fechadura.":"Connect to access the lock.","Você não tem acesso a esta fechadura.":"You do not have access to this lock.","Esta página está disponível para administradores conectados.":"This page is available to connected administrators.","Abra os detalhes pela lista de credenciais da pessoa.":"Open details from the person’s credentials list.","Não há operações pendentes.":"There are no pending operations.","Nenhum cadastro em andamento. Escolha uma pessoa para cadastrar um acesso.":"No enrollment in progress. Choose a person to enroll a credential.","Já existe outro cadastro em andamento. Volte à lista de pessoas.":"Another enrollment is in progress. Return to the people list.","Este acesso não está mais disponível.":"This credential is no longer available.","Esta pessoa não está mais disponível.":"This person is no longer available.","Abra esta opção pelos detalhes da pessoa.":"Open this option from the person’s details.","Carregando…":"Loading…","Não foi possível carregar a página. Confira a conexão e tente novamente.":"Could not load the page. Check the connection and try again.","Tentar novamente":"Try again","Algumas informações não puderam ser carregadas.":"Some information could not be loaded.","Voltar à página principal":"Back to home","Voltar para Pessoas":"Back to people","Confirmar":"Confirm","Cancelar":"Cancel","Editar nome":"Edit name","Salvar":"Save","Usuário do Home Assistant":"Home Assistant user"};
  const t=(h,m)=>/^pt(?:[-_]|$)/i.test(h?.locale?.language||h?.language||"pt-BR")?m:EN[m]||m;
  const synchronous=new Set([PREFIX+'overview-header-card',PREFIX+'quick-navigation-card',PREFIX+'position-card']);
  const settledUpdates=new WeakMap();
  function updated(element,key){
    if(!element.updateComplete)return true;
    let state=settledUpdates.get(element);
    if(!state||state.key!==key){
      state={key,done:false};settledUpdates.set(element,state);
      Promise.resolve(element.updateComplete).then(()=>{state.done=true;},()=>{state.done=true;});
    }
    return state.done&&!element.isUpdatePending;
  }
  function readyTree(node,admin){
    const tag=node.localName,root=node.shadowRoot;
    if(tag?.startsWith(PREFIX)&&tag!==TAG){
      if(synchronous.has(tag)){if(!root?.childElementCount&&!(tag===PREFIX+'quick-navigation-card'&&node.hidden&&node._initialReady===true))return false;}
      else if(admin||tag===PREFIX+'alert-preferences-card'||tag===PREFIX+'temporary-card'){
        if(node._initialReady!==true)return false;
      }else if(!root?.childElementCount&&node.style.display!=='none'&&!node.hidden){
        return false;
      }
    }
    // Native cards use HA's own rendering and data subscriptions. A mounted
    // markdown shell is not yet a rendered template, even with an empty result.
    if(tag==='hui-markdown-card'){
      if(!root)return false;
      const markdown=root.querySelector('ha-markdown');
      if(!root.querySelector('ha-alert')&&(!markdown||markdown.content===undefined||!updated(markdown,markdown.content)))return false;
      return true;
    }else if(tag==='hui-history-graph-card'){
      const graph=root?.querySelector('state-history-charts');
      if(!root?.querySelector('ha-alert')&&(!graph||graph.isLoadingData!==false||!updated(graph,graph.historyData)))return false;
      return true;
    }else if(tag==='hui-tile-card'||tag==='hui-button-card'){
      // Native leaf cards own their internal controls and placeholders. A
      // fresh/unknown entity may legitimately leave a nested control empty.
      // Only wait for the card shell, not HA's private internal DOM.
      return !!(root?.querySelector('ha-card, ha-alert')||node.querySelector('ha-card, ha-alert'))&&updated(node,null);
    }else if(tag?.startsWith('hui-')&&tag.endsWith('-card')&&tag!=='hui-vertical-stack-card'){
      if(!root?.querySelector('ha-card, ha-alert')&&!node.querySelector('ha-card, ha-alert'))return false;
    }else if(tag==='hui-vertical-stack-card'&&!root?.childElementCount)return false;
    // Conditional cards can legitimately be absent. Check their completion
    // above before ignoring the hidden subtree.
    if(node.hidden||node.style?.display==='none')return true;
    for(const child of node.children||[])if(!readyTree(child,admin))return false;
    if(root)for(const child of root.children)if(!readyTree(child,admin))return false;
    return true;
  }
  const delay=()=>new Promise(resolve=>setTimeout(resolve,25));
  function tileConfig(c,h){if(!c.name_from_entity)return c;const {name_from_entity,...out}=c;const entity=h?.entities?.[c.entity],state=h?.states?.[c.entity];const raw=typeof entity?.name==='string'&&entity.name.trim()?entity.name:null;let name=raw||state?.attributes?.friendly_name;if(!raw&&typeof name==='string')name=name.replace(/^(Intelbras )?(MFR [0-9]+(?: V)?) \2$/,'$2');if(name)out.name=name;if(state?.attributes?.mfr_control_enabled!==true){delete out.features;if(out.grid_options)out.grid_options={...out.grid_options,rows:1};}return out;}

  // Keep the native Settings cards in the same language as the custom cards.
  // Only translate fixed presentation strings, never entity IDs or Jinja logic.
  const settingsNames=[['Sinal (RSSI)','Signal (RSSI)'],['Intensidade do sinal','Signal strength'],['Qualidade do sinal','Signal quality']];
  const clockText=[['**Relógio da fechadura**','**Lock clock**'],["'Adiantado' if n > 0 else 'Atrasado' if n < 0 else 'Sem desvio'","'Ahead' if n > 0 else 'Behind' if n < 0 else 'No offset'"],['Última leitura:','Last reading:'],['%d/%m/%Y às %H:%M:%S','%d/%m/%Y at %H:%M:%S'],['Última sincronização automática enviada:','Last automatic sync sent:'],['Entrega confirmada; relógio não verificado.','Delivery confirmed; lock clock not verified.'],['Desvio ainda não disponível.','Clock offset not yet available.']];
  const settingsLanguage=h=>/^pt(?:[-_]|$)/i.test(h?.locale?.language||h?.language||'pt-BR')?0:1;
  function settingsConfig(c,h){
    const lang=settingsLanguage(h);
    if(c.type==='tile'){
      const pair=settingsNames.find(p=>p.includes(c.name));
      if(pair&&c.name!==pair[lang])return {...c,name:pair[lang]};
    }
    if(c.type==='markdown'&&typeof c.content==='string'&&clockText[0].some(v=>c.content.startsWith(v+'\n'))){
      let content=c.content;
      for(const pair of clockText)content=content.split(pair[1-lang]).join(pair[lang]);
      if(content!==c.content)return {...c,content};
    }
    return c;
  }
  function pageChildConfig(c,h,guard){return tileConfig(guard==='admin'?settingsConfig(c,h):c,h);}

  async function stage(owner,card,current){
    // Render replacement summaries alongside the old, inert content, without
    // flashing a second empty markdown card while HA evaluates its template.
    if(card.localName!=='hui-markdown-card')return false;
    if(!current())return;
    const holder=document.createElement('div');holder.style.cssText='position:absolute;width:100%;visibility:hidden;pointer-events:none';holder.inert=true;
    holder.append(card);owner.shadowRoot.append(holder);
    const end=performance.now()+TIMEOUT;
    let committed=false;
    try{
      while(current()&&performance.now()<end){
        if(readyTree(card,true)){
          for(const sibling of Array.from(owner.shadowRoot.children))if(sibling!==holder)sibling.remove();
          holder.style.cssText='display:contents';holder.inert=false;committed=true;return true;
        }
        await delay();
      }
      if(current())throw Error('Tempo de carregamento excedido');
      return false;
    }finally{if(!committed)holder.remove();}
  }
  function dialog(owner,text,{title='Confirmar',confirmText='Confirmar',destructive=false,prompt=false,defaultValue='',choices=null}={}){
    const h=owner?._h||owner?._hass||owner?.hass;
    title=t(h,title);confirmText=t(h,confirmText);const cancelText=t(h,'Cancelar');
    const returnsValue=prompt||Array.isArray(choices);
    if(!owner?.isConnected)return Promise.resolve(returnsValue?null:false);
    return new Promise(resolve=>{
      const finish=value=>resolve(value);
      if(!choices&&customElements.get('dialog-box')){
        owner.dispatchEvent(new CustomEvent('show-dialog',{bubbles:true,composed:true,detail:{dialogTag:'dialog-box',dialogImport:()=>Promise.resolve(),addHistory:false,dialogParams:{title,text,confirmation:!prompt,prompt,defaultValue,destructive,confirmText,dismissText:cancelText,confirm:v=>finish(prompt?v:true),cancel:()=>finish(prompt?null:false)}}}));return;
      }
      const root=owner.shadowRoot||owner,dlg=document.createElement('dialog');
      dlg.style.cssText='color:var(--primary-text-color);background:var(--card-background-color,var(--primary-background-color));border:0;border-radius:16px;padding:24px;max-width:min(440px,calc(100vw - 64px));width:100%;box-sizing:border-box;box-shadow:0 12px 48px #0006;font:inherit';
      const css=document.createElement('style');css.textContent='dialog::backdrop{background:#0008}dialog button{font:inherit;border:0;border-radius:20px;padding:10px 16px;cursor:pointer;color:var(--primary-text-color);background:transparent}dialog .confirm{background:var(--primary-color);color:var(--text-primary-color,white)}dialog input:focus,dialog select:focus{outline:2px solid var(--primary-color,#03a9f4);outline-offset:1px;border-color:var(--primary-color,#03a9f4)}dialog input,dialog select{font:inherit;box-sizing:border-box;width:100%;padding:10px;color:inherit;background:transparent;border:1px solid var(--divider-color,#777);border-radius:8px}';
      const heading=document.createElement('h2');heading.textContent=title;heading.style.cssText='font-size:20px;margin:0 0 16px';const body=document.createElement('p');body.textContent=text;body.style.whiteSpace='pre-line';if(choices)body.style.margin='0 0 16px';dlg.append(css,heading,body);
      let input;if(prompt){input=document.createElement('input');input.value=defaultValue;input.maxLength=80;dlg.append(input);}
      else if(choices){input=document.createElement('select');input.setAttribute('aria-label',title);for(const choice of choices){const option=document.createElement('option');option.value=choice.id;option.textContent=choice.name;input.append(option);}input.value=defaultValue;if(input.selectedIndex<0)input.selectedIndex=0;dlg.append(input);}
      const actions=document.createElement('div');actions.style.cssText='display:flex;justify-content:flex-end;gap:8px;margin-top:20px';
      const cancel=document.createElement('button'),ok=document.createElement('button');cancel.textContent=cancelText;ok.textContent=confirmText;ok.className='confirm';if(destructive)ok.style.background='var(--error-color,#c33)';
      let observer;const close=value=>{observer?.disconnect();dlg.remove();finish(value);};cancel.onclick=()=>close(returnsValue?null:false);ok.onclick=()=>close(returnsValue?input.value:true);dlg.addEventListener('cancel',e=>{e.preventDefault();close(returnsValue?null:false);});actions.append(cancel,ok);dlg.append(actions);root.append(dlg);observer=new MutationObserver(()=>{if(!dlg.isConnected)close(returnsValue?null:false);});observer.observe(root,{childList:true,subtree:true});try{dlg.showModal();(destructive?cancel:input||ok).focus();}catch(_){close(returnsValue?null:false);}
    });
  }
  function backClick(e){const path=e.composedPath();return path.some(n=>n.localName==='hui-root')&&path.some(n=>n.localName==='ha-icon-button-arrow-prev'||(n.localName==='ha-icon-button'&&(/^(back|voltar|go back)$/i.test(n.label||n.getAttribute('aria-label')||n.getAttribute('label')||'')||n.icon==='mdi:arrow-left')));}
  function goBack(){const from=history.state?.from;if(typeof from==='string'&&from.startsWith('/dashboard-intelbras-mfr/'))history.back();else{history.replaceState({},'', '/dashboard-intelbras-mfr/pagina-principal');window.dispatchEvent(new CustomEvent('location-changed',{detail:{replace:true}}));}}
  function readTimeout(promise,ms=4000){let timer;return Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('timeout')),ms);})]).finally(()=>clearTimeout(timer));}
  const ROUTE_ROOT='/dashboard-intelbras-mfr/';
  const PEOPLE=ROUTE_ROOT+'pessoas';
  const HOME=ROUTE_ROOT+'pagina-principal';
  const idPattern=/^[1-9][0-9]{0,4}$/;
  const generationPattern=/^(0|[1-9][0-9]*)$/;
  const recordPattern=/^[a-f0-9]{32}$/;
  function navigateSafe(path){history.replaceState({from:HOME},'',path);window.dispatchEvent(new CustomEvent('location-changed',{detail:{replace:true}}));}
  async function guardRoute(kind,h,search,routeModel){
    const deny=(message='Abra esta página pela lista de pessoas.',back=PEOPLE)=>({allowed:false,message,back});
    if(!kind)return routeModel?deny('Você não tem acesso a esta fechadura.',HOME):{allowed:true};
    if(routeModel){
      if(routeModel!=='LC0001'||!h?.connected||!h.user?.id||typeof h.callWS!=='function')return deny('Conecte-se para acessar a fechadura.',HOME);
      const r=await readTimeout(h.callWS({type:'call_service',domain:'intelbras_mfr',service:'dashboard_access',service_data:{},return_response:true}));
      const d=r?.response??r?.service_response??r;
      if(d?.capabilities?.model_id!==routeModel||d.capabilities.version!==1||d.role!==(h.user.is_admin?'admin':'operator'))return deny('Você não tem acesso a esta fechadura.',HOME);
      if(kind==='home')return {allowed:true,role:d.role};
      if(!h.user.is_admin||['policy','temporary','recovery'].includes(kind))return deny('Esta página está disponível para administradores conectados.',HOME);
    }
    if(['home','temporary'].includes(kind)){
      if(!h?.connected||!h.user?.id||typeof h.callWS!=='function')return deny('Conecte-se para acessar a fechadura.',HOME);
      if(h.user.is_admin)return {allowed:true,role:'admin'};
      const r=await readTimeout(h.callWS({type:'call_service',domain:'intelbras_mfr',service:'dashboard_access',service_data:{},return_response:true}));
      return (r?.response??r?.service_response??r)?.role==='operator'?{allowed:true,role:'operator'}:deny('Você não tem acesso a esta fechadura.',HOME);
    }
    if(!h?.connected||!h.user?.is_admin||!h.user.id||typeof h.callWS!=='function')return deny('Esta página está disponível para administradores conectados.',HOME);
    if(kind==='admin')return {allowed:true};
    const q=new URLSearchParams(search),keys=[...q.keys()];
    const only=(...allowed)=>keys.every(k=>allowed.includes(k)&&q.getAll(k).length===1);
    const uid=q.get('user'),gen=q.get('generation'),profile=q.get('profile'),record=q.get('record');
    const bound=only('user','generation','profile')&&recordPattern.test(profile||'')&&idPattern.test(uid||'')&&Number(uid)<=65535&&generationPattern.test(gen||'')&&Number.isSafeInteger(Number(gen));
    const noTarget=keys.length===0;
    if(['person','policy'].includes(kind)&&!bound)return deny();
    if(kind==='credential'&&(!only('record')||!recordPattern.test(record||'')))return deny('Abra os detalhes pela lista de credenciais da pessoa.');
    if(kind==='enrollment'&&!bound&&!noTarget)return deny();
    if(kind==='recovery'&&!noTarget)return deny();
    const read=async(service,data={})=>{const r=await readTimeout(h.callWS({type:'call_service',domain:'intelbras_mfr',service,service_data:data,return_response:true}));return r?.response??r?.service_response??r;};
    const d=await read('registry_projection_snapshot',['person','credential'].includes(kind)?{include_local:true}:{}),v=d?.values;
    if(d?.available!==true||d.state!=='native'||d.transmitted!==false||v?.registry_storage?.status!=='verified'||!Number.isSafeInteger(v.generation)||v.generation<0||!Array.isArray(v.users))throw Error('registry unavailable');
    if(routeModel&&v.model_id!==routeModel)return deny('Você não tem acesso a esta fechadura.',HOME);
    if(v.model_id==='LC0001'&&['policy','recovery'].includes(kind))return deny();
    const flags=['enrollment_profile_pending','enrollment_credential_pending','enrollment_review_required'];
    const pending=flags.some(k=>v[k]==='on');
    if(kind==='recovery'){
      const r=await read('coordinator_presentation_snapshot');
      const rows=['credential_removal','user_removal','policy_edit'].map(k=>r?.values?.[k]);
      if(r?.available!==true||r.transmitted!==false||rows.some(x=>!['idle','blocked','confirmed','unavailable'].includes(x?.state)))throw Error('recovery unavailable');
      return pending||rows.some(x=>x.state!=='idle')?{allowed:true}:deny('Não há operações pendentes.');
    }
    if(kind==='enrollment'&&v.model_id==='LC0001'){
      if(!bound||v.display_truncated!==false)return deny();
      const matches=v.users.filter(u=>u?.status==='confirmed'&&String(u.id)===uid&&String(u.generation)===gen&&u.profile_id===profile&&u.generation===v.generation);
      return matches.length===1?{allowed:true}:deny('Esta pessoa não está mais disponível.');
    }
    if(kind==='enrollment'){
      if(v.enrollment_interlocks_ready!==true||flags.some(k=>!['on','off'].includes(v[k])))throw Error('enrollment unavailable');
      if(noTarget){
        // The recovery/new-person continuation must remain accessible during a real enrollment.
        const profile=v.enrollment_references?.profile,created=history.state?.mfrCreatedProfile;
        // There is a brief idle interval between CD confirmation and the automatic
        // credential continuation. Keep that exact just-created profile mounted.
        const ownContinuation=recordPattern.test(created||'')&&created===profile?.operation_id&&!!v.enrollment_metadata?.profile;
        return pending||ownContinuation?{allowed:true}:deny('Nenhum cadastro em andamento. Escolha uma pessoa para cadastrar um acesso.');
      }
      if(pending){const refs=v.enrollment_references||{};const activeRef=v.enrollment_profile_pending==='on'?refs.profile:refs.credential;
        if(!activeRef||String(activeRef.user_id)!==uid||String(v.generation)!==gen||!recordPattern.test(activeRef.operation_id||''))return deny('Já existe outro cadastro em andamento. Volte à lista de pessoas.');}
    }
    if(v.display_truncated!==false)throw Error('registry incomplete');
    const users=v.users.filter(u=>u?.status==='confirmed'&&u.generation===v.generation&&Number.isInteger(u.id)&&u.id>0&&Array.isArray(u.credentials));
    if(kind==='credential'){
      const matches=users.flatMap(u=>u.credentials.filter(x=>x?.record_id===record&&x.status==='confirmed'&&x.generation===v.generation&&(['bio','pin'].includes(x.kind)||(v.model_id==='LC0001'&&x.kind==='rfid'))));
      return matches.length===1?{allowed:true}:deny('Este acesso não está mais disponível.');
    }
    const matches=users.filter(u=>String(u.id)===uid&&String(u.generation)===gen&&u.profile_id===profile);
    if(matches.length!==1)return deny('Esta pessoa não está mais disponível.');
    if(kind==='policy'||kind==='enrollment'){
      if(kind==='enrollment'&&pending)return {allowed:true};
      const sel=await read('selection_form_read',{kind:'user'});
      if(sel?.available!==true||sel.transmitted!==false||sel.selected!==`#${matches[0].id} · ${matches[0].name}`||sel.profile_id!==profile)return deny('Abra esta opção pelos detalhes da pessoa.');
    }
    return {allowed:true};
  }
  window.IntelbrasMFRPageUI={stage,readTimeout,confirm:(owner,text,opts)=>dialog(owner,text,opts),prompt:(owner,text,value)=>dialog(owner,text,{title:'Editar nome',confirmText:'Salvar',prompt:true,defaultValue:value}),choose:(owner,text,choices,value,opts={})=>dialog(owner,text,{title:'Usuário do Home Assistant',confirmText:'Salvar',...opts,choices,defaultValue:value}),backClick,goBack};
  class PageCard extends HTMLElement {
    constructor(){super();this.attachShadow({mode:'open'});this._epoch=0;this._cards=[];}
    setConfig(config){if(!Array.isArray(config?.cards)||!config.cards.length)throw Error('Página inválida');const key=JSON.stringify(config);if(key===this._key)return;this._key=key;this._config=config;this._start();}
    getCardSize(){return Math.max(3,this._config?.cards?.length||1);}
    getGridOptions(){return {columns:12,rows:'auto'};}
    set hass(h){const old=this._hass;this._hass=h;
      if(!old||old.connection!==h.connection||old.connected!==h.connected||old.user?.id!==h.user?.id||old.user?.is_admin!==h.user?.is_admin){this._start();return;}
      for(const [i,c] of this._cards.entries()){const config=this._activeConfigs[i];if(config.name_from_entity){const next=tileConfig(config,h);const signature=JSON.stringify(next);if(c._mfrTileName!==signature){c._mfrTileName=signature;c.setConfig(next);const rows=next.grid_options?.rows;if(Number.isInteger(rows)&&rows>0)c.style.minHeight=`calc(${rows} * var(--row-height,56px) + ${rows-1} * var(--ha-space-2,8px))`;}}else if(this._config.route_guard==='admin'&&settingsLanguage(old)!==settingsLanguage(h)){const next=settingsConfig(config,h),previous=settingsConfig(config,old);if(next.name!==previous.name||next.content!==previous.content)c.setConfig(next);}c.hass=h;}
    }
    connectedCallback(){this._routeChanged=()=>{if(this._config?.route_guard&&this._routePath===location.pathname&&this._routeSearch!==location.search)this._start();};window.addEventListener('location-changed',this._routeChanged);window.addEventListener('popstate',this._routeChanged);this._start();}
    disconnectedCallback(){window.removeEventListener('location-changed',this._routeChanged);window.removeEventListener('popstate',this._routeChanged);this._dispose();}
    _dispose(){this._epoch++;this._cards=[];clearTimeout(this._deadline);clearInterval(this._permissionTimer);this._permissionTimer=null;const unsub=this._routeUnsub;this._routeUnsub=null;if(unsub)Promise.resolve().then(()=>unsub()).catch(()=>{});this.shadowRoot.replaceChildren();}
    _status(message,error=false){
      this._dispose();
      const style=document.createElement('style');style.textContent=`:host{display:block;position:relative;min-width:0}.status{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:12px;min-height:160px;color:var(--secondary-text-color);font-size:14px;text-align:center;padding:12px;box-sizing:border-box}.spinner{width:28px;height:28px;border:3px solid var(--divider-color,#ccc);border-top-color:var(--primary-color,#03a9f4);border-radius:50%;animation:spin .8s linear infinite}.page{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:var(--ha-space-2,8px);min-width:0}.page>*{min-width:0}.page.loading{position:absolute;inset-inline:0;top:0;visibility:hidden;pointer-events:none}.page.revealed{animation:appear .14s ease-out}.page>[hidden]{display:none}.status[hidden]{display:none}button{font:inherit;color:var(--primary-color);background:var(--card-background-color);border:1px solid var(--divider-color);border-radius:8px;padding:9px 14px;cursor:pointer}@keyframes spin{to{transform:rotate(360deg)}}@keyframes appear{from{opacity:0}to{opacity:1}}@media(prefers-reduced-motion:reduce){.spinner,.page.revealed{animation:none}}`;
      const status=document.createElement('div');status.className='status';status.setAttribute('role',error?'alert':'status');status.setAttribute('aria-live','polite');
      if(!error){const spinner=document.createElement('div');spinner.className='spinner';spinner.setAttribute('aria-hidden','true');status.append(spinner);}
      const label=document.createElement('span');label.textContent=t(this._hass,message);status.append(label);
      if(error){const retry=document.createElement('button');retry.type='button';retry.textContent=t(this._hass,'Tentar novamente');retry.onclick=()=>this._start();status.append(retry);}
      this.shadowRoot.append(style,status);this.setAttribute('aria-busy',String(!error));return status;
    }
    _denied(access){const box=this._status(access.message,true);box.querySelector('button').remove();if(location.pathname===access.back)return;const back=document.createElement('button');back.type='button';back.textContent=t(this._hass,access.back===HOME?'Voltar à página principal':'Voltar para Pessoas');back.onclick=()=>navigateSafe(access.back);box.append(back);}
    async _start(){
      if(!this.isConnected||!this._config||!this._hass)return;
      this._routePath=location.pathname;this._routeSearch=location.search;
      const status=this._status('Carregando…'),epoch=this._epoch;
      const current=()=>this.isConnected&&this._epoch===epoch;
      let phase='access';
      const fail=()=>{if(current()){console.warn('[Intelbras MFR] Page loading failed:',phase);this._status('Não foi possível carregar a página. Confira a conexão e tente novamente.',true);}};
      this._deadline=setTimeout(fail,TIMEOUT);
      try{
        const access=await guardRoute(this._config.route_guard,this._hass,this._routeSearch,this._config.route_model);
        if(!current())return;
        if(!access.allowed){this._denied(access);return;}
        if(!this._hass.user?.is_admin&&['home','temporary'].includes(this._config.route_guard)){
          // HA reserves arbitrary event subscriptions for administrators. Only
          // query our own authenticated capability endpoint while this view is open.
          let checking=false;
          this._permissionTimer=setInterval(async()=>{if(!current()||checking)return;checking=true;try{const a=await guardRoute(this._config.route_guard,this._hass,this._routeSearch,this._config.route_model);if(current()&&!a.allowed)this._denied(a);}catch(_){/* backend still checks every command */}finally{checking=false;}},5000);
        }
        // An enrollment belongs to the person in the URL, even if a second
        // session starts a different enrollment after this page was opened.
        if(this._config.route_guard==='enrollment'&&new URLSearchParams(this._routeSearch).has('user')){
          let seq=0;const check=async()=>{const n=++seq;try{const a=await guardRoute('enrollment',this._hass,this._routeSearch,this._config.route_model);if(current()&&n===seq&&!a.allowed)this._denied(a);}catch(_){/* Existing backend checks remain authoritative during a transient read failure. */}};
          const u=await this._hass.connection.subscribeEvents(check,'intelbras_mfr_projection_changed');
          if(!current()){u();return;}this._routeUnsub=u;
        }
        phase='card helpers';
        const helpers=await window.loadCardHelpers();
        if(!current())return;
        // Never instantiate administrative cards for delegated accounts.
        this._activeConfigs=this._config.cards.filter(c=>!c.admin_only||this._hass.user?.is_admin).map(c=>{const {admin_only,...rest}=c;return rest;});
        // Resolve child definitions before asking the helper to create them.
        phase='card definitions';
        await Promise.all(this._activeConfigs.filter(c=>c.type.startsWith('custom:')).map(c=>customElements.whenDefined(c.type.slice(7))));
        if(!current())return;
        phase='card creation';
        const childConfigs=this._activeConfigs.map(c=>pageChildConfig(c,this._hass,this._config.route_guard));
        const cards=await Promise.all(childConfigs.map(c=>helpers.createCardElement(c)));
        if(!current())return;
        await Promise.all(cards.filter(c=>c.localName.includes('-')).map(c=>customElements.whenDefined(c.localName)));
        if(!current())return;
        const host=document.createElement('div');host.className='page loading';host.inert=true;host.setAttribute('aria-hidden','true');
        this._cards=cards;
        for(const [i,c] of cards.entries()){
          const grid=childConfigs[i].grid_options||{};if(this._activeConfigs[i].name_from_entity)c._mfrTileName=JSON.stringify(tileConfig(this._activeConfigs[i],this._hass));
          if(this._config.route_guard==='admin'){const next=settingsConfig(this._activeConfigs[i],this._hass);if(next.name!==childConfigs[i].name||next.content!==childConfigs[i].content)c.setConfig(next);}
          c.style.gridColumn=`span ${Number.isInteger(grid.columns)?Math.max(1,Math.min(12,grid.columns)):12}`;
          if(Number.isInteger(grid.rows)&&grid.rows>0)c.style.minHeight=`calc(${grid.rows} * var(--row-height,56px) + ${grid.rows-1} * var(--ha-space-2,8px))`;
          c.addEventListener('ll-upgrade',()=>{if(current())c.hass=this._hass;});
          c.hass=this._hass;host.append(c);
        }
        this.shadowRoot.append(host);
        phase='card rendering';
        clearTimeout(this._deadline);
        const admin=!!(this._hass.connected&&this._hass.user?.is_admin&&this._hass.user.id);
        const reveal=()=>{status.remove();host.className='page revealed';host.inert=false;host.removeAttribute('aria-hidden');this.setAttribute('aria-busy','false');};
        const end=performance.now()+TIMEOUT;
        while(current()){
          const ready=cards.map(c=>{try{return readyTree(c,admin);}catch(_){return false;}});
          if(ready.every(Boolean)){reveal();return;}
          if(performance.now()>=end){
            // The access guard has succeeded, but a slow card must not erase
            // the entire page. Disconnect only unfinished cards; do not expose
            // their incomplete controls. Keep the normal retry available.
            console.warn('[Intelbras MFR] Cards not ready:',cards.filter((_,i)=>!ready[i]).map(c=>c.localName).join(', '));
            if(!ready.some(Boolean)){fail();return;}
            for(const [i,c] of cards.entries()){
              if(ready[i])continue;
              const warning=document.createElement('div');warning.className='status';warning.style.gridColumn=c.style.gridColumn;warning.setAttribute('role','alert');
              const label=document.createElement('span');label.textContent=t(this._hass,'Algumas informações não puderam ser carregadas.');
              const retry=document.createElement('button');retry.type='button';retry.textContent=t(this._hass,'Tentar novamente');retry.onclick=()=>this._start();
              warning.append(label,retry);c.replaceWith(warning);
            }
            this._cards=cards.filter((_,i)=>ready[i]);
            this._activeConfigs=this._activeConfigs.filter((_,i)=>ready[i]);
            reveal();return;
          }
          await delay();
        }
      }catch(error){fail();}
    }
  }
  customElements.define(TAG,PageCard);
})();
