/* Timezone-aware scheduling. PINs remain in browser memory only until dismissed or the card unloads. */
(() => {
  'use strict';
  const PROJECTION_EVENT = 'intelbras_mfr_projection_changed';
  const DOMAIN = 'intelbras_mfr';
  const TEMP_EN = {
  "Seg": "Mon",
  "Ter": "Tue",
  "Qua": "Wed",
  "Qui": "Thu",
  "Sex": "Fri",
  "Sáb": "Sat",
  "Dom": "Sun",
  "Segunda-feira": "Monday",
  "Terça-feira": "Tuesday",
  "Quarta-feira": "Wednesday",
  "Quinta-feira": "Thursday",
  "Sexta-feira": "Friday",
  "Sábado": "Saturday",
  "Domingo": "Sunday",
  "Todos os dias": "Every day",
  "fuso indisponível": "time zone unavailable",
  "sem data": "no date",
  "data inválida": "invalid date",
  "Senhas temporárias": "Temporary passwords",
  "Uso único: o sistema gera o PIN. Programada: você escolhe o PIN, as datas, os horários e os dias. Nenhum PIN é gravado no registro local.": "One-time: the system generates the PIN. Scheduled: choose the PIN, dates, times and days. No PIN is stored in the local registry.",
  "Uso único": "One-time",
  "Programada": "Scheduled",
  "Senha válida por até 24 horas, para um único acesso.": "Password valid for up to 24 hours, for one access only.",
  "Nome opcional (ex.: Entregador)": "Optional name (e.g. Delivery)",
  "Ex.: Entregador": "E.g. Delivery",
  "Gerar senha de uso único": "Generate one-time password",
  "Defina quando o PIN poderá ser utilizado. Horários interpretados no fuso configurado no Home Assistant, não no navegador.": "Choose when the PIN can be used. Times follow the Home Assistant time zone, not the browser time zone.",
  "PIN escolhido (6 dígitos)": "Chosen PIN (6 digits)",
  "Nome opcional (ex.: Visita)": "Optional name (e.g. Visitor)",
  "Válida a partir de": "Valid from",
  "Válida até": "Valid until",
  "Restringir a dias e horários semanais": "Restrict to weekly days and times",
  "Dias permitidos": "Allowed days",
  "Segunda a sexta": "Monday to Friday",
  "Fim de semana": "Weekend",
  "Horário diário inicial": "Daily start time",
  "Horário diário final": "Daily end time",
  "Cadastrar senha programada": "Create scheduled password",
  "Cancelar edição": "Cancel editing",
  "Reiniciar formulário no fuso atual": "Reset form to current time zone",
  "Descartar os campos atuais e preencher novamente no fuso configurado?": "Discard current fields and refill using the configured time zone?",
  "Senhas disponíveis e agendadas": "Available and scheduled passwords",
  "Senhas que precisam de revisão": "Passwords requiring review",
  "Tentar revogar novamente": "Retry revocation",
  "Tentar revogar novamente?": "Retry revocation?",
  "Se você verificou que a senha ainda funciona, envie uma nova solicitação de revogação. Aguarde a confirmação da fechadura sem interagir com ela. A tentativa anterior continuará no histórico.": "If you verified that the password still works, send a new revocation request. Wait for the lock to confirm without interacting with it. The previous attempt will remain in the history.",
  "A fechadura não confirmou estas alterações. As senhas podem estar válidas.": "The lock did not confirm these changes. The passwords may still be valid.",
  "Histórico de senhas": "Password history",
  "＋ Adicionar": "＋ Add",
  "Voltar à lista": "Back to list",
  "Selecione pelo menos um dia.": "Select at least one day.",
  "Todos os dias selecionados.": "All days selected.",
  "Não foi possível carregar as senhas.": "Could not load passwords.",
  "Senhas indisponíveis.": "Passwords unavailable.",
  "Fechadura conectada": "Lock connected",
  "Fechadura indisponível. Não é possível enviar alterações.": "Lock unavailable. Changes cannot be sent.",
  "Confira o fuso horário nos Ajustes antes de cadastrar uma senha.": "Check the time zone in Settings before creating a password.",
  "O fuso horário mudou. Confira as datas e horários.": "The time zone has changed. Check the dates and times.",
  "Aguarde, revogando a senha…": "Revoking password…",
  "Aguarde, atualizando a senha…": "Updating password…",
  "Salvando nome…": "Saving name…",
  "Limpando histórico…": "Clearing history…",
  "Registrando uso…": "Recording use…",
  "Aguarde, cadastrando a senha…": "Creating password…",
  "Não foi possível confirmar a operação. Confira a fechadura antes de tentar novamente.": "Could not confirm the operation. Check the lock before trying again.",
  "Senha revogada com sucesso.": "Password revoked successfully.",
  "Senha atualizada com sucesso.": "Password updated successfully.",
  "Senha programada com sucesso.": "Scheduled password created successfully.",
  "Senha cadastrada com sucesso.": "Password created successfully.",
  "Revogação": "Revocation",
  "Edição": "Editing",
  "Cadastro": "Creation",
  " sem confirmação da fechadura. ": " not confirmed by the lock. ",
  "Confira o histórico.": "Check the history.",
  "Confira a seção de revisão.": "Check the review section.",
  "Volte à lista para conferir a pendência.": "Return to the list to check the pending item.",
  "Não foi possível confirmar a operação. Confira a fechadura antes de repetir.": "Could not confirm the operation. Check the lock before retrying.",
  "Aguarde a conclusão da operação…": "Waiting for the operation to finish…",
  "Nenhuma operação iniciada nesta sessão. As senhas confirmadas aparecem abaixo.": "No operation started in this session. Confirmed passwords appear below.",
  "Validade encerrada · Cadastro não confirmado": "Validity ended · Creation not confirmed",
  "Cadastro não confirmado": "Creation not confirmed",
  "Revogação não confirmada": "Revocation not confirmed",
  "Edição não confirmada": "Edit not confirmed",
  "Alteração não confirmada": "Change not confirmed",
  "Remoção verificada": "Removal verified",
  "Revogada": "Revoked",
  "Precisa de revisão": "Needs review",
  "Consumida": "Used",
  "Expirada": "Expired",
  "Agendada": "Scheduled",
  "Disponível": "Available",
  "Confira os horários": "Check schedule",
  "Fora do horário": "Outside allowed hours",
  "Validade em andamento": "Validity in progress",
  "🔑 Uso único": "🔑 One-time",
  "📆 Programada": "📆 Scheduled",
  " · uma utilização": " · one use",
  "Nomear": "Name",
  "Editar": "Edit",
  "Revogar": "Revoke",
  "Confirmar uso": "Confirm use",
  "Nenhuma senha temporária ativa ou aguardando início.": "No active or upcoming temporary passwords.",
  "Validade solicitada até ": "Requested validity until ",
  "Não foi possível confirmar se a senha foi cadastrada ou removida. Uma vaga continua reservada.": "Could not confirm whether the password was created or removed. One slot remains reserved.",
  "Salvando revisão…": "Saving review…",
  "Nenhuma senha no histórico.": "No passwords in history.",
  "Limpar histórico": "Clear history",
  "Revisar": "Review",
  "Confirme apenas se você verificou que esta senha não está mais cadastrada na fechadura. Esta opção atualiza a lista de senhas, mas não remove a senha da fechadura. Uma tentativa de acesso recusada ou o fim da validade não comprovam a remoção. Se não tiver certeza, cancele.": "Confirm only if you have verified that this password is no longer registered on the lock. This updates the password list but does not remove the password from the lock. A rejected access attempt or expiry does not prove removal. Cancel if unsure.",
  "Ausência da senha verificada?": "Password absence verified?",
  "Confirmar ausência": "Confirm absence",
  "Senha marcada como removida.": "Password marked as removed.",
  "Não foi possível salvar a revisão. Atualize a lista e tente novamente.": "Could not save the review. Refresh the list and try again.",
  "Limpar as senhas usadas, expiradas e revogadas do histórico?": "Clear used, expired and revoked passwords from history?",
  "Limpar histórico?": "Clear history?",
  "Limpar": "Clear",
  "Histórico limpo.": "History cleared.",
  "Não foi possível limpar o histórico.": "Could not clear history.",
  "Senha programada": "Scheduled password",
  "Salvar edição na fechadura": "Save changes to lock",
  "Confira o fuso horário e as datas escolhidas.": "Check the time zone and selected dates.",
  "Data ou horário inválido no fuso configurado. Confira os valores informados.": "Invalid date or time in the configured time zone. Check the entered values.",
  "A data de fim deve ser posterior ao início.": "The end date must be after the start date.",
  "A validade final já terminou. Escolha uma data futura antes de salvar.": "The end date has already passed. Choose a future date before saving.",
  "O fim da validade deve estar dentro dos próximos 31 dias, e o período não pode ultrapassar 31 dias.": "The end date must be within the next 31 days, and the validity period cannot exceed 31 days.",
  "O início precisa ser atual ou futuro (tolerância de 5 minutos).": "The start must be now or in the future (5-minute tolerance).",
  "Início no passado: mantenha a data original da credencial ou escolha uma data atual/futura.": "Start is in the past: keep the original credential start or choose a current or future date.",
  "Informe o PIN escolhido com 6 dígitos.": "Enter the chosen 6-digit PIN.",
  "Informe horários diários válidos.": "Enter valid daily times.",
  "Selecione dias e uma janela diária válida.": "Select days and a valid daily time window.",
  "Salvar a nova senha e os horários escolhidos?": "Save the new password and selected times?",
  "Salvar alterações?": "Save changes?",
  "Salvar": "Save",
  "Não foi possível concluir. Confira a fechadura antes de tentar novamente.": "Could not complete the operation. Check the lock before trying again.",
  "Nome da senha": "Password name",
  "Nome atualizado.": "Name updated.",
  "Não foi possível salvar o nome.": "Could not save the name.",
  "Escolha um nome que não contenha uma senha de seis dígitos.": "Choose a name that does not contain a six-digit password.",
  "Nome salvo.": "Name saved.",
  "Gerar uma senha válida para um único acesso?": "Generate a password valid for one access only?",
  "Gerar senha de uso único?": "Generate one-time password?",
  "Gerar": "Generate",
  "A senha não está mais visível. Confira a listagem antes de gerar outra.": "The password is no longer visible. Check the list before generating another.",
  "Anote ou copie a senha. Ela só será exibida nesta tela.": "Write down or copy the password. It is only shown on this screen.",
  "Ocultar PIN": "Hide PIN",
  "Exibir PIN": "Show PIN",
  "Nome opcional": "Optional name",
  "Salvar nome": "Save name",
  "Limite de 10 senhas temporárias atingido. Revogue uma senha ou aguarde sua validade terminar.": "Limit of 10 temporary passwords reached. Revoke a password or wait for one to expire.",
  "Informe PIN com exatamente 6 dígitos.": "Enter a PIN with exactly 6 digits.",
  "Selecione pelo menos um dia da semana.": "Select at least one day of the week.",
  "O horário final diário precisa ser depois do inicial.": "The daily end time must be after the start time.",
  "Cadastrar esta senha com os dias e horários escolhidos?": "Create this password with the selected days and times?",
  "Cadastrar senha?": "Create password?",
  "Cadastrar": "Create",
  "Confirme somente se você verificou que esta senha já foi utilizada e não funciona mais. Esta revisão não revoga a senha na fechadura.": "Confirm only if you have verified that this password has been used and no longer works. This review does not revoke the password on the lock.",
  "Confirmar uso da senha?": "Confirm password use?",
  "Uso da senha registrado.": "Password use recorded.",
  "Não foi possível registrar o uso. Atualize a lista e tente novamente.": "Could not record use. Refresh the list and try again.",
  "Esta senha deixará de funcionar. Deseja revogá-la?": "This password will stop working. Revoke it?",
  "Revogar senha?": "Revoke password?"
};
  const english = h => !/^pt(?:[-_]|$)/i.test(h?.locale?.language||h?.language||"pt-BR");
  const t = (h,m) => english(h) ? (TEMP_EN[m] ?? m) : m;
  const DAY_NAMES = ['Seg', 'Ter', 'Qua', 'Qui', 'Sex', 'Sáb', 'Dom'];
  const DAY_FULL = ['Segunda-feira','Terça-feira','Quarta-feira','Quinta-feira','Sexta-feira','Sábado','Domingo'];
  const hasRoutine = row => Number(row.days_mask)!==127 || Number(row.from_hh)!==0 || Number(row.from_mm)!==0 || Number(row.to_hh)!==23 || Number(row.to_mm)!==59;
  const routineSummary = (row,hass) => {
    if(row.mode!=='scheduled'||!hasRoutine(row))return null;
    const time=(h,m)=>`${String(h).padStart(2,'0')}:${String(m).padStart(2,'0')}`;
    return {hours:`${time(row.from_hh,row.from_mm)} ${english(hass)?"to":"a"} ${time(row.to_hh,row.to_mm)}`,
      days:Number(row.days_mask)===127?t(hass,'Todos os dias'):DAY_NAMES.filter((_,i)=>(row.days_mask & (1<<i))!==0).map(day=>t(hass,day)).join(', ')};
  };
  const validZone = zone => {
    if(typeof zone!=='string'||!zone||zone.trim()!==zone)return null;
    try {new Intl.DateTimeFormat('en-US',{timeZone:zone});return zone;} catch(_){return null;}
  };
  const localDay = (epoch, timeZone) => {
    if(!validZone(timeZone))throw Error('Fuso indisponível');
    const parts=new Intl.DateTimeFormat('en-US', {timeZone, weekday:'short', hour:'2-digit',
      minute:'2-digit',hourCycle:'h23'}).formatToParts(new Date(epoch*1000));
    const p=Object.fromEntries(parts.map(x=>[x.type,x.value]));
    const i=['Mon','Tue','Wed','Thu','Fri','Sat','Sun'].indexOf(p.weekday);
    return {day:i, minute:Number(p.hour)*60+Number(p.minute)};
  };
  // Display timestamps in the Home Assistant timezone, never silently in the
  // browser's timezone. The timezone controls actual schedule interpretation.
  const fmt = (epoch, timeZone,hass) => {
    if(!validZone(timeZone))return t(hass,'fuso indisponível');
    const n = Number(epoch);
    if (!Number.isFinite(n) || n <= 0) return t(hass,'sem data');
    try {
      return new Intl.DateTimeFormat(english(hass)?'en-GB':'pt-BR', {
        timeZone, dateStyle:'short', timeStyle:'short', hourCycle:'h23'
      }).format(new Date(n * 1000));
    } catch (_) { return t(hass,'data inválida'); }
  };
  const inputInZone = (epoch, timeZone) => {
    if(!validZone(timeZone))return '';
    const fields = new Intl.DateTimeFormat('en-GB', {timeZone,
      year:'numeric', month:'2-digit', day:'2-digit', hour:'2-digit', minute:'2-digit', hourCycle:'h23'});
    const p=Object.fromEntries(fields.formatToParts(new Date(Number(epoch)*1000)).map(x=>[x.type,x.value]));
    return `${p.year}-${p.month}-${p.day}T${p.hour}:${p.minute}`;
  };
  // Interpret datetime-local in Home Assistant's configured IANA time zone,
  // not in the browser/OS time zone (these can differ).
  const zonedEpochMs = (value, timeZone) => {
    if(!validZone(timeZone)||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value||''))return NaN;
    const target=Date.parse(value+'Z');
    if(!Number.isFinite(target)||new Date(target).toISOString().slice(0,16)!==value)return NaN;
    const formatter=new Intl.DateTimeFormat('en-GB',{timeZone,
      year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'});
    const wall=ms=>{
      const p=Object.fromEntries(formatter.formatToParts(new Date(ms)).map(x=>[x.type,x.value]));
      return Date.UTC(+p.year,+p.month-1,+p.day,+p.hour,+p.minute);
    };
    // Examine offsets on both sides of a possible transition (including
    // fractional-hour DST). Require exactly one round-tripping instant.
    const offsets=new Set();
    for(let hours=-36;hours<=36;hours+=6){
      const sample=target+hours*3600000;
      offsets.add(wall(sample)-sample);
    }
    const candidates=[...offsets].map(offset=>target-offset).filter(ms=>wall(ms)===target);
    return candidates.length===1?candidates[0]:NaN;
  };
  function node(tag, cls, text) {
    const x = document.createElement(tag);
    if (cls) x.className = cls;
    if (text !== undefined) x.textContent = String(text);
    return x;
  }
  const managedReadinessNotice=(reason,tr)=>{
    switch(reason){
      case 'transmission_disabled':return tr('Controle da fechadura desativado.','Lock control is disabled.');
      case 'communication_unavailable':return tr('Comunicação indisponível. Confira a conexão.','Communication unavailable. Check the connection.');
      case 'operation_pending':return tr('Aguarde a conclusão ou revisão da operação pendente.','Wait for completion or review of the pending operation.');
      default:return tr('Operação indisponível no momento.','Operation currently unavailable.');
    }
  };
  class IntelbrasMFRTemporaryCard extends HTMLElement {
    constructor() {
      super();
      this.attachShadow({mode:'open'});
      this._hass = null;
      this._config = {};
      this._working = false;
      this._generatedPin = null;
      this._pinVisibilityGeneration = 0;
      this._operationId = null;
      this._referenceId = null;
      this._lastAction = null;
      this._shown = false;
      this._noticeOverride = null;
      this._editTarget = null;
      this._editTargetSnapshot = null;
      this._refreshTimer = null;
      this._scheduleDefaultsInitialized = false;
      this._scheduleDatesTouched = false;
    }
    setConfig(config) {
      const next=config||{}, key=JSON.stringify(next);if(this._shown&&this._configKey===key)return;this._configKey=key;this._config=next;
      this._build();
      this._refresh();
    }
    get _allowed(){return !!(this._hass?.connected&&this._hass.user?.id&&typeof this._hass.callWS==='function'&&(this._config.model_id!=='LC0001'||this._hass.user.is_admin));}
    set hass(value) { const old=this._hass;this._hass=value;
      if(!old||old.connection!==value.connection||old.connected!==value.connected||old.user?.id!==value.user?.id||old.user?.is_admin!==value.user?.is_admin){this._stopProjection();this._hidePin();this._operationId=null;this._referenceId=null;this._lastAction=null;this._noticeOverride=null;this._awaitUntil=0;this._confirmedOperation=null;if(this._pinInput)this._pinInput.value='';this._watchProjection();}
      if(!old||english(old)!==english(value))this._relabel();
      this._refresh(); }
    _stopProjection(){if(this._config.model_id==='LC0001'){this._working=false;this._managedRenderKey=null;}this._readingProjection=false;this._setReadGuard(false);this._projectionEpoch=(this._projectionEpoch||0)+1;this._projectionSeq=(this._projectionSeq||0)+1;this._projection=null;this._projectionWatching=false;clearTimeout(this._operatorPoll);this._operatorPoll=null;const u=this._projectionUnsub;this._projectionUnsub=null;if(u)Promise.resolve().then(()=>u()).catch(()=>{});}
    _watchProjection(){if(!this.isConnected||!this._allowed||this._projectionWatching)return;this._projectionWatching=true;const epoch=this._projectionEpoch||0;
      if(!this._hass.user?.is_admin){
        const poll=async()=>{if(epoch!==(this._projectionEpoch||0)||!this.isConnected||!this._allowed)return;await this._readProjection();if(epoch===(this._projectionEpoch||0)&&this.isConnected)this._operatorPoll=setTimeout(poll,this._working||this._waiting()||this._pending().length?700:5000);};
        poll();return;
      }
      Promise.resolve().then(()=>this._hass.connection.subscribeEvents(()=>{if(epoch===(this._projectionEpoch||0))this._readProjection();},PROJECTION_EVENT)).then(u=>{
        if(epoch!==(this._projectionEpoch||0)||!this.isConnected){u();return;}this._projectionUnsub=u;this._readProjection();
      }).catch(()=>{if(epoch===(this._projectionEpoch||0)){this._projection=null;this._refresh();this._initialReady=true;}});}
    // Keep the list visible, but never allow a stale record to authorize a write.
    // Text/date inputs remain focused while a background read is pending.
    _setReadGuard(reading){
      for(const list of [this._records,this._reviewRecords,this._archive])if(list)list.inert=reading;
      if(reading)for(const button of [this._add,this._onceButton,this._schedButton,this._zoneReset,this._onceTab,this._schedTab])if(button)button.disabled=true;
    }
    async _readProjection(){if(this._config.model_id==='LC0001')return this._readManaged();if(!this.isConnected||!this._allowed||(!this._projectionUnsub&&this._hass.user?.is_admin)||(!this._hass.user?.is_admin&&this._readingProjection))return;const seq=this._projectionSeq=(this._projectionSeq||0)+1,epoch=this._projectionEpoch||0;
      this._readingProjection=true;this._setReadGuard(true);try{const d=await this._send(this._hass.user?.is_admin?'registry_projection_snapshot':'temporary_access_snapshot',{});const a=d?.values;
        if(seq!==this._projectionSeq||epoch!==(this._projectionEpoch||0)||!this._allowed||!this.isConnected)return;
        if(d.available===true&&d.state==='native'&&d.transmitted===false&&a?.registry_storage?.status==='verified'&&Number.isInteger(a.generation)&&a.generation>=0&&Array.isArray(a.temporary_pins)&&Array.isArray(a.temporary_pending_operations)&&Array.isArray(a.temporary_recent_operations))this._projection=a;else this._projection=null;
      }catch(e){if(seq===this._projectionSeq&&epoch===(this._projectionEpoch||0)){this._projection=null;if(!this._hass.user?.is_admin)this._hidePin();}}finally{if(seq===this._projectionSeq&&epoch===(this._projectionEpoch||0)){this._readingProjection=false;this._setReadGuard(false);this._refresh();this._initialReady=true;}}}

    getCardSize(){return 8;}
    _waiting(){return this._awaitUntil>Date.now();}
    connectedCallback(){
      this._navGuard=e=>{if((this._working||this._waiting())&&window.IntelbrasMFRPageUI.backClick(e)){e.preventDefault();e.stopImmediatePropagation();}};document.addEventListener('click',this._navGuard,true);
      this._watchProjection();
      if(!this._refreshTimer && typeof window.setInterval === 'function')
        this._refreshTimer=window.setInterval(()=>{this._readProjection();this._refresh();}, this._config.model_id==='LC0001'?2000:30000);
    }
    disconnectedCallback(){
      document.removeEventListener('click',this._navGuard,true);this._stopProjection();
      if(this._refreshTimer){window.clearInterval(this._refreshTimer);this._refreshTimer=null;}
      this._hidePin();this._pinInput && (this._pinInput.value='');
    }
    _t(message){return t(this._hass,message);}
    _bindText(element,message,property='textContent'){
      this._staticTexts.set(element,{message,property});
      element[property]=this._t(message);
    }
    _relabel(){
      for(const [element,{message,property}] of this._staticTexts||[])element[property]=this._t(message);
      for(const [element,attribute,message] of this._staticAttributes||[])element.setAttribute(attribute,this._t(message));
      if(this._daySummary)this._updateDays();
      if(this._editTarget)this._editHeader.textContent=this._editTitle(this._editTarget);
    }
    _editTitle(row){return english(this._hass)?`Editing: ${row.label||this._t('Senha programada')}. Enter the PIN that should remain valid, even if you do not want to change it.`:`Editando: ${row.label||'Senha programada'}. Informe o PIN que deverá ficar válido, mesmo que não queira trocá-lo.`;}
    _build(){
      this._staticTexts=new Map();this._staticAttributes=[];
      const staticNode=(tag,cls,text)=>{const element=node(tag,cls);if(text!==undefined)this._bindText(element,text);return element;};
      const attr=(element,name,text)=>{this._staticAttributes.push([element,name,text]);element.setAttribute(name,this._t(text));};
      this.shadowRoot.replaceChildren();
      const style=staticNode('style');
      style.textContent = `
        :host{display:block;color:var(--primary-text-color);}
        ha-card{padding:20px;display:block;}
        h2{margin:0 0 5px;font-size:21px;font-weight:650}
        h3{margin:18px 0 10px;font-size:16px}
        .sub{font-size:13px;color:var(--secondary-text-color);line-height:1.5}
        .tabs{display:flex;gap:8px;margin:18px 0 12px}.tabs.menu{position:absolute;right:0;top:100%;z-index:3;margin:4px 0;display:grid;gap:4px;padding:6px;border:1px solid var(--divider-color);border-radius:12px;background:var(--card-background-color);box-shadow:0 6px 18px #0004}.tabs.menu button{text-align:left;white-space:nowrap;border:0;background:transparent}.tabs.menu button:hover{background:var(--secondary-background-color)}
        button{font:inherit;cursor:pointer;border:1px solid var(--divider-color);background:var(--card-background-color);color:var(--primary-text-color);padding:10px 14px;border-radius:12px;}
        button.primary{background:var(--primary-color);border-color:var(--primary-color);color:var(--text-primary-color,white);font-weight:600}
        button[disabled]{opacity:.45;cursor:not-allowed}
        button.active{border-color:var(--primary-color);background:var(--secondary-background-color)}
        .row{display:flex;gap:12px;flex-wrap:wrap}.row>*{flex:1;min-width:160px}
        .field{display:flex;flex-direction:column;gap:5px;margin:9px 0}
        label{font-size:13px;font-weight:600}
        input{border-radius:10px;border:1px solid var(--divider-color);background:var(--card-background-color);color:var(--primary-text-color);padding:11px;font:inherit;min-width:0;box-sizing:border-box;width:100%}
        input:focus-visible,button:focus-visible{outline:2px solid var(--primary-color);outline-offset:2px}
        .days{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:4px;margin:9px 0}.days .day{justify-content:center;min-height:44px;box-sizing:border-box;padding:6px 0}.days .day input{position:absolute;opacity:0}.days .day:has(input:focus-visible){outline:2px solid var(--primary-color);outline-offset:2px}.days .day:has(input:checked){background:var(--primary-color);color:var(--text-primary-color,white)}.day-presets{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}.day-presets button{font-size:12px;padding:7px 9px}.day-summary{font-size:13px;color:var(--secondary-text-color)}.day-summary.warning{color:var(--error-color)}
        .day{position:relative;display:inline-flex;align-items:center;gap:5px;padding:7px 10px;border:1px solid var(--divider-color);border-radius:8px;font-size:13px;cursor:pointer}
        .day:has(input:checked){border-color:var(--primary-color);background:var(--secondary-background-color)}
        .day input{width:14px;height:14px;accent-color:var(--primary-color);padding:0;margin:0}
        .day.schedule-restriction,.day.schedule-restriction:has(input:checked){border:0;background:transparent;padding:6px 0;gap:8px}
        .schedule-controls{margin-top:16px;gap:8px}
        .schedule-controls button.primary{appearance:none;border:1px solid transparent;box-shadow:none;min-height:44px}
        [hidden]{display:none!important}.head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}.notice:empty{display:none}summary{cursor:pointer;padding:12px 0;color:var(--secondary-text-color)}.pane[hidden]{display:none}
        .edit-context{margin-top:12px}
        .notice{margin:12px 0;padding:11px 12px;border-radius:10px;background:var(--secondary-background-color);font-size:13px;line-height:1.5}
        .notice.warn{border-left:3px solid var(--warning-color,#d99000)}
        .notice.ok{border-left:3px solid var(--success-color,#329b6d)}
        .secret{font-size:30px;letter-spacing:6px;font-weight:700;font-variant-numeric:tabular-nums;padding:10px 0}
        .entry{display:flex;gap:12px;align-items:center;justify-content:space-between;border-top:1px solid var(--divider-color);padding:12px 0}
        .entry .meta{font-size:12px;color:var(--secondary-text-color);margin-top:5px}
        .entry button{flex:none}.controls{display:flex;flex-wrap:wrap;gap:6px;justify-content:flex-end}
        .footer:empty,.sub:empty,.notice:empty{display:none}.footer{border-top:1px solid var(--divider-color);margin-top:18px;padding-top:12px}
        .error{color:var(--error-color,#d55);font-weight:600}
        @media(max-width:500px){ha-card{padding:15px}.entry{align-items:flex-start}.entry button{padding:8px}}
      `;
      this.shadowRoot.append(style);
      const card=staticNode('ha-card');this.shadowRoot.append(card);
      const header=staticNode('div','head');header.append(staticNode('h2',null,'Senhas temporárias'));card.append(header);
      if(this._config.model_id==='LC0001'){this._buildManaged(card,header);return;}
      const intro=staticNode('div','sub','Uso único: o sistema gera o PIN. Programada: você escolhe o PIN, as datas, os horários e os dias. Nenhum PIN é gravado no registro local.');card.append(intro);if(this._config.compact)intro.hidden=true;
      this._route=staticNode('div','notice');card.append(this._route);
      const tabs=staticNode('div','tabs');card.append(tabs);this._tabs=tabs;
      const onceTab=staticNode('button',this._config.compact?null:'active','Uso único');
      const schedTab=staticNode('button',null,'Programada');
      onceTab.type=schedTab.type='button';tabs.append(onceTab,schedTab);
      const once=staticNode('section','pane');card.append(once);
      once.append(staticNode('p','sub','Senha válida por até 24 horas, para um único acesso.'));
      const onceLabelBox=staticNode('div','field');once.append(onceLabelBox);if(this._config.compact)onceLabelBox.hidden=true;onceLabelBox.append(staticNode('label',null,'Nome opcional (ex.: Entregador)'));
      this._onceLabel=staticNode('input');this._onceLabel.type='text';this._onceLabel.maxLength=64;this._bindText(this._onceLabel,'Ex.: Entregador','placeholder');onceLabelBox.append(this._onceLabel);
      const onceButton=staticNode('button','primary','Gerar senha de uso único');onceButton.type='button';once.append(onceButton);
      this._generated=staticNode('div');once.append(this._generated);
      const sched=staticNode('section','pane');sched.hidden=true;card.append(sched);this._schedPane=sched;this._oncePane=once;this._onceTab=onceTab;this._schedTab=schedTab;
      this._editHeader=staticNode('div','notice warn');this._editHeader.hidden=true;this._editHeader.classList.add('edit-context');sched.append(this._editHeader);
      sched.append(staticNode('p','sub','Defina quando o PIN poderá ser utilizado. Horários interpretados no fuso configurado no Home Assistant, não no navegador.'));
      const pinBox=staticNode('div','field');sched.append(pinBox);
      const pinLabel=staticNode('label',null,'PIN escolhido (6 dígitos)');pinBox.append(pinLabel);
      this._pinInput=staticNode('input');this._pinInput.type='password';this._pinInput.inputMode='numeric';this._pinInput.autocomplete='off';this._pinInput.maxLength=6;this._pinInput.placeholder='••••••';pinBox.append(this._pinInput);
      const schedLabelBox=staticNode('div','field');sched.append(schedLabelBox);this._schedLabelBox=schedLabelBox;schedLabelBox.append(staticNode('label',null,'Nome opcional (ex.: Visita)'));
      this._schedLabel=staticNode('input');this._schedLabel.type='text';this._schedLabel.maxLength=64;this._bindText(this._schedLabel,'Ex.: Entregador','placeholder');schedLabelBox.append(this._schedLabel);
      const dates=staticNode('div','row');sched.append(dates);
      const startWrap=staticNode('div','field'),endWrap=staticNode('div','field');dates.append(startWrap,endWrap);
      startWrap.append(staticNode('label',null,'Válida a partir de'));
      endWrap.append(staticNode('label',null,'Válida até'));
      this._start=staticNode('input');this._start.type='datetime-local';startWrap.append(this._start);
      this._end=staticNode('input');this._end.type='datetime-local';endWrap.append(this._end);
      // Don't overwrite dates typed before Home Assistant's timezone arrives.
      this._start.addEventListener('input',()=>{this._scheduleDatesTouched=true;});
      this._end.addEventListener('input',()=>{this._scheduleDatesTouched=true;});
      const recurBox=staticNode('label','day schedule-restriction');sched.append(recurBox);this._recurInput=staticNode('input');this._recurInput.type='checkbox';recurBox.append(this._recurInput,staticNode('span',null,'Restringir a dias e horários semanais'));
      const routinePane=staticNode('div');sched.append(routinePane);this._routinePane=routinePane;routinePane.style.marginTop='14px';
      const dayTitle=staticNode('div',null,'Dias permitidos');routinePane.append(dayTitle);
      const presets=staticNode('div','day-presets');routinePane.append(presets);for(const [label,mask] of [['Todos os dias',127],['Segunda a sexta',31],['Fim de semana',96]]){const b=staticNode('button',null,label);b.type='button';b.addEventListener('click',()=>{this._dayInputs.forEach((inp,i)=>inp.checked=!!(mask&(1<<i)));this._updateDays();});presets.append(b);}
      const dayRow=staticNode('div','days');dayRow.setAttribute('role','group');attr(dayRow,'aria-label','Dias permitidos');routinePane.append(dayRow);this._dayInputs=[];
      DAY_NAMES.forEach((day,index)=>{
        const lab=staticNode('label','day');const inp=staticNode('input');inp.type='checkbox';inp.checked=true;
        inp.dataset.bit=String(1<<index);attr(inp,'aria-label',DAY_FULL[index]);this._bindText(lab,DAY_FULL[index],'title');inp.addEventListener('change',()=>this._updateDays());lab.append(inp,staticNode('span',null,day));dayRow.append(lab);this._dayInputs.push(inp);
      });
      this._daySummary=staticNode('div','day-summary');this._daySummary.setAttribute('aria-live','polite');routinePane.append(this._daySummary);this._updateDays();
      const hours=staticNode('div','row');routinePane.append(hours);
      const from=staticNode('div','field'),to=staticNode('div','field');hours.append(from,to);
      from.append(staticNode('label',null,'Horário diário inicial'));
      to.append(staticNode('label',null,'Horário diário final'));
      this._from=staticNode('input');this._from.type='time';this._from.value='00:00';from.append(this._from);
      this._to=staticNode('input');this._to.type='time';this._to.value='23:59';to.append(this._to);
      const schedControls=staticNode('div','controls schedule-controls');sched.append(schedControls);
      this._schedButton=staticNode('button','primary','Cadastrar senha programada');this._schedButton.type='button';schedControls.append(this._schedButton);
      this._cancelEdit=staticNode('button',null,'Cancelar edição');this._cancelEdit.type='button';this._cancelEdit.hidden=true;schedControls.append(this._cancelEdit);
      this._cancelEdit.addEventListener('click',()=>{this._closeEdit();if(this._config.compact)this._page('list');});
      this._zoneReset=staticNode('button',null,'Reiniciar formulário no fuso atual');
      this._zoneReset.type='button';this._zoneReset.hidden=true;schedControls.append(this._zoneReset);
      this._zoneReset.addEventListener('click',async()=>{
        if(await window.IntelbrasMFRPageUI.confirm(this,this._t('Descartar os campos atuais e preencher novamente no fuso configurado?'))){
          this._closeEdit();this._refresh();
        }
      });
      this._routinePane.hidden=true;this._recurInput.addEventListener('change',()=>{this._routinePane.hidden=!this._recurInput.checked;});
      this._status=staticNode('div','notice');card.append(this._status);
      const list=staticNode('section');this._list=list;card.append(list);list.append(staticNode('h3',null,'Senhas disponíveis e agendadas'));
      this._records=staticNode('div');list.append(this._records);
      if(this._config.compact)list.append(this._status);
      this._status.setAttribute('role','status');
      this._reviewSection=staticNode('section');this._reviewSection.hidden=true;
      this._reviewSection.append(staticNode('h3',null,'Senhas que precisam de revisão'));
      this._reviewWarning=staticNode('div','notice warn','A fechadura não confirmou estas alterações. As senhas podem estar válidas.');
      this._reviewRecords=staticNode('div');
      this._reviewStatus=staticNode('div','notice');this._reviewStatus.setAttribute('role','status');
      this._reviewSection.append(this._reviewWarning,this._reviewRecords,this._reviewStatus);list.append(this._reviewSection);
      const archive=staticNode(this._config.compact?'details':'section');archive.append(staticNode(this._config.compact?'summary':'h3',null,'Histórico de senhas'));this._archive=staticNode('div');this._archiveReviewStatus=staticNode('div','notice');this._archiveReviewStatus.setAttribute('role','status');archive.append(this._archive,this._archiveReviewStatus);list.append(archive);
      list.append(staticNode('div','sub',''));
      this._editPane=sched; 
      this._editPin=this._pinInput;
      this._editStart=this._start;
      this._editEnd=this._end;
      this._editRecur=this._recurInput;
      this._editRoutine=this._routinePane;
      this._editDays=this._dayInputs;
      this._editFrom=this._from;
      this._editTo=this._to;
      card.append(staticNode('div','footer sub',''));
      if(this._config.compact){const add=staticNode('button','primary','＋ Adicionar');add.type='button';add.onclick=()=>{this._operationId=null;this._referenceId=null;this._lastAction=null;this._noticeOverride=null;this._returnAfterConfirmation=false;this._onceButton.hidden=false;if(this._pageMode==='choice'){this._page('list');this._refresh();return;}this._page('choice');this._refresh();};const back=staticNode('button',null,'Voltar à lista');back.type='button';back.onclick=()=>{if(this._working||this._waiting())return;this._closeEdit();this._operationId=null;this._referenceId=null;this._lastAction=null;this._noticeOverride=null;this._page('list');this._refresh();};header.style.position='relative';tabs.classList.add('menu');header.append(add,back,tabs);this._add=add;this._back=back;this._page('list');}
      onceTab.addEventListener('click',()=>{this._closeEdit();if(this._config.compact)this._oneTime(true);else this._showTab('once');});
      schedTab.addEventListener('click',()=>this._showTab('scheduled'));
      onceButton.addEventListener('click',()=>this._oneTime());
      this._schedButton.addEventListener('click',()=>this._editTarget?this._sendEdit():this._scheduled());
      this._onceButton=onceButton;
      // Wait for the HA timezone before initializing local date fields.
      this._start.value='';
      this._end.value='';
      this._scheduleDefaultsInitialized=false;
      this._scheduleDatesTouched=false;
      this._formZone=null;
      this._shown=true;
    }
    _updateDays(){
      const count=this._dayInputs.filter(inp=>inp.checked).length;
      this._daySummary.textContent=count===0?this._t('Selecione pelo menos um dia.'):count===7?this._t('Todos os dias selecionados.'):(english(this._hass)?`${count} of 7 days selected.`:`${count} de 7 dias selecionados.`);
      this._daySummary.classList.toggle('warning',count===0);
    }
    _zone(){return validZone(this._hass?.config?.time_zone);}
    _zoneReady(){const z=this._zone();return !!z && this._snapshot().clock_time_zone===z;}
    _initializeScheduleDefaults(){
      if(this._scheduleDefaultsInitialized || !this._hass)return;
      const zone=this._zone();
      if(!zone)return;
      this._scheduleDefaultsInitialized=true;
      if(this._scheduleDatesTouched)return;
      this._formZone=zone;
      const startDate=Date.now()+10*60*1000;
      this._start.value=inputInZone(startDate/1000,zone);
      this._end.value=inputInZone((startDate+2*3600*1000)/1000,zone);
    }
    _page(page){if(!this._config.compact)return;this._pageMode=page;if(this._status){if(page==='list'||page==='choice')this._list.insertBefore(this._status,this._reviewSection);else if(page==='once')this._oncePane.append(this._status);else if(page==='scheduled')this._schedPane.append(this._status);else this._tabs.after(this._status);}if(page==='choice'){this._onceTab.classList.remove('active');this._schedTab.classList.remove('active');}this._list.hidden=!['list','choice'].includes(page);this._tabs.hidden=page!=='choice';this._oncePane.hidden=page!=='once';this._schedPane.hidden=page!=='scheduled';this._add.hidden=!['list','choice'].includes(page);this._back.hidden=['list','choice'].includes(page);if(page!=='once')this._hidePin();}
    _showTab(which){
      if(this._config.compact)this._page(which);
      const scheduled=which==='scheduled';
      if(scheduled)this._hidePin();
      this._oncePane.hidden=scheduled;this._schedPane.hidden=!scheduled;
      if(scheduled){this._schedTab.classList.add('active');this._onceTab.classList.remove('active');}
      else{this._onceTab.classList.add('active');this._schedTab.classList.remove('active');}
    }
    _resetScheduleFields(){
      this._pinInput.value='';this._schedLabel.value='';
      const zone=this._zone();
      this._formZone=zone;
      const startDate=Date.now()+10*60*1000;
      this._start.value=inputInZone(startDate/1000,zone);
      this._end.value=inputInZone((startDate+2*3600*1000)/1000,zone);
      this._scheduleDefaultsInitialized=!!zone;
      this._scheduleDatesTouched=false;
      this._recurInput.checked=false;this._routinePane.hidden=true;
      this._dayInputs.forEach(inp=>inp.checked=true);this._updateDays();
      this._from.value='00:00';this._to.value='23:59';
    }
    _recentOperations(){return Array.isArray(this._snapshot().temporary_recent_operations)?this._snapshot().temporary_recent_operations:[];}
    _buildManaged(card,header){
      const add=node('button','primary',this._t('＋ Adicionar'));header.append(add);this._add=add;
      const form=node('section','pane');form.hidden=true;card.append(form);this._managedForm=form;
      const tr=(pt,en)=>english(this._hass)?en:pt;
      const kind=node('select');kind.style.cssText='font:inherit;padding:10px;width:100%;color:var(--primary-text-color);background:var(--card-background-color)';
      for(const [value,label] of [['temporary',this._t('Uso único')],['period',tr('Com período','With period')],['routine',tr('Com rotina','With routine')],['dynamic',tr('Senha dinâmica','Dynamic PIN')]]){const option=node('option',null,label);option.value=value;kind.append(option);}
      const field=(label,input)=>{const f=node('div','field'),l=node('label',null,label);l.append(input);f.append(l);form.append(f);return f;};
      field(tr('Tipo de senha','Password type'),kind);this._managedKind=kind;
      const name=node('input');name.maxLength=80;name.autocomplete='off';field(tr('Nome','Name'),name);this._managedName=name;
      const ref=node('input');ref.type='number';ref.min='1';ref.max='255';ref.step='1';
      const rf=field(tr('Referência do cadastro','Enrollment reference'),ref);this._managedReference=ref;
      const schedule=node('section');form.append(schedule);this._managedSchedule=schedule;
      const start=node('input'),end=node('input');start.type=end.type='datetime-local';
      const startField=field(this._t('Válida a partir de'),start),endField=field(this._t('Válida até'),end);
      schedule.append(startField,endField);this._managedStart=start;this._managedEnd=end;
      const routine=node('div');schedule.append(routine);this._managedRoutine=routine;
      const days=node('div','days');days.setAttribute('role','group');days.setAttribute('aria-label',this._t('Dias permitidos'));routine.append(days);
      this._managedDays=['Seg','Ter','Qua','Qui','Sex','Sáb','Dom'].map((day,i)=>{const l=node('label','day'),input=node('input');input.type='checkbox';input.checked=true;input.dataset.bit=String(1<<i);l.append(input,node('span',null,this._t(day)));days.append(l);return input;});
      const first=node('input'),last=node('input');first.type=last.type='time';first.value='00:00';last.value='23:59';
      routine.append(field(this._t('Horário diário inicial'),first),field(this._t('Horário diário final'),last));this._managedFirst=first;this._managedLast=last;
      for(const input of [start,end,first,last,...this._managedDays])input.oninput=()=>this._refreshManaged();
      const note=node('p','sub');form.append(note);
      const submit=node('button','primary',tr('Gerar senha','Generate password')),back=node('button',null,this._t('Voltar à lista'));
      const controls=node('div','controls');controls.append(back,submit);form.append(controls);this._managedSubmit=submit;
      const sync=()=>{
        const scheduled=['period','routine'].includes(kind.value);
        rf.hidden=kind.value==='dynamic';schedule.hidden=!scheduled;routine.hidden=kind.value!=='routine';
        note.textContent=scheduled?tr('Validade de 10 minutos a 24 horas. Novo cadastro: início entre 30 segundos e 10 minutos no futuro. O PIN é gerado automaticamente.','Validity 10 minutes to 24 hours. New enrollment: start 30 seconds to 10 minutes ahead. PIN generated automatically.'):kind.value==='dynamic'?tr('Validade de 5 minutos. Revogação antecipada não validada.','Valid for 5 minutes. Early revocation not validated.'):this._t('Senha válida por até 24 horas, para um único acesso.');
        submit.textContent=this._managedEdit?this._t('Salvar edição na fechadura'):tr('Gerar senha','Generate password');this._refreshManaged();
      };
      this._managedSync=sync;
      kind.onchange=()=>{if(!this._managedEdit)ref.value=String((['period','routine'].includes(kind.value)?this._projection?.suggested_schedule_reference:this._projection?.suggested_reference)??'');sync();};name.oninput=()=>this._refreshManaged();ref.oninput=()=>this._refreshManaged();
      add.onclick=()=>{this._hidePin();this._managedEdit=null;kind.value='temporary';ref.value=String(this._projection?.suggested_reference??'');name.value='';
        this._managedFormZone=this._zone();start.value=inputInZone((this._projection?.now||Date.now()/1000)+180,this._managedFormZone);end.value=inputInZone((this._projection?.now||Date.now()/1000)+7380,this._managedFormZone);first.value='00:00';last.value='23:59';this._managedDays.forEach(x=>x.checked=true);form.hidden=false;sync();};
      back.onclick=()=>{form.hidden=true;this._managedEdit=null;this._refreshManaged();};submit.onclick=()=>this._generateManaged();
      this._route=node('div','notice');card.append(this._route);
      this._status=node('div','notice');this._status.setAttribute('role','status');card.append(this._status);
      this._generated=node('div');card.append(this._generated);
      card.append(node('h3',null,this._t('Senhas disponíveis e agendadas')));
      this._records=node('div');card.append(this._records);
      card.append(node('h3',null,this._t('Histórico de senhas')));this._archive=node('div');card.append(this._archive);
      this._shown=true;sync();
    }
    _nativeReveal(){return globalThis.isSecureContext===true&&!!globalThis.crypto?.subtle;}
    _secureReveal(){return this._nativeReveal()||globalThis.IntelbrasMFRPinCrypto?.available()===true;}
    async _readManaged(){
      if(!this.isConnected||!this._allowed||this._readingProjection||this._working)return;
      const epoch=this._projectionEpoch||0,seq=this._projectionSeq=(this._projectionSeq||0)+1;
      this._readingProjection=true;
      try{
        const d=await window.IntelbrasMFRPageUI.readTimeout(this._send('managed_temporal_dashboard_snapshot',{}));
        if(!this.isConnected||epoch!==(this._projectionEpoch||0)||seq!==this._projectionSeq)return;
        if(d?.model_id!=='LC0001'||d.transmitted!==false||!Number.isSafeInteger(d.generation)||typeof d.ready!=='boolean'||!Array.isArray(d.rows)||!Number.isInteger(d.now))throw Error('inventory');
        if(this._managedRevealed&&(this._projection?.generation!==d.generation||!d.ready||!d.rows.some(r=>r.record_id===this._managedRevealed&&r.can_reveal===true)))this._hidePin();
        this._projection=d;
      }catch(_){if(epoch===(this._projectionEpoch||0)&&seq===this._projectionSeq){this._projection=null;this._hidePin();}}
      finally{if(epoch===(this._projectionEpoch||0)&&seq===this._projectionSeq){this._readingProjection=false;this._initialReady=true;this._refreshManaged();}}
    }
    _refreshManaged(){
      if(!this._shown||!this._route||!this._managedForm)return;
      const d=this._allowed?this._projection:null,tr=(pt,en)=>english(this._hass)?en:pt;
      const secure=this._secureReveal(),ready=!!d?.ready&&!this._working;
      this._add.disabled=!ready||!secure;
      const scheduled=['period','routine'].includes(this._managedKind.value),editing=!!this._managedEdit;
      this._managedKind.disabled=this._working;this._managedName.disabled=this._working||editing;this._managedReference.disabled=this._working||editing;
      this._managedStart.disabled=this._working||editing;this._managedEnd.disabled=this._working;this._managedFirst.disabled=this._working;this._managedLast.disabled=this._working;this._managedDays.forEach(x=>x.disabled=this._working);
      for(const option of this._managedKind.options)option.disabled=editing&&!['period','routine'].includes(option.value);
      const reference=this._managedReference.valueAsNumber;
      this._managedSubmit.disabled=!ready||(!secure&&!editing)||!this._managedName.value.trim()||
        (this._managedKind.value==='dynamic'?!d?.dynamic_available:!Number.isInteger(reference)||reference<1||reference>255)||
        (scheduled&&!this._scheduleManagedData());
      this._route.textContent=!d?this._t('Senhas indisponíveis.'):!d.ready?managedReadinessNotice(d.readiness,tr):!secure?tr('Consulta de PIN indisponível. Verifique o carregamento dos recursos locais e a fonte de aleatoriedade do navegador.','PIN reveal unavailable. Check local resources and browser secure random support.'):scheduled&&!d.schedule_time_zone?tr('Sincronize o relógio no mesmo fuso do HA antes de programar.','Synchronize the lock clock in the HA time zone before scheduling.'):'';
      const op=d?.operation;
      if(this._noticeOverride?.message===this._t('Aguarde a conclusão da operação…')&&op?.state==='confirmed'&&op.mailbox_reconciled)this._noticeOverride=null;
      this._status.textContent=this._noticeOverride?.message||(d?.inactive_review?this._t('Salvando revisão…'):op?tr('Última operação: ','Last operation: ')+op.label+' · '+({confirmed:tr('Confirmada','Confirmed'),uncertain:tr('Não confirmada','Unconfirmed'),reserved:tr('Reservada','Reserved'),reviewed_no_effect:tr('Revisada sem efeito','Reviewed no effect'),reviewed_inactive:tr('Inatividade verificada','Inactivity verified')}[op.state]||op.state):'');
      const key=JSON.stringify([d?.rows,d?.ready,this._working,secure,this._hass?.locale?.language]);if(key===this._managedRenderKey)return;this._managedRenderKey=key;
      this._records.replaceChildren();this._archive.replaceChildren();
      for(const row of d?.rows||[]){
        const entry=node('div','entry'),body=node('div'),controls=node('div','controls'),profile=row.profile||{};
        const title=row.kind==='dynamic'?tr('Senha dinâmica','Dynamic PIN'):profile.category===0?this._t('Uso único'):profile.days===127&&profile.from===0&&profile.to===1439?tr('Com período','With period'):tr('Com rotina','With routine');
        body.append(node('strong',null,row.label),node('div','meta',title+' · '+fmt(profile.start,this._zone(),this._hass)+' – '+fmt(profile.end,this._zone(),this._hass)));
        if(row.state==='confirmed'&&d.now>=profile.end)body.append(node('div','meta',tr('Validade encerrada; revisão necessária','Validity ended; review required')));
        if(row.state!=='confirmed')body.append(node('div','meta',row.state==='retired'?this._t('Revogada'):tr('Inativa','Inactive')));
        const button=(label,fn,disabled)=>{const b=node('button',null,label);b.type='button';b.disabled=disabled;b.onclick=fn;controls.append(b);};
        if(row.can_reveal)button(this._t('Exibir PIN'),()=>this._revealManaged(row),!ready||!secure);
        if(row.can_edit)button(this._t('Editar'),()=>this._editManaged(row),!ready);
        if(row.can_revoke)button(this._t('Revogar'),()=>this._reviewManaged(row,false),!ready);
        if(row.can_review)button(this._t('Revisar'),()=>this._reviewManaged(row,true),!ready);
        entry.append(body,controls);(row.state==='confirmed'?this._records:this._archive).append(entry);
      }
      if(!this._records.childNodes.length)this._records.append(node('p','sub',this._t('Nenhuma senha temporária ativa ou aguardando início.')));
      if(!this._archive.childNodes.length)this._archive.append(node('p','sub',this._t('Nenhuma senha no histórico.')));
    }
    async _managedAction(fn){
      if(this._working||!this._allowed||!this._projection?.ready)return;
      const epoch=this._projectionEpoch||0;this._working=true;this._noticeOverride=null;this._refreshManaged();
      const current=()=>this.isConnected&&this._allowed&&epoch===(this._projectionEpoch||0);
      try{await fn(current);}catch(_){if(current())this._noticeOverride={message:this._t('Não foi possível confirmar a operação. Confira a fechadura antes de tentar novamente.')};}
      finally{if(epoch===(this._projectionEpoch||0)){this._working=false;await this._readManaged();this._refreshManaged();}}
    }
    _scheduleManagedData(){
      const d=this._projection,edit=this._managedEdit,mode=this._managedKind.value,zone=this._managedFormZone;
      if(!d||!['period','routine'].includes(mode)||!zone||zone!==this._zone()||d.schedule_time_zone!==zone)return null;
      if(edit&&(edit.generation!==d.generation||!d.rows.some(r=>r.record_id===edit.record_id&&r.can_edit&&JSON.stringify(r.profile)===JSON.stringify(edit.profile))))return null;
      const start=edit?edit.profile.start:zonedEpochMs(this._managedStart.value,zone)/1000,end=zonedEpochMs(this._managedEnd.value,zone)/1000;
      if(!Number.isInteger(start)||!Number.isInteger(end)||end-start<600||end-start>86400||end<=d.now||(!edit&&(start-d.now<30||start-d.now>600)))return null;
      const minute=v=>/^\d{2}:\d{2}$/.test(v)?Number(v.slice(0,2))*60+Number(v.slice(3)):NaN;
      const days=mode==='period'?127:this._managedDays.reduce((n,x)=>n+(x.checked?Number(x.dataset.bit):0),0),first=mode==='period'?0:minute(this._managedFirst.value),last=mode==='period'?1439:minute(this._managedLast.value);
      if(!days||!Number.isInteger(first)||!Number.isInteger(last)||first<0||last>1439||first>=last)return null;
      return {generation:d.generation,label:this._managedName.value.trim(),reference:this._managedReference.valueAsNumber,mode,time_zone:zone,start_local:edit?null:this._managedStart.value,end_local:this._managedEnd.value,days,first,last,record_id:edit?.record_id??null,expected_profile:edit?.profile??null,confirmation:'OWNER_VERIFIED_SCHEDULE'};
    }
    _editManaged(row){
      if(!this._projection?.ready||!row.can_edit||this._working)return;
      this._hidePin();this._managedEdit={record_id:row.record_id,generation:this._projection.generation,profile:JSON.parse(JSON.stringify(row.profile))};
      const p=row.profile,time=n=>String(Math.floor(n/60)).padStart(2,'0')+':'+String(n%60).padStart(2,'0');
      this._managedFormZone=this._projection.schedule_time_zone;this._managedKind.value=p.days===127&&p.from===0&&p.to===1439?'period':'routine';this._managedName.value=row.label;this._managedReference.value=String(p.reference);
      this._managedStart.value=inputInZone(p.start,this._managedFormZone);this._managedEnd.value=inputInZone(p.end,this._managedFormZone);
      this._managedDays.forEach((x,i)=>x.checked=!!(p.days&(1<<i)));this._managedFirst.value=time(p.from);this._managedLast.value=time(p.to);this._managedForm.hidden=false;this._managedSync();
    }
    async _saveManagedSchedule(){
      const payload=this._scheduleManagedData();if(!payload)return;
      await this._managedAction(async current=>{
        const message=english(this._hass)?'Confirm the schedule and matching lock time zone. For a new password, verify the reference is unused on the lock.':'Confirme os horários e o fuso da fechadura. Para um novo PIN, verifique se a referência está livre na fechadura.';
        if(!await window.IntelbrasMFRPageUI.confirm(this,message+'\n'+payload.label+' · '+payload.time_zone)||!current()||(!payload.record_id&&!this._secureReveal()))return;
        if(JSON.stringify(payload)!==JSON.stringify(this._scheduleManagedData()))return;
        const result=await window.IntelbrasMFRPageUI.readTimeout(this._send('managed_temporal_schedule_save',payload),12000);
        if(!current())return;
        if(!/^[a-f0-9]{32}$/.test(result?.operation_id||''))throw Error('uncertain');
        this._managedEdit=null;this._managedForm.hidden=true;this._managedName.value='';this._noticeOverride={message:this._t('Aguarde a conclusão da operação…')};
      });
    }
    async _generateManaged(){
      if(this._managedSubmit.disabled)return;
      if(['period','routine'].includes(this._managedKind.value))return this._saveManagedSchedule();
      const kind=this._managedKind.value,label=this._managedName.value.trim(),generation=this._projection.generation,reference=kind==='dynamic'?null:this._managedReference.valueAsNumber;
      await this._managedAction(async current=>{
        const message=english(this._hass)?'Confirm the credential identity is unused on the lock and its clock is initialized.':'Confirme que a identidade está livre na fechadura e que seu relógio está sincronizado.';
        if(!await window.IntelbrasMFRPageUI.confirm(this,message+'\n'+label+(reference===null?'':' · #'+reference)))return;
        if(!current()||!this._secureReveal())return;
        const result=await window.IntelbrasMFRPageUI.readTimeout(this._send('managed_temporal_generate',{kind,label,generation,reference,confirmation:'OWNER_VERIFIED_UNUSED_TEMPORAL_IDENTITY'}),12000);
        if(!current())return;
        if(!/^[a-f0-9]{32}$/.test(result?.operation_id||''))throw Error('uncertain');
        this._managedForm.hidden=true;this._managedName.value='';this._noticeOverride={message:this._t('Aguarde a conclusão da operação…')};
      });
    }
    async _reviewManaged(row,review){
      await this._managedAction(async current=>{
        const message=review?(english(this._hass)?'Confirm only if you verified this credential is inactive on the lock.':'Confirme somente se você verificou que esta credencial está inativa na fechadura.'):(english(this._hass)?'Revoke this password on the lock?':'Revogar esta senha na fechadura?');
        if(!await window.IntelbrasMFRPageUI.confirm(this,message+'\n'+row.label)||!current())return;
        this._hidePin();
        await window.IntelbrasMFRPageUI.readTimeout(this._send(review?'managed_inactive_review':'managed_temporal_delete',{record_id:row.record_id,confirmation:review?'OWNER_VERIFIED_INACTIVE_CREDENTIAL':'OWNER_APPROVED'}),12000);
      });
    }
    async _revealManaged(row){
      if(!this._secureReveal()||!row.can_reveal)return;
      await this._managedAction(async current=>{
        this._hidePin();const visibility=this._pinVisibilityGeneration;
        const live=()=>current()&&visibility===this._pinVisibilityGeneration&&Date.now()<row.profile.end*1000;
        let challenge=null,keys=null,plain=null;
        try{
          if(this._nativeReveal()){
            const subtle=globalThis.crypto.subtle;
            keys=await subtle.generateKey({name:'RSA-OAEP',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},false,['encrypt','decrypt']);
            const spki=await subtle.exportKey('spki',keys.publicKey);
            challenge={public_key:btoa(String.fromCharCode(...new Uint8Array(spki))),close(){keys=null;},
              async decrypt(ciphertext,label){return new Uint8Array(await subtle.decrypt({name:'RSA-OAEP',label},keys.privateKey,Uint8Array.from(atob(ciphertext),c=>c.charCodeAt(0))));}};
          }else{
            challenge=await globalThis.IntelbrasMFRPinCrypto.create(live);
          }
          if(!live())return;
          const response=await window.IntelbrasMFRPageUI.readTimeout(this._hass.callWS({type:'intelbras_mfr/pin_reveal',record_id:row.record_id,public_key:challenge.public_key}),12000);
          if(!live())return;
          if(response?.version!==1||response.record_id!==row.record_id||!/^[a-f0-9]{32}$/.test(response.request_id||'')||typeof response.ciphertext!=='string'||!/^[A-Za-z0-9+/]{342}==$/.test(response.ciphertext))throw Error('invalid response');
          const label=new TextEncoder().encode(JSON.stringify(['intelbras_mfr.browser_pin.v1',row.record_id,response.request_id]));
          plain=await challenge.decrypt(response.ciphertext,label);
          const pin=new TextDecoder().decode(plain),pattern=row.kind==='dynamic'?/^[0-9]{8}$/:/^[0-9]{6}$/;
          if(!pattern.test(pin)||!current()||visibility!==this._pinVisibilityGeneration||Date.now()>=row.profile.end*1000)return;
          this._managedRevealed=row.record_id;this._generated.append(node('div','secret',pin));
          const hide=node('button',null,this._t('Ocultar PIN'));hide.onclick=()=>this._hidePin();this._generated.append(hide);
          this._managedHideTimer=setTimeout(()=>this._hidePin(),Math.min(30000,Math.max(0,row.profile.end*1000-Date.now())));
        }finally{if(plain)plain.fill(0);challenge?.close();keys=null;}
      });
    }
    _snapshot(){return this._allowed&&this._projection?this._projection:{};}
    _ready(){const r=this._snapshot().mqtt_routing;return !this._readingProjection&&r?.status==='ready' && r?.compatible_devices===1 && (r.available===true||!!r.target_topic);}
    _pending(){return Array.isArray(this._snapshot().temporary_pending_operations) ? this._snapshot().temporary_pending_operations : [];}
    _refresh(){
      if(this._config.model_id==='LC0001'){this._refreshManaged();return;}
      if(!this._shown || !this._hass||this._readingProjection)return;
      this._initializeScheduleDefaults();
      const a=this._snapshot(),pending=this._pending();
      if(this._readingProjection)return;const valid=this._ready();let busy=this._working || this._waiting() || pending.length!==0;if(this._back)this._back.disabled=this._working||this._waiting();if(this._add)this._add.disabled=busy||!valid;
      if(!this._projection||!this._allowed){this._route.hidden=false;this._route.className='notice warn';this._route.textContent=this._t('Não foi possível carregar as senhas.');this._onceButton.disabled=true;this._schedButton.disabled=true;if(this._add)this._add.disabled=true;this._records.replaceChildren(node('div','sub',this._t('Senhas indisponíveis.')));this._archive.replaceChildren();this._reviewRecords.replaceChildren();this._reviewSection.hidden=true;this._reviewStatus.textContent='';this._archiveReviewStatus.textContent='';this._status.textContent='';return;}
      this._route.className='notice'+(valid?' ok':' warn');
      this._route.textContent=valid ? this._t('Fechadura conectada') : this._t('Fechadura indisponível. Não é possível enviar alterações.');if(this._config.compact)this._route.hidden=valid&&this._zoneReady();
      const zoneReady=this._zoneReady(), formZoneMatches=this._formZone===this._zone();
      this._zoneReset.hidden=formZoneMatches||!this._zone();
      this._zoneReset.disabled=busy;
      if(valid && !zoneReady){
        this._route.className='notice warn';
        this._route.textContent=this._t('Confira o fuso horário nos Ajustes antes de cadastrar uma senha.');
      }else if(valid&&!formZoneMatches){
        this._route.className='notice warn';
        this._route.textContent=this._t('O fuso horário mudou. Confira as datas e horários.');
      }
      this._onceButton.disabled=!valid || busy || !zoneReady;if(this._onceTab)this._onceTab.disabled=!valid||busy||!zoneReady;if(this._schedTab)this._schedTab.disabled=!valid||busy||!zoneReady;
      this._schedButton.disabled=!valid || busy || !zoneReady || !formZoneMatches;
      const progress=this._lastAction==='delete'?this._t('Aguarde, revogando a senha…'):this._lastAction==='edit'?this._t('Aguarde, atualizando a senha…'):this._lastAction==='rename'?this._t('Salvando nome…'):this._lastAction==='clear'?this._t('Limpando histórico…'):this._lastAction==='consume'?this._t('Registrando uso…'):this._t('Aguarde, cadastrando a senha…');
      const last=this._operationId && pending.find(x=>x.operation_id===this._operationId);
      const recent=this._operationId && this._recentOperations().find(x=>x.operation_id===this._operationId);
      const operationFinished=!!this._operationId&&(recent?.state==='confirmed'||this._confirmedOperation===this._operationId);if(operationFinished)this._confirmedOperation=this._operationId;
      const reviewing=this._lastAction==='review'||(!this._lastAction&&['review','archiveReview'].includes(this._noticeOverride?.scope));
      if(reviewing){this._status.textContent='';}
      else if(this._working&&!last&&!operationFinished){this._status.className='notice';this._status.textContent=progress;}
      else if (last) {
        this._noticeOverride = null;
        const created=Date.parse(last.created_at || '');
        const stale=Number.isFinite(created) && Date.now()-created > 120_000;
        this._status.className='notice'+(stale?' warn':'');
        this._status.textContent=stale
          ? this._t('Não foi possível confirmar a operação. Confira a fechadura antes de tentar novamente.')
          : progress;
      } else if (operationFinished) {
        this._noticeOverride = null;
        this._status.className='notice ok';
        if(this._config.compact&&this._returnAfterConfirmation&&this._pageMode==='scheduled'){this._returnAfterConfirmation=false;this._page('list');}
        this._awaitUntil=0;if(this._back)this._back.disabled=this._working;this._status.textContent=this._lastAction==='delete' ? this._t('Senha revogada com sucesso.') : this._lastAction==='edit' ? this._t('Senha atualizada com sucesso.') : this._lastAction==='scheduled_create' ? this._t('Senha programada com sucesso.') : ['list','choice'].includes(this._pageMode)?'':this._t('Senha cadastrada com sucesso.');
      } else if (recent?.state==='inconclusive') {
        this._awaitUntil=0;this._status.className='notice warn';
        const action=recent.action==='temporary_delete'?this._t('Revogação'):recent.action==='temporary_edit'?this._t('Edição'):this._t('Cadastro');
        const expired=(a.temporary_inconclusive_operations||[]).some(op=>op.operation_id===recent.operation_id&&op.requested_validity_ended===true);
        this._status.textContent=action+this._t(' sem confirmação da fechadura. ')+(['list','choice'].includes(this._pageMode)||!this._config.compact?(expired?this._t('Confira o histórico.'):this._t('Confira a seção de revisão.')):this._t('Volte à lista para conferir a pendência.'));
      } else if (recent?.state==='failed' || recent?.state==='cancelled') {
        this._awaitUntil=0;if(this._back)this._back.disabled=this._working;this._status.className='notice warn';
        this._status.textContent=this._t('Não foi possível confirmar a operação. Confira a fechadura antes de tentar novamente.');
      } else if (this._waiting()) {
        this._status.className='notice';this._status.textContent=progress;
      } else if (this._noticeOverride) {
        this._status.textContent=this._noticeOverride.message;
        this._status.className='notice'+(this._noticeOverride.isError?' warn':'');
      } else if (pending.length) {
        const pendingStale=pending.some(op => {
          const t=Date.parse(op.created_at || '');
          return Number.isFinite(t) && Date.now()-t > 120_000;
        });
        this._status.className='notice warn';
        this._status.textContent=pendingStale
          ? this._t('Não foi possível confirmar a operação. Confira a fechadura antes de repetir.')
          : this._t('Aguarde a conclusão da operação…');
      } else if (!this._operationId) {
        this._status.textContent=this._config.compact?'': this._t('Nenhuma operação iniciada nesta sessão. As senhas confirmadas aparecem abaixo.');
      } else {
        this._status.className='notice warn';
        this._status.textContent=this._t('Não foi possível confirmar a operação. Confira a fechadura antes de tentar novamente.');
      }
      busy=this._working||this._waiting()||pending.length!==0;for(const input of [this._pinInput,this._schedLabel,this._onceLabel,this._start,this._end,this._from,this._to,this._recurInput,...this._dayInputs])if(input)input.disabled=busy;for(const button of this._routinePane?.querySelectorAll('.day-presets button')||[])button.disabled=busy;if(this._cancelEdit)this._cancelEdit.disabled=busy;if(this._add)this._add.disabled=busy||!valid;this._onceButton.disabled=!valid||busy||!zoneReady;this._schedButton.disabled=!valid||busy||!zoneReady||!formZoneMatches;if(this._onceTab)this._onceTab.disabled=!valid||busy||!zoneReady;if(this._schedTab)this._schedTab.disabled=!valid||busy||!zoneReady;
      if(this._generated)this._generated.hidden=!!(this._config.compact&&(!operationFinished||this._waiting()));
      if(this._generatedName){const row=this._generatedRecord();this._generatedName.disabled=busy||!row;this._generatedNameButton.disabled=busy||!row||!this._generatedName.value.trim()||this._generatedName.value.trim()===(row?.label||'');}
      if(this._back)this._back.disabled=this._working||this._waiting();
      this._records.replaceChildren();this._archive.replaceChildren();this._reviewRecords.replaceChildren();
      const uncertain=a.temporary_inconclusive_operations||[];
      const renderedReviewRecords=new Set();
      const reviewDescription=op=>op.action==='temporary_create'?(op.requested_validity_ended?this._t('Validade encerrada · Cadastro não confirmado'):this._t('Cadastro não confirmado')):op.action==='temporary_delete'?this._t('Revogação não confirmada'):this._t('Edição não confirmada');
      const rows=(a.temporary_pins || []).filter(x=>x.generation===a.generation);
      let active=0, archived=0, archivedUncertain=0;
      const zone=this._zone();
      for(const row of rows){
        const status=this._rowStatus(row);
        const needsReview=!!row.operation_inconclusive;
        const isHistory=!needsReview&&(status.startsWith('Consumida') || ['Expirada','Revogada','Remoção verificada','Precisa de revisão'].includes(status));if(isHistory&&row.dashboard_history_cleared===true&&status!=='Precisa de revisão')continue;
        if(needsReview)renderedReviewRecords.add(row.record_id);else if(isHistory)archived++;else active++;
        const entry=node('div','entry');const detail=node('div');entry.append(detail);
        const mode=row.mode==='one_time'?this._t('🔑 Uso único'):this._t('📆 Programada');
        const reviewStatuses=needsReview?[...new Set(uncertain.filter(op=>op.record_id===row.record_id).map(reviewDescription))]:[];
        detail.append(node('div',null,`${mode} · ${row.label||`Ref #${row.reference_id}`} · ${reviewStatuses.join(' / ')||this._t(status)}`));
        const routine=routineSummary(row,this._hass);
        const validity=`${fmt(row.start_epoch,row.time_zone||zone,this._hass)} ${english(this._hass)?"to":"até"} ${fmt(row.end_epoch,row.time_zone||zone,this._hass)}`;
        detail.append(node('div','meta',validity+(row.mode==='one_time'?this._t(' · uma utilização'):'')));
        if(routine){
          detail.append(node('div','meta',`${english(this._hass)?"Hours":"Horário"}: ${routine.hours}`));
          detail.append(node('div','meta',`${english(this._hass)?"Days":"Dias"}: ${routine.days}`));
        }
        if(row.mode==='scheduled'&&row.time_zone&&row.time_zone!==zone){
          detail.append(node('div','meta',`${english(this._hass)?"Password time zone":"Fuso do cadastro"}: ${row.time_zone}`));
        }
        const controls=node('div','controls');entry.append(controls);
        const rename=node('button',null,this._t('Nomear'));rename.type='button';
        rename.disabled=busy||!this._allowed;
        rename.addEventListener('click',()=>this._rename(row));controls.append(rename);
        if(!isHistory && !row.operation_inconclusive && row.mode==='scheduled' && row.state==='confirmed') {
          const edit=node('button',null,this._t('Editar'));edit.type='button';edit.disabled=busy || !valid || !zoneReady || !!(row.time_zone&&row.time_zone!==zone);
          edit.addEventListener('click',()=>this._openEdit(row));controls.append(edit);
        }
        if(!isHistory && !row.operation_inconclusive){
          const button=node('button',null,this._t('Revogar'));button.type='button';button.disabled=busy || !valid;
          button.addEventListener('click',()=>this._revoke(row));controls.append(button);
          if(row.mode==='one_time'&&row.state==='confirmed'&&this._hass.user?.is_admin){
            const used=node('button',null,this._t('Confirmar uso'));used.type='button';used.disabled=busy||!this._allowed||this._readingProjection;
            used.onclick=()=>this._reviewConsumed(row);controls.append(used);
          }
        }
        if(needsReview&&this._hass.user?.is_admin){
          const ops=uncertain.filter(op=>op.record_id===row.record_id);
          if(ops.length===1){
            const op=ops[0];
            if(op.retry_allowed===true){
              const retry=node('button',null,this._t('Tentar revogar novamente'));retry.type='button';
              retry.disabled=busy||!valid||!this._allowed||this._readingProjection;
              retry.onclick=()=>this._retryRevoke(op);controls.append(retry);
            }
            controls.append(this._reviewButton(op,busy));
          }
        }
        (needsReview?this._reviewRecords:isHistory?this._archive:this._records).append(entry);
      }
      if(!active)this._records.append(node('div','sub',this._t('Nenhuma senha temporária ativa ou aguardando início.')));
      for(const op of uncertain){
        if(op.record_id&&renderedReviewRecords.has(op.record_id))continue;
        const entry=node('div','entry'),detail=node('div');entry.append(detail);
        const mode=op.mode==='one_time'?this._t('Uso único'):op.mode==='scheduled'?this._t('Programada'):'';
        detail.append(node('div',null,[mode,op.label||`Ref #${op.reference_id}`,reviewDescription(op)].filter(Boolean).join(' · ')));
        if(Number.isInteger(op.end_epoch))detail.append(node('div','meta',this._t('Validade solicitada até ')+fmt(op.end_epoch,op.time_zone||zone,this._hass)));
        const expired=op.action==='temporary_create'&&op.requested_validity_ended===true;
        if(expired)detail.append(node('div','meta',this._t('Não foi possível confirmar se a senha foi cadastrada ou removida. Uma vaga continua reservada.')));
        if(this._hass.user?.is_admin){const controls=node('div','controls');controls.append(this._reviewButton(op,busy));entry.append(controls);}
        if(expired){this._archive.append(entry);archivedUncertain++;}else this._reviewRecords.append(entry);
      }
      const hasReviews=this._reviewRecords.childElementCount>0;
      const reviewNotice=reviewing&&this._noticeOverride?.scope==='review'?this._noticeOverride:null;
      const archiveNotice=reviewing&&this._noticeOverride?.scope==='archiveReview'?this._noticeOverride:null;
      this._reviewStatus.textContent=reviewing&&this._reviewScope!=='archiveReview'?(this._working?this._t('Salvando revisão…'):reviewNotice?.message||''):'';
      this._archiveReviewStatus.textContent=reviewing&&this._reviewScope==='archiveReview'?(this._working?this._t('Salvando revisão…'):archiveNotice?.message||''):'';
      this._archiveReviewStatus.className='notice'+(archiveNotice&&!this._working?(archiveNotice.isError?' warn':' ok'):'');
      this._reviewStatus.className='notice'+(reviewNotice&&!this._working?(reviewNotice.isError?' warn':' ok'):'');
      this._reviewWarning.hidden=!hasReviews;
      this._reviewSection.hidden=!hasReviews&&!this._reviewStatus.textContent;
      if(!archived&&!archivedUncertain)this._archive.append(node('div','sub',this._t('Nenhuma senha no histórico.')));if(archived&&this._hass.user?.is_admin){const clear=node('button',null,this._t('Limpar histórico'));clear.type='button';clear.disabled=busy||!this._allowed||this._readingProjection;clear.onclick=()=>this._clearHistory();this._archive.append(clear);}

    }
    _reviewButton(op,busy){
      const button=node('button',null,this._t(op.action==='temporary_delete'?'Confirmar ausência':'Revisar'));button.type='button';
      button.disabled=busy||!this._allowed||this._readingProjection||!op.operation_id;
      button.onclick=()=>this._reviewAbsent(op);return button;
    }
    async _retryRevoke(op){
      const available=()=>this.isConnected&&this._hass.user?.is_admin&&this._allowed&&this._projection&&!this._readingProjection&&!this._working&&!this._waiting()&&!this._pending().length&&this._ready()&&this._snapshot().temporary_inconclusive_operations?.some(x=>x.operation_id===op.operation_id&&x.action==='temporary_delete'&&x.retry_allowed===true);
      if(!available())return;
      const message=this._t('Se você verificou que a senha ainda funciona, envie uma nova solicitação de revogação. Aguarde a confirmação da fechadura sem interagir com ela. A tentativa anterior continuará no histórico.');
      if(!await window.IntelbrasMFRPageUI.confirm(this,message,{title:this._t('Tentar revogar novamente?'),confirmText:this._t('Revogar'),destructive:true})||!available())return;
      this._noticeOverride=null;this._operationId=null;this._referenceId=null;this._confirmedOperation=null;this._lastAction='delete';this._working=true;this._awaitUntil=Date.now()+120000;this._refresh();
      try{
        const result=await this._send('temporary_retry_delete',{operation_id:op.operation_id,confirmation:'REPETIR REVOGACAO'});
        this._operationId=result?.operation_id;this._referenceId=op.reference_id;
        this._msg(this._t('Aguarde, revogando a senha…'));
      }catch(_){this._awaitUntil=0;this._msg(this._t('Não foi possível concluir. Confira a fechadura antes de tentar novamente.'),true);}
      finally{this._working=false;await this._readProjection();this._refresh();}
    }
    async _reviewAbsent(op){
      const available=()=>this.isConnected&&this._hass.user?.is_admin&&this._allowed&&this._projection&&!this._readingProjection&&!this._working&&!this._waiting()&&!this._pending().length&&this._snapshot().temporary_inconclusive_operations?.some(x=>x.operation_id===op.operation_id);
      if(!available())return;
      const message=this._t('Confirme apenas se você verificou que esta senha não está mais cadastrada na fechadura. Esta opção atualiza a lista de senhas, mas não remove a senha da fechadura. Uma tentativa de acesso recusada ou o fim da validade não comprovam a remoção. Se não tiver certeza, cancele.');
      if(!await window.IntelbrasMFRPageUI.confirm(this,message,{title:this._t('Ausência da senha verificada?'),confirmText:this._t('Confirmar ausência'),destructive:true})||!available())return;
      this._noticeOverride=null;this._operationId=null;this._referenceId=null;this._confirmedOperation=null;this._lastAction='review';this._reviewScope=op.requested_validity_ended===true?'archiveReview':'review';this._working=true;this._refresh();
      try{
        const r=await this._send('temporary_review_absent',{operation_id:op.operation_id,confirmation:'AUSENCIA VERIFICADA'});
        if(r?.state!=='reviewed_absent'||r.transmitted!==false||r.operation_id!==op.operation_id)throw Error('not saved');
        this._noticeOverride={scope:this._reviewScope,message:this._t('Senha marcada como removida.'),isError:false};
      }catch(_){this._noticeOverride={scope:this._reviewScope,message:this._t('Não foi possível salvar a revisão. Atualize a lista e tente novamente.'),isError:true};}
      finally{this._working=false;this._lastAction=null;await this._readProjection();this._refresh();}
    }
    async _clearHistory(){if(this._working||this._waiting()||this._pending().length||!this._allowed||!this._projection||this._readingProjection)return;if(!await window.IntelbrasMFRPageUI.confirm(this,this._t('Limpar as senhas usadas, expiradas e revogadas do histórico?'),{title:this._t('Limpar histórico?'),confirmText:this._t('Limpar'),destructive:true}))return;if(!this.isConnected||this._working||this._waiting()||!this._allowed||!this._projection||this._readingProjection||this._pending().length)return;this._operationId=null;this._referenceId=null;this._lastAction='clear';this._working=true;this._refresh();try{const r=await this._send('dashboard_history_clear',{kind:'temporary'});if(r?.transmitted!==false)throw Error('failed');this._operationId=null;this._referenceId=null;this._lastAction=null;this._msg(this._t('Histórico limpo.'));}catch(_){this._msg(this._t('Não foi possível limpar o histórico.'),true);}finally{this._working=false;await this._readProjection();this._refresh();}}
    _rowStatus(row){
      if(row.operation_inconclusive)return 'Alteração não confirmada';
      if(row.state==='retired')return row.retirement_source==='administrator_verified_absent'?'Remoção verificada':'Revogada';
      if(row.state!=='confirmed')return 'Precisa de revisão';
      const now=Math.floor(Date.now()/1000);
      if(row.consumed_at)return 'Consumida';
      if(now>Number(row.end_epoch))return 'Expirada';
      if(now<Number(row.start_epoch))return 'Agendada';
      if(row.mode==='one_time')return 'Disponível';
      try {
        const tz=this._zone();
        if(!this._zoneReady()||(row.time_zone&&row.time_zone!==tz))return 'Confira os horários';
        const at=localDay(now,tz);
        if(at.day<0 || !(Number(row.days_mask)&(1<<at.day)))return 'Fora do horário';
        const start=Number(row.from_hh)*60+Number(row.from_mm);
        const end=Number(row.to_hh)*60+Number(row.to_mm);
        return at.minute>=start && at.minute<=end?'Disponível':'Fora do horário';
      } catch(_) {return 'Validade em andamento';}
    }
    _openEdit(row){
      if(this._working || this._waiting() || this._pending().length || !this._ready() ||
         row.mode!=='scheduled' || row.state!=='confirmed' || !this._zoneReady() || (row.time_zone&&row.time_zone!==this._zone()))return;
      this._returnAfterConfirmation=false;this._operationId=null;this._referenceId=null;this._lastAction=null;this._noticeOverride=null;
      this._editTarget=row;
      this._editTargetSnapshot={updated_at:row.updated_at||null};
      const zone=this._zone();
      this._formZone=zone;
      this._pinInput.value='';
      this._start.value=inputInZone(row.start_epoch,zone);
      this._end.value=inputInZone(row.end_epoch,zone);
      const recurring=hasRoutine(row);
      this._recurInput.checked=recurring;this._routinePane.hidden=!recurring;
      this._dayInputs.forEach((inp,i)=>{inp.checked=(Number(row.days_mask)&(1<<i))!==0;});this._updateDays();
      this._from.value=`${String(row.from_hh).padStart(2,'0')}:${String(row.from_mm).padStart(2,'0')}`;
      this._to.value=`${String(row.to_hh).padStart(2,'0')}:${String(row.to_mm).padStart(2,'0')}`;
      this._schedLabelBox.hidden=true;
      this._editHeader.hidden=false;
      this._editHeader.textContent=this._editTitle(row);
      this._bindText(this._schedButton,'Salvar edição na fechadura');
      this._cancelEdit.hidden=false;
      this._showTab('scheduled');
      if(typeof this._schedPane.scrollIntoView==='function')this._schedPane.scrollIntoView({behavior:'smooth',block:'start'});
    }
    _closeEdit(){
      this._editTarget=null;this._pinInput.value='';
      this._editHeader.hidden=true;this._schedLabelBox.hidden=false;
      this._bindText(this._schedButton,'Cadastrar senha programada');
      this._cancelEdit.hidden=true;
      this._resetScheduleFields();
    }
    _validateSchedule(edit=false){
      for(const [field,label] of [[this._start,'inicial'],[this._end,'final']]){
        if(field.validity?.badInput || (field.value && !field.validity?.valid && field.validity))return english(this._hass)?`Invalid ${label==='inicial'?'start':'end'} date or time. Check the entered values.`:`Data ou horário ${label} inválido. Confira os valores informados.`;
        if(!field.value)return english(this._hass)?`Enter a valid ${label==='inicial'?'start':'end'} date and time.`:`Informe uma data e um horário ${label} válidos.`;
      }
      const tz=this._zone();
      if(!this._zoneReady()||this._formZone!==tz)return this._t('Confira o fuso horário e as datas escolhidas.');
      const starts=zonedEpochMs(this._start.value,tz),ends=zonedEpochMs(this._end.value,tz),now=Date.now();
      if(!Number.isFinite(starts)||!Number.isFinite(ends))return this._t('Data ou horário inválido no fuso configurado. Confira os valores informados.');
      if(starts>=ends)return this._t('A data de fim deve ser posterior ao início.');
      if(ends<=now)return this._t('A validade final já terminou. Escolha uma data futura antes de salvar.');
      if(ends>now+31*86400000 || ends-starts>31*86400000)return this._t('O fim da validade deve estar dentro dos próximos 31 dias, e o período não pode ultrapassar 31 dias.');
      if(!edit && starts<now-5*60000)return this._t('O início precisa ser atual ou futuro (tolerância de 5 minutos).');
      if(edit && starts<now-5*60000 && starts!==Number(this._editTarget?.start_epoch)*1000) {
        // Datetime-local inputs have minute precision. Original start can be within the same minute.
        if(Math.abs(starts-Number(this._editTarget?.start_epoch)*1000)>60000)
          return this._t('Início no passado: mantenha a data original da credencial ou escolha uma data atual/futura.');
      }
      return null;
    }
    async _sendEdit(){
      const row=this._editTarget;
      if(!row || this._working || this._waiting() || this._pending().length || !this._ready())return;
      const pin=this._pinInput.value;
      if(!/^[0-9]{6}$/.test(pin)){this._msg(this._t('Informe o PIN escolhido com 6 dígitos.'),true);return;}
      const formKey=JSON.stringify([this._formZone,this._start.value,this._end.value,this._from.value,this._to.value,this._recurInput.checked,this._dayInputs.map(x=>x.checked)]);const validation=this._validateSchedule(true);
      if(validation){this._msg(validation,true);return;}
      const recurring=this._recurInput.checked;
      const mask=recurring?this._dayInputs.reduce((sum,inp)=>sum+(inp.checked?Number(inp.dataset.bit):0),0):127;
      if(recurring && [this._from,this._to].some(field=>!field.value||field.validity?.badInput||field.validity?.valid===false)){this._msg(this._t('Informe horários diários válidos.'),true);return;}
      const [fh,fm]=(recurring?this._from.value:'00:00').split(':').map(Number);
      const [th,tm]=(recurring?this._to.value:'23:59').split(':').map(Number);
      if(!mask||[fh,fm,th,tm].some(v=>!Number.isInteger(v))||fh*60+fm>=th*60+tm){this._msg(this._t('Selecione dias e uma janela diária válida.'),true);return;}
      if(!await window.IntelbrasMFRPageUI.confirm(this,this._t('Salvar a nova senha e os horários escolhidos?'),{title:this._t('Salvar alterações?'),confirmText:this._t('Salvar')}))return;
      if(!this.isConnected||this._working||this._waiting()||this._editTarget?.record_id!==row.record_id||formKey!==JSON.stringify([this._formZone,this._start.value,this._end.value,this._from.value,this._to.value,this._recurInput.checked,this._dayInputs.map(x=>x.checked)])||this._pending().length||!this._ready()||!this._zoneReady()||this._pinInput.value!==pin)return;
      this._operationId=null;this._referenceId=null;this._lastAction='edit';this._working=true;this._awaitUntil=Date.now()+120000;this._noticeOverride=null;
      this._pinInput.value='';this._refresh();
      try{
        const result=await this._send('temporary_edit_v509',{
          record_id:row.record_id,pin,expected_time_zone:this._formZone,start_at:this._start.value.replace('T',' '),end_at:this._end.value.replace('T',' '),
          days_mask:mask,from_hh:fh,from_mm:fm,to_hh:th,to_mm:tm,confirmation:'EDITAR TEMPORARIA'
        });
        this._operationId=result?.operation_id;this._referenceId=row.reference_id;this._lastAction='edit';this._returnAfterConfirmation=true;
        this._closeEdit();this._msg(this._t('Aguarde, atualizando a senha…'));
      }catch(error){
        this._awaitUntil=0;this._msg(this._t('Não foi possível concluir. Confira a fechadura antes de tentar novamente.'),true);
      }
      finally{this._working=false;this._readProjection();this._refresh();}
    }
    async _rename(row){
      if(this._working||this._waiting()||this._pending().length||this._readingProjection||!this._allowed||!this._projection)return;
      const label=await window.IntelbrasMFRPageUI.prompt(this,this._t('Nome da senha'),row.label||'');
      if(label===null||!this.isConnected||this._working||this._waiting()||this._pending().length||this._readingProjection||!this._allowed||!this._projection)return;
      this._lastAction='rename';this._operationId=null;this._referenceId=null;this._working=true;this._refresh();
      try {
        await this._send('temporary_label_set_v508',{record_id:row.record_id,label});
        this._operationId=null;this._referenceId=null;this._lastAction=null;this._msg(this._t('Nome atualizado.'));
      } catch(error) {this._msg(this._t('Não foi possível salvar o nome.'),true);}
      finally{this._working=false;this._readProjection();this._refresh();}
    }
    async _send(service,data){
      const response=await this._hass.callWS({type:'call_service',domain:DOMAIN,service,service_data:data,return_response:true});
      return response?.response ?? response?.service_response ?? response;
    }
    _msg(message,isError=false){
      this._noticeOverride={message,isError};
      this._status.textContent=message;
      this._status.className='notice'+(isError?' warn':'');
    }
    _hidePin(){
      this._pinVisibilityGeneration++;
      clearTimeout(this._managedHideTimer);this._managedHideTimer=null;this._managedRevealed=null;
      this._generatedPin=null;this._generatedName=null;this._generatedNameButton=null;this._generatedNameStatus=null;
      if(this._generated)this._generated.replaceChildren();
    }
    _generatedRecord(){
      if(!this._generatedPin||this._pageMode!=='once'||!this._operationId||this._confirmedOperation!==this._operationId||!this._allowed||!this._projection||this._readingProjection)return null;
      const a=this._snapshot(),rows=(a.temporary_pins||[]).filter(r=>r.reference_id===this._referenceId&&r.generation===a.generation&&r.state==='confirmed'&&r.mode==='one_time'&&/^[a-f0-9]{32}$/.test(r.record_id||''));
      const op=this._recentOperations().find(o=>o.operation_id===this._operationId);
      return rows.length===1&&op?.record_id===rows[0].record_id?rows[0]:null;
    }
    async _saveGeneratedName(){
      const row=this._generatedRecord(),input=this._generatedName,label=input?.value.trim(),button=this._generatedNameButton,status=this._generatedNameStatus;
      if(!row||!label||label===(row.label||'')||this._working||this._waiting()||this._pending().length)return;
      if(/(?<!\d)\d{6}(?!\d)/.test(label)){status.textContent=this._t('Escolha um nome que não contenha uma senha de seis dígitos.');return;}
      const visibility=this._pinVisibilityGeneration;this._working=true;input.disabled=button.disabled=true;status.textContent=this._t('Salvando nome…');this._refresh();
      try{const r=await this._send('temporary_label_set_v508',{record_id:row.record_id,label});if(r?.local_only!==true||r.record_id!==row.record_id||r.label!==label)throw Error('not saved');if(this.isConnected&&visibility===this._pinVisibilityGeneration)status.textContent=this._t('Nome salvo.');}
      catch(_){if(this.isConnected&&visibility===this._pinVisibilityGeneration)status.textContent=this._t('Não foi possível salvar o nome.');}
      finally{this._working=false;await this._readProjection();this._refresh();}
    }
    async _oneTime(fromChoice=false){
      if(this._working || this._waiting() || !this._ready() || this._pending().length || !this._zoneReady())return;
      const expected_time_zone=this._zone();
      if(!await window.IntelbrasMFRPageUI.confirm(this,this._t('Gerar uma senha válida para um único acesso?'),{title:this._t('Gerar senha de uso único?'),confirmText:this._t('Gerar')}))return;if(!this.isConnected||this._working||this._waiting()||!this._ready()||this._pending().length||!this._zoneReady())return;if(fromChoice){this._onceLabel.value='';this._showTab('once');}
      this._noticeOverride=null;this._operationId=null;this._referenceId=null;this._lastAction=null;this._hidePin();this._working=true;this._awaitUntil=Date.now()+120000;this._onceButton.hidden=!!this._config.compact;this._refresh();
      const visibilityGeneration=this._pinVisibilityGeneration;
      try{
        const r=await this._send('temporary_one_time_v491',{confirmation:'GERAR SENHA',expected_time_zone,label:this._onceLabel.value.trim()});
        if(!r || !/^[0-9]{6}$/.test(r.generated_pin_once||''))throw Error('O servidor não retornou a senha. NÃO repita; verifique o registro local.');
        this._operationId=r.operation_id;this._referenceId=r.reference_id;this._lastAction='create';
        if(visibilityGeneration!==this._pinVisibilityGeneration){
          this._msg(this._t('A senha não está mais visível. Confira a listagem antes de gerar outra.'),true);
          return;
        }
        this._generatedPin=r.generated_pin_once;
        this._generated.replaceChildren();
        this._generated.append(node('div','sub',this._t('Anote ou copie a senha. Ela só será exibida nesta tela.')));this._onceButton.hidden=true;
        const secret=node('div','secret',this._generatedPin);this._generated.append(secret);
        const dismiss=node('button',null,this._t('Ocultar PIN'));dismiss.type='button';let visible=true;
        dismiss.addEventListener('click',()=>{visible=!visible;secret.textContent=visible?(this._generatedPin||''):'••••••';dismiss.textContent=visible?this._t('Ocultar PIN'):this._t('Exibir PIN');});this._generated.append(dismiss);
        if(this._config.compact){const field=node('div','field'),label=node('label',null,this._t('Nome opcional')),input=node('input'),save=node('button',null,this._t('Salvar nome')),status=node('div','sub');input.type='text';input.maxLength=64;input.placeholder=this._t('Ex.: Entregador');input.autocomplete='off';label.append(input);save.type='button';save.disabled=input.disabled=true;status.setAttribute('role','status');input.addEventListener('input',()=>{status.textContent='';this._refresh();});save.onclick=()=>this._saveGeneratedName();field.append(label,save,status);this._generated.append(field);this._generatedName=input;this._generatedNameButton=save;this._generatedNameStatus=status;}
        this._generated.hidden=!!(this._config.compact&&this._waiting());
      }catch(error){this._awaitUntil=0;const limit='Limite de 10 senhas temporárias atingido. Revogue uma senha ou aguarde sua validade terminar.';this._msg(String(error?.message||error).includes(limit)?this._t(limit):this._t('Não foi possível concluir. Confira a fechadura antes de tentar novamente.'),true);}
      finally{this._working=false;this._readProjection();this._refresh();}
    }
    async _scheduled(){
      if(this._editTarget)return this._sendEdit();
      if(this._working || this._waiting() || !this._ready() || this._pending().length)return;
      const pin=this._pinInput.value;
      if(!/^[0-9]{6}$/.test(pin)){this._msg(this._t('Informe PIN com exatamente 6 dígitos.'),true);return;}
      const validation=this._validateSchedule(false);
      if(validation){this._msg(validation,true);return;}
      const recurring=this._recurInput.checked;
      if(recurring && [this._from,this._to].some(field=>!field.value||field.validity?.badInput||field.validity?.valid===false)){this._msg(this._t('Informe horários diários válidos.'),true);return;}
      const [from_hh,from_mm]=(recurring?this._from.value:'00:00').split(':').map(Number);
      const [to_hh,to_mm]=(recurring?this._to.value:'23:59').split(':').map(Number);
      const days_mask=recurring?this._dayInputs.reduce((sum,inp)=>sum+(inp.checked?Number(inp.dataset.bit):0),0):127;
      const sent_from_hh=recurring?from_hh:0,sent_from_mm=recurring?from_mm:0;
      const sent_to_hh=recurring?to_hh:23,sent_to_mm=recurring?to_mm:59;
      if(!days_mask){this._msg(this._t('Selecione pelo menos um dia da semana.'),true);return;}
      if(recurring && from_hh*60+from_mm>=to_hh*60+to_mm){this._msg(this._t('O horário final diário precisa ser depois do inicial.'),true);return;}
      const formKey=JSON.stringify([this._formZone,this._start.value,this._end.value,this._from.value,this._to.value,this._recurInput.checked,this._dayInputs.map(x=>x.checked),this._schedLabel.value]);
      if(!await window.IntelbrasMFRPageUI.confirm(this,this._t('Cadastrar esta senha com os dias e horários escolhidos?'),{title:this._t('Cadastrar senha?'),confirmText:this._t('Cadastrar')}))return;
      if(!this.isConnected||this._working||this._waiting()||formKey!==JSON.stringify([this._formZone,this._start.value,this._end.value,this._from.value,this._to.value,this._recurInput.checked,this._dayInputs.map(x=>x.checked),this._schedLabel.value])||this._pending().length||!this._ready()||!this._zoneReady()||this._pinInput.value!==pin)return;
      this._noticeOverride=null;this._operationId=null;this._referenceId=null;this._lastAction='scheduled_create';this._working=true;this._awaitUntil=Date.now()+120000;
      this._pinInput.value=''; // Do not retain PIN in the form after dispatch.
      this._refresh();
      try{
        const result=await this._send('temporary_create_v49',{
          pin,mode:'scheduled',expected_time_zone:this._formZone, start_at:this._start.value.replace('T',' '),end_at:this._end.value.replace('T',' '),
          days_mask,from_hh:sent_from_hh,from_mm:sent_from_mm,to_hh:sent_to_hh,to_mm:sent_to_mm,
          label:this._schedLabel.value.trim(),confirmation:'CRIAR TEMPORARIA'
        });
        this._operationId=result?.operation_id;this._referenceId=result?.reference_id;this._lastAction='scheduled_create';this._returnAfterConfirmation=true;
        this._msg(this._t('Aguarde, cadastrando a senha…'));
      }catch(error){this._awaitUntil=0;const limit='Limite de 10 senhas temporárias atingido. Revogue uma senha ou aguarde sua validade terminar.';this._msg(String(error?.message||error).includes(limit)?this._t(limit):this._t('Não foi possível concluir. Confira a fechadura antes de tentar novamente.'),true);}
      finally{this._working=false;this._readProjection();this._refresh();}
    }
    async _reviewConsumed(row){
      if(this._working||this._waiting()||this._pending().length||!this._allowed||!this._hass.user?.is_admin)return;
      if(!await window.IntelbrasMFRPageUI.confirm(this,this._t('Confirme somente se você verificou que esta senha já foi utilizada e não funciona mais. Esta revisão não revoga a senha na fechadura.'),{title:this._t('Confirmar uso da senha?'),confirmText:this._t('Confirmar uso')}))return;
      if(!this.isConnected||this._working||this._waiting()||this._pending().length||!this._allowed||!this._hass.user?.is_admin)return;
      this._operationId=null;this._referenceId=null;this._confirmedOperation=null;this._noticeOverride=null;this._lastAction='consume';this._working=true;this._refresh();
      try{const r=await this._send('temporary_review_consumed',{record_id:row.record_id,expected_updated_at:row.updated_at,confirmation:'CONSUMO VERIFICADO'});
        if(r?.consumed!==true||r.transmitted!==false||r.record_id!==row.record_id)throw Error('not saved');
        this._msg(this._t('Uso da senha registrado.'));
      }catch(_){this._msg(this._t('Não foi possível registrar o uso. Atualize a lista e tente novamente.'),true);}
      finally{this._working=false;this._lastAction=null;await this._readProjection();this._refresh();}
    }
    async _revoke(record){
      if(this._working || this._waiting() || !this._ready() || this._pending().length)return;
      if(!await window.IntelbrasMFRPageUI.confirm(this,this._t('Esta senha deixará de funcionar. Deseja revogá-la?'),{title:this._t('Revogar senha?'),confirmText:this._t('Revogar'),destructive:true}))return;
      if(!this.isConnected||this._working||this._waiting()||!this._ready()||this._pending().length||!this._snapshot().temporary_pins?.some(x=>x.record_id===record.record_id&&x.state==='confirmed'&&!x.consumed_at&&x.generation===record.generation))return;
      this._noticeOverride=null;this._operationId=null;this._referenceId=null;this._lastAction='delete';this._working=true;this._awaitUntil=Date.now()+120000;this._refresh();
      try{
        const result=await this._send('temporary_delete_v49',{record_id:record.record_id,confirmation:'REMOVER TEMPORARIA'});
        this._operationId=result?.operation_id;this._referenceId=record.reference_id;this._lastAction='delete';
        this._msg(this._t('Aguarde, revogando a senha…'));
      }catch(error){this._awaitUntil=0;this._msg(this._t('Não foi possível concluir. Confira a fechadura antes de tentar novamente.'),true);}
      finally{this._working=false;this._readProjection();this._refresh();}
    }
  }
  if(!customElements.get('intelbras-mfr-temporary-card'))customElements.define('intelbras-mfr-temporary-card',IntelbrasMFRTemporaryCard);
  window.customCards=window.customCards||[];
  window.customCards.push({type:'intelbras-mfr-temporary-card',name:'Intelbras MFR · Senhas temporárias',description:'Geração, programação e revogação de PINs temporários sem armazenar o código no HA.'});
})();

/* Credential detail page: native selection and correlated enrollment feedback. */
(() => {
  'use strict';
  const ROOT='/dashboard-intelbras-mfr';
  const PROJECTION_EVENT='intelbras_mfr_projection_changed';
  const DOMAIN='intelbras_mfr';
  // Event contains no names, IDs or draft values. Re-read through guarded service.
  const selectionWatch=(card,h,refresh,eventType='intelbras_mfr_selection_changed')=>{
    const connection=h?.connected&&h.user?.is_admin&&h.user.id?h.connection:null;
    const key=h?.user?.id;const events=Array.isArray(eventType)?eventType:[eventType];const eventKey=events.join(',');
    if(!card.isConnected)return;
    if(card._selectionConnection===connection&&card._selectionUser===key&&card._watchEvent===eventKey)return;
    selectionStop(card);card._selectionConnection=connection;card._selectionUser=key;card._watchEvent=eventKey;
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
  const selectionStop=card=>{card._selectionToken=(card._selectionToken||0)+1;card._selectionConnection=undefined;card._selectionUser=undefined;card._watchEvent=undefined;
    const unsub=card._selectionUnsub;card._selectionUnsub=null;if(unsub)Promise.resolve().then(()=>unsub()).catch(()=>{});};

  const feedbackRead=async h=>{
    const r=await h.callWS({type:'call_service',domain:DOMAIN,service:'enrollment_feedback_snapshot',service_data:{},return_response:true});
    const d=r?.response??r?.service_response??r;
    if(d?.transmitted!==false||d.available!==true||!['active','idle'].includes(d.profile)||!['active','idle'].includes(d.credential)||!Number.isInteger(d.last_credential_id)||d.last_credential_id<0||d.last_credential_id>65535)throw Error('Feedback indisponível');
    return d;
  };
  const validRecord=r=>typeof r==='string' && /^[a-f0-9]{32}$/.test(r);
  function go(path){
    window.history.pushState({from:window.location.pathname+window.location.search},'',ROOT+path);
    window.dispatchEvent(new CustomEvent('location-changed',{detail:{replace:false}}));
  }
  const credentialTEN={"Digital":"Fingerprint","PIN pessoal":"Personal PIN","Selecione uma pessoa com credenciais confirmadas.":"Select a person with confirmed credentials."," · 🚨 Emergência":" · 🚨 Emergency","Cadastro concluído":"Enrollment complete","Abrir detalhes da nova credencial ›":"Open new credential details ›","Credencial indisponível":"Credential unavailable","Volte a Pessoas e abra o acesso novamente.":"Return to People and open the credential again.","Credencial de emergência":"Emergency credential","Gerar um aviso especial quando este acesso for utilizado.":"Send a special alert when this credential is used.","Configuração local do Home Assistant. Não altera a fechadura.":"Home Assistant setting. Does not change the lock.","Salvando…":"Saving…","Voltar para Pessoas":"Back to people","Não foi possível salvar. Confira a conexão e tente novamente.":"Could not save. Check the connection and try again."};
  const credentialT=(h,m)=>/^pt(?:[-_]|$)/i.test(h?.locale?.language||h?.language||"pt-BR")?m:credentialTEN[m]||m;
  class MFRCredentialCard extends HTMLElement {
    _t(message){return credentialT(this._h,message);}
    constructor(){super();this.attachShadow({mode:'open'});this._busy=false;this._message='';}
    setConfig(c){if(!['list','detail','enrolled'].includes(c.mode))throw new Error('Modo inválido');this._mode=c.mode;this._managed=c.model_id==='LC0001';if(this.isConnected)this._watch();this._render();}
    set hass(h){this._h=h;this._watch();this._render();}
    connectedCallback(){this._watch();}
    disconnectedCallback(){selectionStop(this);this._selectionSeq=(this._selectionSeq||0)+1;this._selectedUser=null;this._feedback=null;this._projection=null;this._entryCaptured=false;this._entryReference=null;}
    _watch(){if(!this._mode)return;const events=[PROJECTION_EVENT];if(this._mode==='list')events.push('intelbras_mfr_selection_changed');if(this._mode==='enrolled')events.push('intelbras_mfr_feedback_changed');
      selectionWatch(this,this._h,ok=>this._load(ok),events);}
    async _load(read=true){const seq=this._selectionSeq=(this._selectionSeq||0)+1,h=this._h,mode=this._mode;
      this._projection=null;this._selectedUser=null;this._feedback=null;if(!read||!h?.connected||!h.user?.is_admin||!h.user.id){this._reading=false;this.inert=false;this._render();return;}this._reading=true;this.inert=true;
      const call=async service=>{const r=await h.callWS({type:'call_service',domain:DOMAIN,service,service_data:service==='registry_projection_snapshot'&&mode==='detail'?{include_local:true}:{},return_response:true});return r?.response??r?.service_response??r;};
      try{const [d,extra]=await Promise.all([call('registry_projection_snapshot'),mode==='list'?call('selection_form_snapshot'):mode==='enrolled'?feedbackRead(h):Promise.resolve(null)]);
        if(seq!==this._selectionSeq||!this.isConnected||!this._h?.connected||!this._h.user?.is_admin||this._mode!==mode)return;
        if(d?.available===true&&d.state==='native'&&d.transmitted===false)this._projection=d.values;
        if(mode==='list'&&extra?.available===true&&extra.transmitted===false&&typeof extra.user==='string')this._selectedUser=extra.user;
        if(mode==='enrolled'){this._feedback=extra;const target=new URLSearchParams(location.search).get('user'),ref=this._projection?.enrollment_references?.credential;
          if(target&&this._projection?.registry_storage?.status==='verified'&&!this._entryCaptured){this._entryCaptured=true;this._entryReference=this._projection.enrollment_credential_pending==='on'?null:ref?.operation_id||null;}}
      }catch(e){}finally{if(seq===this._selectionSeq&&this.isConnected){this._reading=false;this.inert=false;this._render();this._initialReady=true;}}}
    getCardSize(){return this._mode==='detail'?4:2;}
    _registry(){
      const a=this._h?.connected&&this._h.user?.is_admin?this._projection:null;
      if(!a || a.registry_storage?.status!=='verified' || !Number.isInteger(a.generation) || a.generation<0 || a.display_truncated!==false || !Array.isArray(a.users) || (this._managed?a.model_id!=='LC0001':a.model_id==='LC0001'))return null;
      return a;
    }
    _rows(){
      const a=this._registry();if(!a)return [];
      return a.users.filter(u=>u && u.status==='confirmed' && u.generation===a.generation && Number.isInteger(u.id) && u.id>0 && typeof u.name==='string' && Array.isArray(u.credentials))
        .flatMap(u=>u.credentials.filter(c=>c && c.status==='confirmed' && c.generation===a.generation && (['bio','pin'].includes(c.kind)||(this._managed&&c.kind==='rfid')) && Number.isInteger(c.id) && c.id>0 && validRecord(c.record_id)).map(c=>({u,c})));
    }
    _find(id){if(!validRecord(id))return null;const matches=this._rows().filter(x=>x.c.record_id===id);return matches.length===1?matches[0]:null;}
    _selectedRows(){
      const selected=this._h?.connected&&this._h.user?.is_admin?this._selectedUser:null;
      const a=this._registry();if(!a || typeof selected!=='string')return [];
      const owners=a.users.filter(u=>u && u.status!=='retired' && `#${u.id} · ${u.name}`===selected);
      if(owners.length!==1)return [];
      return this._rows().filter(r=>r.u===owners[0] && this._find(r.c.record_id)!==null);
    }
    _recent(){
      const a=this._registry();
      if(!a || a.enrollment_references_ready!==true || a.enrollment_interlocks_ready!==true || a.enrollment_credential_pending!=='off' || a.enrollment_review_required!=='off' || a.enrollment_outcome!=='success')return null;
      const feedback=this._h?.connected&&this._h.user?.is_admin?this._feedback:null;
      const ref=a.enrollment_references?.credential;const kind=a.enrollment_metadata?.credential?.method;const target=new URLSearchParams(location.search).get('user');if(target&&(ref?.operation_id===this._entryReference||String(ref?.user_id)!==target))return null;
      const cid=feedback?.last_credential_id;
      if(feedback?.credential!=='active' || !Number.isInteger(cid) || cid<1 || !validRecord(ref?.operation_id) || !Number.isInteger(ref.user_id) || ref.user_id<1 || !['bio','pin'].includes(kind) || !Array.isArray(a.recent_confirmed_enrollments))return null;
      const matches=a.recent_confirmed_enrollments.filter(o=>o && o.operation_id===ref.operation_id && o.generation===a.generation && validRecord(o.record_id));
      if(matches.length!==1)return null;
      const row=this._find(matches[0].record_id);
      return row && row.u.id===ref.user_id && row.c.kind===kind && row.c.id===cid ? row : null;
    }
    _kind(c){return c.kind==='rfid'?(/^pt(?:[-_]|$)/i.test(this._h?.locale?.language||this._h?.language||'pt-BR')?'Tag RFID':'RFID tag'):c.kind==='bio'?this._t('Digital'):this._t('PIN pessoal');}
    _title(c){return c.label || this._kind(c);}
    _el(tag,txt,cls){const el=document.createElement(tag);if(txt!==undefined)el.textContent=txt;if(cls)el.className=cls;return el;}
    _button(label,fn,cls='row'){const b=this._el('button',label,cls);b.type='button';b.addEventListener('click',fn);return b;}
    _open(r){go('/credencial?record='+encodeURIComponent(r.c.record_id));}
    _render(){
      if(!this._mode||!this._h||this._reading)return;
      const detailId=this._mode==='detail'?new URLSearchParams(window.location.search).get('record'):null;
      const recent=this._mode==='enrolled'?this._recent():null;
      if(this._mode==='enrolled'&&!recent){this.hidden=true;this.shadowRoot.replaceChildren();return;}
      this.hidden=false;
      const style=this._el('style',`:host{display:block}:host([hidden]){display:none}ha-card{padding:16px;color:var(--primary-text-color)}h2{font-size:20px;margin:0 0 12px}p{line-height:1.45;margin:8px 0;color:var(--secondary-text-color)}button{font:inherit;color:var(--primary-text-color);background:transparent;border:1px solid var(--divider-color);border-radius:12px;padding:12px;cursor:pointer;text-align:left;width:100%}button:focus-visible,input:focus-visible{outline:2px solid var(--primary-color)}button:disabled{opacity:.55;cursor:default}.row{display:flex;align-items:center;justify-content:space-between;margin:8px 0;gap:12px}.label{display:block;font-weight:600}.sub{display:block;font-size:13px;color:var(--secondary-text-color);margin-top:4px}.switchrow{display:flex;align-items:center;justify-content:space-between;gap:20px;padding:16px 0;border-block:1px solid var(--divider-color)}input[type=checkbox]{appearance:none;width:44px;height:26px;border-radius:20px;background:var(--disabled-text-color,#777);position:relative;flex:none;cursor:pointer}input[type=checkbox]:checked{background:var(--primary-color,#039be5)}input[type=checkbox]::after{content:'';width:20px;height:20px;background:white;position:absolute;top:3px;left:3px;border-radius:50%}input[type=checkbox]:checked::after{left:21px}input:disabled{opacity:.5;cursor:default}.back{margin-top:16px;text-align:center}.status{font-size:14px}`);
      const card=this._el('ha-card');
      if(this._mode==='list'){
        const rows=this._selectedRows();
        if(!rows.length)card.append(this._el('p',this._t('Selecione uma pessoa com credenciais confirmadas.')));
        for(const r of rows){
          const b=this._button('',()=>this._open(r));const body=this._el('span');
          body.append(this._el('span',this._title(r.c),'label'),this._el('span',(r.c.kind==='bio'?this._t('Digital'):this._t('PIN pessoal'))+(r.c.emergency?this._t(' · 🚨 Emergência'):''),'sub'));
          b.append(body,this._el('span','›'));card.append(b);
        }
      }else if(this._mode==='enrolled'){
        card.append(this._el('h2',this._t('Cadastro concluído')),this._el('p',recent.u.name+' · '+this._title(recent.c)),this._button(this._t('Abrir detalhes da nova credencial ›'),()=>this._open(recent)));
      }else{
        const r=this._find(detailId);
        if(!r){card.append(this._el('h2',this._t('Credencial indisponível')),this._el('p',this._t('Volte a Pessoas e abra o acesso novamente.')));}
        else{
          card.append(this._el('h2',this._title(r.c)),this._el('p',r.u.name+' · '+this._kind(r.c)));
          {
          const label=this._el('label',undefined,'switchrow');const desc=this._el('span');desc.append(this._el('span',this._t('Credencial de emergência'),'label'),this._el('span',this._t('Gerar um aviso especial quando este acesso for utilizado.'),'sub'));
          const input=this._el('input');input.type='checkbox';input.setAttribute('role','switch');input.setAttribute('aria-label',this._t('Credencial de emergência'));input.checked=r.c.emergency===true;input.disabled=this._busy||this._h.user?.is_admin!==true||(r.c.imported&&r.c.available===false);
          input.addEventListener('change',()=>{const wanted=input.checked;input.checked=r.c.emergency===true;this._set(r.c.record_id,wanted);});
          label.append(desc,input);card.append(label,this._el('p',this._t('Configuração local do Home Assistant. Não altera a fechadura.')));
          if(this._busy)card.append(this._el('p',this._t('Salvando…'),'status'));
          if(this._message)card.append(this._el('p',this._message,'status'));
          }
        }
        if(!r)card.append(this._button(this._t('Voltar para Pessoas'),()=>go('/pessoas'),'back'));
      }
      this.shadowRoot.replaceChildren(style,card);
    }
    async _set(id,enabled){
      const target=this._find(id);
      if(this._busy||this._h?.user?.is_admin!==true||!target||typeof enabled!=='boolean')return;
      this._busy=true;this._message='';this._render();
      try{
        if(target.c.imported){
          const raw=await this._h.callWS({type:'call_service',domain:DOMAIN,service:'access_assignment_edit',
            service_data:{assignment_id:id,action:'emergency',expected_enabled:target.c.emergency===true,enabled},return_response:true});
          const r=raw?.response??raw?.service_response??raw;
          if(r?.transmitted!==false||r.record_id!==id||r.emergency!==enabled)throw Error('not saved');
        }else if(this._managed){
          const {u,c}=target;
          const raw=await this._h.callWS({type:'call_service',domain:'intelbras_mfr',service:'managed_credential_emergency_set',
            service_data:{record_id:id,profile_id:u.profile_id,generation:u.generation,kind:c.kind,slot:c.id,
              expected_label:c.label,expected_enabled:c.emergency===true,enabled},return_response:true});
          const r=raw?.response??raw?.service_response??raw;
          if(r?.transmitted!==false||r.record_id!==id||r.emergency!==enabled)throw Error('not saved');
        }else await this._h.callService('intelbras_mfr','credential_emergency_set_v5021',{record_id:id,enabled});
      }
      catch(e){this._message=this._t('Não foi possível salvar. Confira a conexão e tente novamente.')}
      finally{this._busy=false;this._load();}
    }
  }
  if(!customElements.get('intelbras-mfr-credential-card'))customElements.define('intelbras-mfr-credential-card',MFRCredentialCard);
})();
