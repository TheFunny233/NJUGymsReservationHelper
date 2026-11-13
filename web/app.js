const $=s=>document.querySelector(s);
const state={loggedIn:false,tree:null,campus:null,day:null,selection:null,quote:null};
const esc=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function api(path,data){const r=await fetch('/api/'+path,{method:data===undefined?'GET':'POST',headers:data===undefined?{}:{'Content-Type':'application/json'},body:data===undefined?undefined:JSON.stringify(data)});const result=await r.json();if(!r.ok)throw Object.assign(Error(result.error||'操作失败'),result);return result;}
let toastTimer;function toast(message){$('#toast').textContent=message;$('#toast').hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('#toast').hidden=true,6500);}
async function busy(button,fn){const text=button.innerHTML;button.disabled=true;button.textContent='处理中…';try{await fn();}catch(e){toast(e.message);}finally{button.innerHTML=text;button.disabled=false;}}
function account(username){state.loggedIn=!!username;$('#account').textContent=username?username:'登录账号';}
$('#today').textContent=new Intl.DateTimeFormat('zh-CN',{month:'long',day:'numeric',weekday:'long',timeZone:'Asia/Shanghai'}).format(new Date());
function schoolDate(){const parts=new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit'}).formatToParts(new Date());const part=k=>parts.find(p=>p.type===k).value;return `${part('year')}-${part('month')}-${part('day')}`;}
const today=schoolDate();$('#date').value=today;$('#taskDate').value=shiftDate(today,1);$('#taskDate').min=today;$('#runAt').value=$('#taskDate').value+'T08:00:00';
let dayQueryId=0;
$('#theme').onclick=()=>{const next=document.documentElement.dataset.theme==='dark'?'light':'dark';document.documentElement.dataset.theme=next;localStorage.setItem('gym-theme',next);};document.documentElement.dataset.theme=localStorage.getItem('gym-theme')||(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');
document.querySelectorAll('[data-login]').forEach(b=>b.onclick=()=>$('#loginDialog').showModal());
document.querySelectorAll('[data-close]').forEach(b=>b.onclick=()=>b.closest('dialog').close());
$('#account').onclick=()=>{if(!state.loggedIn)$('#loginDialog').showModal();else showTab('settings');};
$('#loginForm').onsubmit=async e=>{e.preventDefault();$('#loginError').textContent='';await busy($('#loginSubmit'),async()=>{try{const f=new FormData(e.target);const r=await api('login',Object.fromEntries(f));e.target.elements.password.value='';account(r.username);$('#loginDialog').close();toast(r.businessReady?'登录成功，正在加载场馆':r.message);if(r.businessReady)await loadVenues();}catch(error){$('#loginError').textContent=error.message;throw error;}});};
const campusNames={'156':'苏州校区','51':'仙林校区','146':'鼓楼校区','155':'浦口校区'};
async function loadVenues(){if(!state.loggedIn){$('#loginDialog').showModal();return;}state.tree=(await api('venues')).data;renderCampuses();renderTaskLocations(!state.taskEdited);}
function renderCampuses(){const ids=Object.keys(state.tree.venueInfo||{});if(!ids.length)throw Error('学校未返回可用场馆');if(!ids.includes(state.campus))state.campus=ids[0];$('#campuses').innerHTML=ids.map(id=>`<button class="chip ${state.campus===id?'active':''}" data-campus="${esc(id)}">${esc(campusNames[id]||state.tree.venueInfo[id][0]?.campusName||id)}</button>`).join('');$('#campuses').querySelectorAll('button').forEach(b=>b.onclick=()=>{state.campus=b.dataset.campus;renderCampuses();});const venues=state.tree.venueInfo[state.campus]||[];$('#venue').innerHTML=venues.map(v=>`<option value="${esc(v.id)}">${esc(v.venueName)}</option>`).join('');renderSites();}
function renderSites(){const sites=state.tree.venueSiteInfo[$('#venue').value]||[];$('#site').innerHTML=sites.map(s=>`<option value="${esc(s.id)}">${esc(s.siteName)}</option>`).join('');resetDay();}
function updateDateShortcuts(){document.querySelectorAll('[data-day-offset]').forEach(b=>b.classList.toggle('active',$('#date').value===shiftDate(schoolDate(),Number(b.dataset.dayOffset))));}
function shiftDate(value,offset){const d=new Date(value+'T12:00:00+08:00');d.setUTCDate(d.getUTCDate()+offset);return d.toISOString().slice(0,10);}
function resetDay(){dayQueryId++;state.day=null;state.selection=null;renderSelection();$('#slots').className='empty';$('#slots').textContent='选择场馆和日期后查询';$('#slotCount').hidden=true;$('#dateRange').textContent='';$('#loadDay').disabled=false;$('#loadDay').textContent='查询时段';updateDateShortcuts();}
function renderCalendar(calendar){$('#dateRange').textContent=calendar?.availableUntil?'学校开放至 '+calendar.availableUntil:'';}
async function queryDay(){
  if(!state.loggedIn){$('#loginDialog').showModal();return;}
  if(!$('#date').value||!$('#date').checkValidity()){$('#date').reportValidity();return;}
  if(!$('#site').value){toast('请先选择运动项目');return;}
  const date=$('#date').value,site=$('#site').value;
  resetDay();const id=dayQueryId;
  $('#loadDay').disabled=true;$('#loadDay').textContent='查询中…';$('#slots').textContent='正在查询 '+date;
  try{
    const result=await api(`day?siteId=${encodeURIComponent(site)}&date=${encodeURIComponent(date)}`);
    if(id!==dayQueryId)return;
    state.day=result.data;renderCalendar(state.day.calendar);renderSlots();
  }catch(e){
    if(id!==dayQueryId)return;
    state.day=null;renderCalendar(e.calendar);$('#slots').className='empty';
    $('#slots').innerHTML=`<div class="query-message"><strong>${esc(e.code==='DATE_NOT_OPEN'?date+' 尚未开放':date+' 查询失败')}</strong><small>${esc(e.message)}</small></div>`;
  }finally{if(id===dayQueryId){$('#loadDay').disabled=false;$('#loadDay').textContent='查询时段';}}
}
function changeQueryDate(value){$('#date').value=value;resetDay();if(state.loggedIn&&$('#site').value)queryDay();}
$('#venue').onchange=renderSites;$('#site').onchange=resetDay;$('#date').onchange=()=>changeQueryDate($('#date').value);
$('#prevDate').onclick=()=>changeQueryDate(shiftDate($('#date').value||schoolDate(),-1));
$('#nextDate').onclick=()=>changeQueryDate(shiftDate($('#date').value||schoolDate(),1));
document.querySelectorAll('[data-day-offset]').forEach(b=>b.onclick=()=>changeQueryDate(shiftDate(schoolDate(),Number(b.dataset.dayOffset))));
$('#refresh').onclick=e=>busy(e.currentTarget,loadVenues);
$('#loadDay').onclick=queryDay;
updateDateShortcuts();
function renderSlots(){const today=schoolDate();const day=state.day,spaces=day.reservationDateSpaceInfo?.[$('#date').value]||[],times=(day.spaceTimeInfo||[]).filter(t=>$('#date').value!==today||t.beginTime>new Intl.DateTimeFormat('en-GB',{timeZone:'Asia/Shanghai',hour:'2-digit',minute:'2-digit',hour12:false}).format(new Date()));if(!spaces.length||!times.length){$('#slots').className='empty';$('#slots').textContent='当日暂无开放场次';$('#slotCount').hidden=true;return;}$('#slotCount').hidden=false;$('#slotCount').textContent=spaces.length+' 个场地';$('#slots').className='slots-grid';$('#slots').innerHTML=`<table><thead><tr><th>时段 / 场地</th>${spaces.map(s=>`<th>${esc(s.spaceName)}</th>`).join('')}</tr></thead><tbody>${times.map(t=>`<tr><th>${esc(t.beginTime)}<br><small>${esc(t.endTime)}</small></th>${spaces.map(s=>{const ended=$('#date').value<today||$('#date').value===today&&t.beginTime<=new Intl.DateTimeFormat('en-GB',{timeZone:'Asia/Shanghai',hour:'2-digit',minute:'2-digit',hour12:false}).format(new Date());const a=Number(s[t.id]?.reservationStatus)===1&&!ended;return `<td><button class="slot ${a?'available':''} ${state.selection?.spaceId===String(s.id)&&state.selection?.timeId===String(t.id)?'selected':''}" ${a?'':'disabled'} data-space="${esc(s.id)}" data-time="${esc(t.id)}">${ended?'已结束':a?(state.selection?.spaceId===String(s.id)&&state.selection?.timeId===String(t.id)?'已选':'空闲'):Number(s[t.id]?.reservationStatus)===4?'已约':'—'}</button></td>`;}).join('')}</tr>`).join('')}</tbody></table>`;$('#slots').querySelectorAll('.available').forEach(b=>b.onclick=()=>{const s=spaces.find(s=>String(s.id)===b.dataset.space),t=times.find(t=>String(t.id)===b.dataset.time);state.selection={spaceId:String(s.id),timeId:String(t.id),spaceName:s.spaceName,time:t.beginTime+' – '+t.endTime};renderSlots();renderSelection();});}
function renderSelection(){
  $('#quote').disabled=!state.selection;
  document.body.classList.toggle('show-selection',!!state.selection&&!$('#reserve').hidden);
  $('#selectionCount').textContent=state.selection?'1':'0';
  $('#selection').innerHTML=state.selection?`<strong>${esc($('#site').selectedOptions[0]?.textContent)}<span class="selection-place"> · ${esc(state.selection.spaceName)}</span></strong><div class="selection-time">${esc(state.selection.time)}</div><div class="selection-meta"><span>${esc($('#date').value)}</span><span>${esc(state.selection.spaceName)}</span></div>`:'<span class="selection-empty">选择场地和时段</span>';
}
$('#quote').onclick=e=>busy(e.currentTarget,async()=>{const q=await api('quote',{siteId:$('#site').value,date:$('#date').value,spaceId:state.selection.spaceId,timeId:state.selection.timeId});state.quote=q;$('#quoteInfo').innerHTML=`<p>${$('#selection').innerHTML}</p><p class="muted">费用：¥ <span id="quotedPrice">${esc(q.price??'以学校最终订单为准')}</span><br>至少需要 ${esc(q.minBuddies)} 位同伴</p>`;$('#buddies').innerHTML=q.buddies.map(b=>`<label class="check"><input type="checkbox" value="${esc(b.id)}">${esc(b.name)} · ${esc(b.id)}</label>`).join('');$('#buddies').onchange=async()=>{try{const r=await api('quote/price',{quoteId:state.quote.id,buddyIds:[...$('#buddies').querySelectorAll('input:checked')].map(x=>x.value)});$('#quotedPrice').textContent=r.price;}catch(e){toast(e.message);}};$('#orderError').textContent='';$('#pay').checked=false;$('#captchaBox').hidden=!q.captchaRequired;$('#confirmDialog').showModal();if(q.captchaRequired)await loadCaptcha();});
$('#submitOrder').onclick=e=>busy(e.currentTarget,async()=>{try{const ids=[...$('#buddies').querySelectorAll('input:checked')].map(x=>x.value);const r=await api('submit',{quoteId:state.quote.id,buddyIds:ids,pay:$('#pay').checked});$('#confirmDialog').close();toast(r.message);await refreshRecords();$('#loadDay').click();}catch(error){$('#orderError').textContent=error.message;throw error;}});
function showTab(name){
  if(name==='settings'&&!state.loggedIn){$('#loginDialog').showModal();return;}
  const b=document.querySelector(`[data-tab="${name}"]`);
  document.querySelectorAll('.tab').forEach(t=>t.hidden=t.id!==name);
  document.querySelectorAll('.nav').forEach(n=>{n.classList.toggle('active',n===b);if(n===b)n.setAttribute('aria-current','page');else n.removeAttribute('aria-current');});
  $('#pageTitle').textContent=b.querySelector('span').textContent;
  document.body.classList.toggle('show-selection',name==='reserve'&&!!state.selection);
  if(name==='tasks'){renderTaskLocations(!state.taskEdited);updateSchedulePreview();}
  if(name==='tasks'||name==='history')refreshRecords().catch(e=>toast(e.message));
  if(name==='settings')loadSettings().catch(e=>toast(e.message));
}
document.querySelectorAll('[data-tab]').forEach(b=>b.onclick=()=>showTab(b.dataset.tab));
function renderTaskLocations(sync=false){
  if(!state.tree)return;
  const ids=Object.keys(state.tree.venueInfo||{});
  const campus=sync?state.campus:$('#taskCampus').value;
  const venue=sync?$('#venue').value:$('#taskVenue').value;
  const site=sync?$('#site').value:$('#taskSite').value;
  $('#taskCampus').innerHTML=ids.map(id=>`<option value="${esc(id)}">${esc(campusNames[id]||id)}</option>`).join('');
  $('#taskCampus').value=ids.includes(campus)?campus:ids[0];
  const venues=state.tree.venueInfo[$('#taskCampus').value]||[];
  $('#taskVenue').innerHTML=venues.map(v=>`<option value="${esc(v.id)}">${esc(v.venueName)}</option>`).join('');
  if(venues.some(v=>String(v.id)===venue))$('#taskVenue').value=venue;
  const sites=state.tree.venueSiteInfo[$('#taskVenue').value]||[];
  $('#taskSite').innerHTML=sites.map(v=>`<option value="${esc(v.id)}">${esc(v.siteName)}</option>`).join('');
  if(sites.some(v=>String(v.id)===site))$('#taskSite').value=site;
  $('#taskTarget').textContent=$('#taskSite').selectedOptions[0]?.textContent||'';
}
$('#taskCampus').onchange=()=>{state.taskEdited=true;renderTaskLocations();};
$('#taskVenue').onchange=()=>{state.taskEdited=true;renderTaskLocations();};
$('#taskSite').onchange=()=>{state.taskEdited=true;$('#taskTarget').textContent=$('#taskSite').selectedOptions[0]?.textContent||'';};
function planTime(value){if(!value)return '—';return new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).format(new Date(value));}
function updateSchedulePreview(){const value=$('#runAt').value;if(!value){$('#schedulePreview').textContent='';return;}const open=new Date(value+'+08:00');const lead=Number($('#loginLead').value)*60000;if(!Number.isFinite(open.getTime())||!Number.isFinite(lead))return;$('#schedulePreview').textContent=planTime(new Date(open.getTime()-lead).toISOString())+' 登录 → '+planTime(open.toISOString())+' 刷新预约';}
$('#runAt').oninput=()=>{$('#runAt').dataset.edited='1';};
$('#taskDate').onchange=()=>{if(!$('#runAt').dataset.edited)$('#runAt').value=$('#taskDate').value+'T08:00:00';updateSchedulePreview();};
$('#taskForm').addEventListener('input',updateSchedulePreview);
updateSchedulePreview();
$('#taskForm').onsubmit=async e=>{e.preventDefault();await busy(e.submitter,async()=>{
  if(!state.loggedIn)throw Error('请先登录');
  if(!state.tree||!$('#taskSite').value)throw Error('请先选择运动项目');
  await api('tasks',{siteId:$('#taskSite').value,date:$('#taskDate').value,runAt:$('#runAt').value,
    loginLeadSeconds:Number($('#loginLead').value)*60,refreshWindowSeconds:Number($('#refreshWindow').value),refreshIntervalSeconds:Number($('#refreshInterval').value),
    priority:$('#priority').value,buddyIds:$('#taskBuddies').value.split(/[,，;；\s]+/).map(s=>s.trim()).filter(Boolean),
    flexible:$('#flexible').checked,pay:$('#taskPay').checked,daily:$('#daily').checked});
  toast('计划已创建，将在设定时间自动登录');await refreshRecords();
});};
function renderPlans(tasks){
  $('#taskList').innerHTML=tasks.map(t=>{
    const countdown=t.phase==='pending_login'?t.loginAt:t.phase==='waiting_open'?t.runAt:null;
    return `<div class="record"><div class="plan-heading"><strong>${esc(t.siteName)}</strong><span class="plan-phase">${esc(t.daily?'每天重复':'单次')}</span></div><small>${esc(t.venueName)} · ${esc(t.date)}</small><small>优先：${esc(t.priority.join(' → ')||'所有空闲时段')}${t.flexible?' · 允许其他时段':''}</small><div class="plan-times"><div><span>自动登录</span><b>${esc(planTime(t.loginAt))}</b></div><div><span>刷新预约</span><b>${esc(planTime(t.runAt))}</b></div></div><div>${esc(t.status)}</div>${countdown?`<div class="plan-countdown" data-countdown="${esc(countdown)}"></div>`:''}${t.lastMessage?`<small>${esc(t.lastMessage)}</small>`:''}${t.lastResult&&t.daily?`<small>上次：${esc(t.lastResult)}</small>`:''}${t.canCancel?`<button data-cancel="${esc(t.id)}">取消计划</button>`:''}</div>`;
  }).join('')||'<div class="empty compact">暂无计划</div>';
  $('#taskList').querySelectorAll('[data-cancel]').forEach(b=>b.onclick=()=>busy(b,async()=>{await api('tasks/cancel',{id:b.dataset.cancel});toast('已取消预约计划');await refreshRecords();}));
  updateCountdowns();
}
function updateCountdowns(){document.querySelectorAll('[data-countdown]').forEach(el=>{const seconds=Math.max(0,Math.ceil((new Date(el.dataset.countdown)-Date.now())/1000));const hours=Math.floor(seconds/3600),minutes=Math.floor(seconds%3600/60);el.textContent=seconds?'还有 '+(hours?hours+'小时 ':'')+minutes+'分 '+seconds%60+'秒':'即将执行';});}
setInterval(updateCountdowns,1000);
async function refreshRecords(){if(!state.loggedIn)return;const r=await api('records');$('#historyList').className='record-list';$('#historyList').innerHTML=r.history.length?r.history.map(x=>`<div class="record">${esc(x.message)}<small>${esc(x.at)}</small>${x.tradeNo?`<small>订单号：${esc(x.tradeNo)}</small>`:''}${x.paymentUrl&&x.status==='unpaid'?`<a class="text-button" href="${esc(x.paymentUrl)}" target="_blank" rel="noopener">前往学校平台支付 ↗</a> `:''}${x.tradeNo&&x.status==='unpaid'&&!(Number(x.amount)>0)?`<button data-pay="${esc(x.id)}">支付此订单</button>`:''}</div>`).join(''):'暂无执行记录';$('#historyList').querySelectorAll('[data-pay]').forEach(b=>b.onclick=()=>busy(b,async()=>{const r=await api('pay',{recordId:b.dataset.pay});toast(r.message);await refreshRecords();}));renderPlans(r.tasks);}
setInterval(()=>{if(state.loggedIn&&!$('#tasks').hidden)refreshRecords().catch(()=>{});},3000);
api('status').then(async r=>{account(r.username);if(r.loggedIn)await loadVenues();}).catch(e=>toast(e.message));

let captchaPoints=[],captchaWords=[];
async function loadCaptcha(){const r=await api('captcha',{quoteId:state.quote.id});captchaPoints=[];captchaWords=r.words;$('#captchaWords').textContent='请依次点击：'+r.words.join(' → ');$('#captchaImage').src='data:image/png;base64,'+r.image;$('#captchaMarks').innerHTML='';$('#captchaStatus').textContent='';$('#submitOrder').disabled=true;}
$('#refreshCaptcha').onclick=e=>busy(e.currentTarget,loadCaptcha);
$('#captchaImage').onclick=e=>{if(captchaPoints.length>=captchaWords.length)return;const r=e.target.getBoundingClientRect();captchaPoints.push({x:Math.round((e.clientX-r.left)/r.width*310),y:Math.round((e.clientY-r.top)/r.height*155)});$('#captchaMarks').innerHTML=captchaPoints.map((p,i)=>`<span class="captcha-mark" style="left:${p.x/310*100}%;top:${p.y/155*100}%">${i+1}</span>`).join('');};
async function verifyCaptcha(auto){try{await api('captcha/verify',{quoteId:state.quote.id,auto,points:captchaPoints});$('#captchaStatus').textContent='验证通过';$('#submitOrder').disabled=false;}catch(e){$('#captchaStatus').textContent=e.message+'，请换一张重试';throw e;}}
$('#verifyCaptcha').onclick=e=>busy(e.currentTarget,()=>verifyCaptcha(false));
$('#autoCaptcha').onclick=e=>busy(e.currentTarget,()=>verifyCaptcha(true));

function applyNotificationSettings(value){
  $('#serverchanEnabled').checked=value.serverchanEnabled;$('#astrbotEnabled').checked=value.astrbotEnabled;
  $('#sendKey').value='';$('#astrbotUrl').value='';
  $('#sendKey').placeholder=value.hasSendKey?'已加密保存，留空保持不变':'填写 SendKey';
  $('#astrbotUrl').placeholder=value.hasAstrbotUrl?'已加密保存，留空保持不变':'粘贴插件生成的完整 API 地址';
  $('#clearSendKey').checked=false;$('#clearAstrbotUrl').checked=false;
}
function renderNotificationRecords(rows){
  const labels={pending:'等待发送',sending:'提交中',sent:'已提交',failed:'提交失败'};
  $('#notificationList').innerHTML=rows.map(row=>`<div class="record"><div class="delivery-head"><strong>${row.channel==='astrbot'?'AstrBot':'Server 酱'}</strong><span class="plan-phase">${esc(labels[row.status]||row.status)}</span></div><small>${esc(planTime(new Date(row.updatedAt*1000).toISOString()))} · 尝试 ${esc(row.attempts)} 次</small>${row.error?`<small>${esc(row.error)}</small>`:''}${row.status==='failed'?`<button data-retry-delivery="${esc(row.id)}">重试通知</button>`:''}</div>`).join('')||'<div class="empty compact">暂无通知</div>';
  $('#notificationList').querySelectorAll('[data-retry-delivery]').forEach(b=>b.onclick=()=>busy(b,async()=>{await api('settings/retry',{id:b.dataset.retryDelivery});await refreshNotificationRecords();toast('通知已重新加入队列');}));
}
async function loadSettings(){const r=await api('settings');$('#savedAccount').textContent=r.account.username;applyNotificationSettings(r.settings);renderNotificationRecords(r.deliveries);}
async function refreshNotificationRecords(){if(!state.loggedIn)return;const r=await api('settings');renderNotificationRecords(r.deliveries);}
async function saveNotificationSettings(){const r=await api('settings',{serverchanEnabled:$('#serverchanEnabled').checked,sendKey:$('#sendKey').value,clearSendKey:$('#clearSendKey').checked,astrbotEnabled:$('#astrbotEnabled').checked,astrbotUrl:$('#astrbotUrl').value,clearAstrbotUrl:$('#clearAstrbotUrl').checked});applyNotificationSettings(r.settings);}
$('#settingsForm').onsubmit=e=>{e.preventDefault();busy(e.submitter,async()=>{await saveNotificationSettings();toast('设置已加密保存');});};
document.querySelectorAll('[data-test-notification]').forEach(b=>b.onclick=()=>busy(b,async()=>{await saveNotificationSettings();const r=await api('settings/test',{channel:b.dataset.testNotification});toast(r.message);await refreshNotificationRecords();}));
$('#refreshNotifications').onclick=e=>busy(e.currentTarget,refreshNotificationRecords);
$('#changeAccount').onclick=()=>{$('#username').value=state.loggedIn?$('#savedAccount').textContent:'';$('#password').value='';$('#loginDialog').showModal();};
$('#logoutAccount').onclick=e=>busy(e.currentTarget,async()=>{await api('logout',{});location.reload();});
$('#forgetAccount').onclick=e=>{if(!confirm('删除已保存的此账号、计划和通知配置？待执行计划会取消。'))return;busy(e.currentTarget,async()=>{await api('account/forget',{});location.reload();});};
setInterval(()=>{if(state.loggedIn&&!$('#settings').hidden)refreshNotificationRecords().catch(()=>{});},3000);
