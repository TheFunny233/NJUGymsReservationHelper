const $ = s => document.querySelector(s);
const $$ = s => document.querySelectorAll(s);

const ACTIVE_PHASES = new Set([
  'pending_login', 'logging_in', 'preparing', 'waiting_open', 'refreshing', 'captcha', 'submitting',
]);

const CAMPUS_NAMES = {
  '51': '仙林校区',
  '146': '鼓楼校区',
  '155': '浦口校区',
  '156': '苏州校区',
};
const CAMPUS_ORDER = ['51', '146', '155', '156'];

const PAGE_SUBTITLES = {
  reserve: '实时查看四校区场馆余量，点选空闲时段直接预约',
  tasks: '提前设定目标日期与优先时段，准点自动登录并刷新抢场',
  history: '查看近期手动预约与定时抢场的执行结果及待支付订单',
  settings: '管理统一认证凭证、本地加密数据及微信 / AstrBot 消息推送',
};

const state = {
  loggedIn: false,
  username: null,
  tree: null,
  campus: null,
  venue: null,
  site: null,
  venueName: '',
  siteName: '',
  day: null,
  selection: null,
  quote: null,
  taskEdited: false,
  taskCampus: null,
  taskVenue: null,
  taskSite: null,
};

const esc = x => String(x ?? '').replace(/[&<>"']/g, c => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
}[c]));

async function api(path, data) {
  const r = await fetch('/api/' + path, {
    method: data === undefined ? 'GET' : 'POST',
    headers: data === undefined ? {} : { 'Content-Type': 'application/json' },
    body: data === undefined ? undefined : JSON.stringify(data),
  });
  const result = await r.json();
  if (!r.ok) throw Object.assign(Error(result.error || '操作失败'), result);
  return result;
}

let toastTimer;
function toast(message) {
  const el = $('#toast');
  el.textContent = message;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 5500);
}

async function busy(button, fn) {
  const html = button.innerHTML;
  button.disabled = true;
  button.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>处理中…</span>';
  try {
    await fn();
  } catch (e) {
    toast(e.message);
  } finally {
    button.innerHTML = html;
    button.disabled = false;
  }
}

function schoolDate(now = new Date()) {
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Shanghai', year: 'numeric', month: '2-digit', day: '2-digit',
  }).formatToParts(now);
  const part = k => parts.find(p => p.type === k).value;
  return `${part('year')}-${part('month')}-${part('day')}`;
}

function shiftDate(value, offset) {
  const d = new Date(value + 'T12:00:00+08:00');
  d.setUTCDate(d.getUTCDate() + offset);
  return d.toISOString().slice(0, 10);
}

function currentSchoolHM() {
  return new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Shanghai', hour: '2-digit', minute: '2-digit', hour12: false,
  }).format(new Date());
}

function sortedCampusIds(venueInfo) {
  const ids = Object.keys(venueInfo || {});
  return ids.sort((a, b) => {
    const ia = CAMPUS_ORDER.indexOf(a);
    const ib = CAMPUS_ORDER.indexOf(b);
    if (ia !== -1 && ib !== -1) return ia - ib;
    if (ia !== -1) return -1;
    if (ib !== -1) return 1;
    return a.localeCompare(b);
  });
}

/* ==================== Header, Theme & Dialogs ==================== */
function displayToday(now) {
  const date = schoolDate(now);
  $('#queryDate').dateTime = date;
  $('#queryDate').textContent = date.replaceAll('-', '/');
  $('#today').textContent = new Intl.DateTimeFormat('zh-CN', {
    month: 'long', day: 'numeric', weekday: 'short', timeZone: 'Asia/Shanghai',
  }).format(now);
}

displayToday(new Date());

document.documentElement.dataset.theme =
  localStorage.getItem('gym-theme') ||
  (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');

$('#theme').onclick = () => {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  localStorage.setItem('gym-theme', next);
};

function setAccount(username) {
  state.username = username || null;
  state.loggedIn = !!username;
  $('#accountLabel').textContent = username ? username : '登录账号';
  $('#account').classList.toggle('is-logged-in', !!username);
}

$$('[data-login]').forEach(b => { b.onclick = () => openLoginDialog(); });
$$('[data-close]').forEach(b => { b.onclick = () => b.closest('dialog').close(); });
$$('dialog.modal').forEach(dialog => {
  dialog.addEventListener('click', e => {
    if (e.target === dialog) dialog.close();
  });
});

function openLoginDialog() {
  $('#loginError').hidden = true;
  $('#loginError').textContent = '';
  $('#loginDialog').showModal();
}

$('#account').onclick = () => {
  if (!state.loggedIn) openLoginDialog();
  else showTab('settings');
};

$('#loginForm').onsubmit = async e => {
  e.preventDefault();
  $('#loginError').hidden = true;
  $('#loginError').textContent = '';
  await busy($('#loginSubmit'), async () => {
    try {
      const f = new FormData(e.target);
      const r = await api('login', Object.fromEntries(f));
      e.target.elements.password.value = '';
      setAccount(r.username);
      $('#loginDialog').close();
      toast(r.businessReady ? '登录成功，已同步场馆数据' : r.message);
      if (r.businessReady) {
        await loadVenues();
        refreshRecords().catch(() => {});
      }
    } catch (error) {
      $('#loginError').textContent = error.message;
      $('#loginError').hidden = false;
      throw error;
    }
  });
};

/* ==================== Venues, Tag Selectors & Day Query ==================== */
let dayQueryId = 0;

async function loadVenues() {
  if (!state.loggedIn) {
    openLoginDialog();
    return;
  }
  state.tree = (await api('venues')).data;
  renderCampuses(!$('#reserve').hidden);
  renderTaskLocations(!state.taskEdited);
}

function renderCampuses(autoQuery = true) {
  const ids = sortedCampusIds(state.tree?.venueInfo);
  if (!ids.length) throw Error('学校未返回可用场馆');
  if (!ids.includes(state.campus)) state.campus = ids[0];

  $('#campuses').innerHTML = ids.map(id => {
    const label = CAMPUS_NAMES[id] || state.tree.venueInfo[id]?.[0]?.campusName || id;
    return `<button type="button" class="tag-btn ${state.campus === id ? 'active' : ''}" data-campus="${esc(id)}">${esc(label)}</button>`;
  }).join('');

  $('#campuses').querySelectorAll('.tag-btn').forEach(btn => {
    btn.onclick = () => {
      if (state.campus === btn.dataset.campus) return;
      state.campus = btn.dataset.campus;
      renderCampuses(true);
    };
  });

  renderVenues(autoQuery);
}

function renderVenues(autoQuery = true) {
  const venues = state.tree?.venueInfo?.[state.campus] || [];
  if (!venues.some(v => String(v.id) === String(state.venue))) {
    state.venue = venues.length ? String(venues[0].id) : null;
  }
  const currentVenue = venues.find(v => String(v.id) === String(state.venue));
  state.venueName = currentVenue?.venueName || '';

  $('#venues').innerHTML = venues.length
    ? venues.map(v => `<button type="button" class="tag-btn ${String(v.id) === String(state.venue) ? 'active' : ''}" data-venue="${esc(v.id)}">${esc(v.venueName)}</button>`).join('')
    : '<span class="tag-hint">该校区暂无场馆</span>';

  $('#venues').querySelectorAll('.tag-btn').forEach(btn => {
    btn.onclick = () => {
      if (String(state.venue) === btn.dataset.venue) return;
      state.venue = btn.dataset.venue;
      renderVenues(true);
    };
  });

  renderSites(autoQuery);
}

function renderSites(autoQuery = true) {
  const sites = state.tree?.venueSiteInfo?.[state.venue] || [];
  if (!sites.some(s => String(s.id) === String(state.site))) {
    state.site = sites.length ? String(sites[0].id) : null;
  }
  const currentSite = sites.find(s => String(s.id) === String(state.site));
  state.siteName = currentSite?.siteName || '';

  $('#sites').innerHTML = sites.length
    ? sites.map(s => `<button type="button" class="tag-btn ${String(s.id) === String(state.site) ? 'active' : ''}" data-site="${esc(s.id)}">${esc(s.siteName)}</button>`).join('')
    : '<span class="tag-hint">该场馆暂无可预约项目</span>';

  $('#sites').querySelectorAll('.tag-btn').forEach(btn => {
    btn.onclick = () => {
      if (String(state.site) === btn.dataset.site && state.day) return;
      state.site = btn.dataset.site;
      renderSites(true);
    };
  });

  resetDay();
  if (autoQuery && state.loggedIn && state.site) {
    queryDay();
  }
}

function renderEmptySlots(title, subtitle = '', showLogin = false, loading = false) {
  const el = $('#slots');
  el.className = 'empty-state';
  el.innerHTML =
    `<div class="empty-icon ${loading ? 'is-loading' : ''}"><svg aria-hidden="true"><use href="${loading ? '#i-refresh' : '#i-grid'}"/></svg></div>` +
    `<strong>${esc(title)}</strong>` +
    (subtitle ? `<p>${esc(subtitle)}</p>` : '') +
    (showLogin ? `<button class="btn btn-secondary" type="button" data-login-inline>登录统一身份认证</button>` : '');
  const loginBtn = el.querySelector('[data-login-inline]');
  if (loginBtn) loginBtn.onclick = openLoginDialog;
}

function resetDay() {
  dayQueryId++;
  state.day = null;
  state.selection = null;
  renderSelection();
  $('#slotCount').hidden = true;
  $('#loadDay').disabled = false;
  $('#loadDay').innerHTML = '<svg aria-hidden="true"><use href="#i-refresh"/></svg><span>查询时段</span>';
  if (!state.loggedIn) {
    renderEmptySlots('登录后查看实时空闲场地', '支持仙林、鼓楼、浦口、苏州四校区全部体育场馆', true);
  } else {
    renderEmptySlots('选择运动项目后查看今天的余场');
  }
}

async function queryDay() {
  if (!state.loggedIn) {
    openLoginDialog();
    return;
  }
  if (!state.site) {
    toast('请先选择运动项目');
    return;
  }
  const date = schoolDate();
  if (date !== $('#queryDate').dateTime) displayToday(new Date());
  const site = state.site;
  resetDay();
  const id = dayQueryId;
  $('#loadDay').disabled = true;
  $('#loadDay').innerHTML = '<span class="spinner" aria-hidden="true"></span><span>查询中…</span>';
  renderEmptySlots(`正在查询 ${date} 场地余量…`, `${state.venueName} · ${state.siteName}`, false, true);

  try {
    const result = await api(`day?siteId=${encodeURIComponent(site)}&date=${encodeURIComponent(date)}`);
    if (id !== dayQueryId) return;
    state.day = result.data;
    renderSlots();
  } catch (e) {
    if (id !== dayQueryId) return;
    state.day = null;
    renderEmptySlots(
      e.code === 'DATE_NOT_OPEN' ? `${date} 尚未开放预约` : `${date} 查询未成功`,
      e.message || ''
    );
  } finally {
    if (id === dayQueryId) {
      $('#loadDay').disabled = false;
      $('#loadDay').innerHTML = '<svg aria-hidden="true"><use href="#i-refresh"/></svg><span>查询时段</span>';
    }
  }
}

// 午夜或从后台返回后，丢弃上一天的场次和确认信息。
function syncReservationDay() {
  const now = new Date();
  if ($('#queryDate').dateTime === schoolDate(now)) return;
  displayToday(now);
  if ($('#confirmDialog').open) $('#confirmDialog').close();
  state.quote = null;
  if (state.loggedIn && state.site && !$('#reserve').hidden) queryDay();
  else resetDay();
}

function scheduleDayChange() {
  const midnight = Date.parse(shiftDate(schoolDate(), 1) + 'T00:00:00+08:00');
  setTimeout(() => {
    syncReservationDay();
    scheduleDayChange();
  }, midnight - Date.now());
}
scheduleDayChange();
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) syncReservationDay();
});

$('#refresh').onclick = e => busy(e.currentTarget, loadVenues);
$('#loadDay').onclick = queryDay;

let justSelectedSlotKey = '';

const OCCUPY_ORDER_TITLES = {
  3: '占用',
  5: '批量订场',
  6: '预留',
  7: '租借',
};

function resolveSlotState(day, space, time, isSelected) {
  const cell = space?.[time.id];
  const baseTitle = `${space.spaceName} ${time.beginTime}–${time.endTime}`;
  const totalCap = Math.max(1, Number(day?.reservationTotalNum) || 1);
  const already = Math.max(0, Number(cell?.alreadyNum) || 0);

  const rowTakeUp = Number(time?.isTakeUp) === 1 || Number(space?.isTakeUp) === 1;
  const rowReason = String(time?.takeUpExplain || space?.takeUpExplain || '').trim();
  const cellTakeUp = Boolean(cell?.takeUp) || Number(cell?.isTakeUp) === 1;
  const adminTake = Boolean(cell?.adminTake);
  const explain = String(
    cell?.takeUpExplain || cell?.adminRemark || cell?.remark || cell?.msg || ''
  ).trim();
  const status = Number(cell?.reservationStatus);
  const orderType = Number(cell?.orderType);

  if (rowTakeUp) {
    const reason = rowReason || explain || '场地占用';
    return { avail: false, kind: 'occupied', label: reason, sub: '', tip: `${baseTitle} · ${reason}` };
  }

  if (!cell) {
    return { avail: false, kind: 'closed', label: '不开放', sub: '', tip: `${baseTitle} · 当前未排场开放` };
  }

  if (cellTakeUp || adminTake) {
    const reason = explain || (cellTakeUp ? '占用' : '内部占用');
    return { avail: false, kind: 'occupied', label: reason, sub: '', tip: `${baseTitle} · ${reason}` };
  }

  if (status === 1 || status === 33) {
    if (totalCap > 1 && already >= totalCap) {
      return {
        avail: false,
        kind: 'booked',
        label: '已满',
        sub: `${already}/${totalCap}`,
        tip: `${baseTitle} · 容量已满（${already}/${totalCap}）`,
      };
    }
    const sub = totalCap > 1 ? `${already}/${totalCap}` : '';
    const feeTip = cell.orderFee !== undefined && cell.orderFee !== null ? ` · ¥${cell.orderFee}` : '';
    const capTip = totalCap > 1 ? `（已约 ${already}/${totalCap}）` : '';
    return {
      avail: true,
      kind: isSelected ? 'selected' : 'available',
      label: isSelected ? '已选' : '可约',
      sub,
      tip: `${baseTitle} · 可预约${capTip}${feeTip}`,
    };
  }

  if (status === 2) {
    if (explain) {
      return { avail: false, kind: 'occupied', label: explain, sub: '', tip: `${baseTitle} · ${explain}` };
    }
    return { avail: false, kind: 'closed', label: '不开放', sub: '', tip: `${baseTitle} · 当前不对外开放` };
  }

  if (status === 3) {
    if (explain) {
      return { avail: false, kind: 'occupied', label: explain, sub: '', tip: `${baseTitle} · ${explain}` };
    }
    return {
      avail: false,
      kind: 'locked',
      label: '未支付',
      sub: '',
      tip: `${baseTitle} · 他人已下单未支付，超时未付将自动释放`,
    };
  }

  if (status === 4) {
    if (explain) {
      return { avail: false, kind: 'occupied', label: explain, sub: '', tip: `${baseTitle} · ${explain}` };
    }
    if (OCCUPY_ORDER_TITLES[orderType]) {
      const reason = OCCUPY_ORDER_TITLES[orderType];
      return { avail: false, kind: 'occupied', label: reason, sub: '', tip: `${baseTitle} · 场馆${reason}` };
    }
    const sub = totalCap > 1 ? `${already || totalCap}/${totalCap}` : '';
    return { avail: false, kind: 'booked', label: '已约', sub, tip: `${baseTitle} · 已被预约` };
  }

  return {
    avail: false,
    kind: 'closed',
    label: explain || '不可约',
    sub: '',
    tip: `${baseTitle} · ${explain || '当前不可预约'}`,
  };
}

function renderSlots() {
  const todayIso = schoolDate();
  const nowHM = currentSchoolHM();
  const day = state.day;

  if (Number(day?.isTakeUp) === 1) {
    renderEmptySlots(
      '当日场馆暂不开放预约',
      String(day?.takeUpExplain || '当前日期已被整体占用或未安排开放时段')
    );
    $('#slotCount').hidden = true;
    return;
  }

  const spaces = day?.reservationDateSpaceInfo?.[todayIso] || [];
  const times = (day?.spaceTimeInfo || []).filter(t => t.beginTime > nowHM);

  if (!spaces.length || !times.length) {
    renderEmptySlots(
      '当日暂无可预约时段',
      String(day?.takeUpExplain || '今日场次已全部结束，或该日期暂无排场')
    );
    $('#slotCount').hidden = true;
    return;
  }

  let freeCount = 0;
  let lockedCount = 0;
  let occupiedCount = 0;
  let bookedCount = 0;

  for (const t of times) {
    for (const s of spaces) {
      const info = resolveSlotState(day, s, t, false);
      if (info.avail) freeCount++;
      else if (info.kind === 'locked') lockedCount++;
      else if (info.kind === 'occupied') occupiedCount++;
      else if (info.kind === 'booked') bookedCount++;
    }
  }

  const countBadge = $('#slotCount');
  countBadge.hidden = false;
  if (freeCount > 0) {
    countBadge.className = 'badge badge-success';
    countBadge.textContent = `${spaces.length} 片场地 · ${freeCount} 场可约`;
  } else if (lockedCount > 0) {
    countBadge.className = 'badge badge-warning';
    countBadge.textContent = `${spaces.length} 片场地 · ${lockedCount} 场未支付待释放`;
  } else if (occupiedCount > 0 && bookedCount === 0) {
    countBadge.className = 'badge';
    countBadge.textContent = `${spaces.length} 片场地 · 教学/活动占用`;
  } else if (bookedCount === 0 && occupiedCount === 0) {
    countBadge.className = 'badge';
    countBadge.textContent = `${spaces.length} 片场地 · 暂未开放`;
  } else {
    countBadge.className = 'badge';
    countBadge.textContent = `${spaces.length} 片场地 · 暂无可约`;
  }

  const poppedKey = justSelectedSlotKey;
  justSelectedSlotKey = '';

  const el = $('#slots');
  el.className = 'slots-grid';
  el.innerHTML =
    `<table><thead><tr><th>时段 / 场地</th>` +
    spaces.map(s => `<th>${esc(String(s.spaceName || '').replace(/^"|"$/g, ''))}</th>`).join('') +
    `</tr></thead><tbody>` +
    times.map(t => {
      return (
        `<tr><th>${esc(t.beginTime)}<small>${esc(t.endTime)}</small></th>` +
        spaces.map(s => {
          const slotKey = `${s.id}:${t.id}`;
          const isSelected =
            state.selection?.spaceId === String(s.id) &&
            state.selection?.timeId === String(t.id);
          const info = resolveSlotState(day, s, t, isSelected);
          const popCls = isSelected && slotKey === poppedKey ? 'is-just-selected' : '';
          const cls = ['slot', info.avail ? 'available' : '', info.kind, popCls].filter(Boolean).join(' ');
          return (
            `<td><button type="button" class="${cls}" title="${esc(info.tip)}" ` +
            `${info.avail ? '' : 'disabled'} data-space="${esc(s.id)}" data-time="${esc(t.id)}">` +
            `<span class="slot-label">${esc(info.label)}</span>` +
            (info.sub ? `<small class="slot-sub">${esc(info.sub)}</small>` : '') +
            `</button></td>`
          );
        }).join('') +
        `</tr>`
      );
    }).join('') +
    `</tbody></table>`;

  el.querySelectorAll('.slot:not(:disabled)').forEach(btn => {
    btn.onclick = () => {
      const s = spaces.find(item => String(item.id) === btn.dataset.space);
      const t = times.find(item => String(item.id) === btn.dataset.time);
      const cleanSpaceName = String(s.spaceName || '').replace(/^"|"$/g, '');
      if (
        state.selection?.spaceId === String(s.id) &&
        state.selection?.timeId === String(t.id)
      ) {
        state.selection = null;
      } else {
        justSelectedSlotKey = `${s.id}:${t.id}`;
        state.selection = {
          date: todayIso,
          spaceId: String(s.id),
          timeId: String(t.id),
          spaceName: cleanSpaceName,
          time: `${t.beginTime} – ${t.endTime}`,
        };
      }
      renderSlots();
      renderSelection();
    };
  });
}

function renderSelection() {
  $('#quote').disabled = !state.selection;
  document.body.classList.toggle('show-selection', !!state.selection && !$('#reserve').hidden);

  const badge = $('#selectionCount');
  if (state.selection) {
    badge.textContent = '1 场';
    badge.className = 'badge badge-brand';
    $('#selection').innerHTML =
      `<div class="selection-ticket">` +
      `<span class="selection-sport">${esc(state.siteName)}<span class="selection-place-inline"> · ${esc(state.selection.spaceName)}</span></span>` +
      `<div class="selection-time">${esc(state.selection.time)}</div>` +
      `<div class="selection-kv">` +
      `<div><span>预约日期</span><b>${esc(state.selection.date)}</b></div>` +
      `<div><span>所选场地</span><b>${esc(state.selection.spaceName)}</b></div>` +
      (state.venueName ? `<div><span>所属场馆</span><b>${esc(state.venueName)}</b></div>` : '') +
      `</div></div>`;
  } else {
    badge.textContent = '未选';
    badge.className = 'badge';
    $('#selection').innerHTML =
      `<div class="selection-placeholder"><p>在左侧时段表点击绿色「可约」格即可选中场地</p></div>`;
  }
}

/* ==================== Quote, Confirm Modal & Captcha ==================== */
$('#quote').onclick = e => busy(e.currentTarget, async () => {
  const selection = state.selection;
  const q = await api('quote', {
    siteId: state.site,
    date: state.selection.date,
    spaceId: state.selection.spaceId,
    timeId: state.selection.timeId,
  });
  if (selection !== state.selection || selection.date !== schoolDate()) return;
  state.quote = q;

  $('#quoteInfo').innerHTML =
    `<div class="record-top"><span class="record-title">${esc(state.venueName ? state.venueName + ' · ' : '')}${esc(state.siteName)}</span>` +
    `<span class="badge badge-brand">${esc(state.selection.spaceName)}</span></div>` +
    `<div class="record-meta"><span>日期：${esc(state.selection.date)}</span><span>时段：${esc(state.selection.time)}</span></div>` +
    `<div class="quote-price-row"><span>预计订单费用</span><span class="quote-price">¥ <span id="quotedPrice">${esc(q.price ?? '以学校订单为准')}</span></span></div>`;

  const hasBuddies = (q.buddies && q.buddies.length > 0) || q.minBuddies > 0;
  $('#buddiesSection').hidden = !hasBuddies;
  $('#confirmBuddyHint').textContent = q.minBuddies > 0 ? `至少需选择 ${q.minBuddies} 位同伴` : '可按需勾选同伴';
  $('#buddies').innerHTML = (q.buddies || []).map(b =>
    `<label class="buddy-choice"><input type="checkbox" value="${esc(b.id)}"><span>${esc(b.name)}</span></label>`
  ).join('');

  $('#buddies').onchange = async () => {
    try {
      const r = await api('quote/price', {
        quoteId: state.quote.id,
        buddyIds: [...$('#buddies').querySelectorAll('input:checked')].map(x => x.value),
      });
      $('#quotedPrice').textContent = r.price;
    } catch (err) {
      toast(err.message);
    }
  };

  $('#orderError').hidden = true;
  $('#orderError').textContent = '';
  $('#pay').checked = $('#pay').defaultChecked;
  $('#captchaBox').hidden = !q.captchaRequired;
  $('#submitOrder').disabled = !!q.captchaRequired;
  $('#confirmDialog').showModal();
  if (q.captchaRequired) await loadCaptcha();
});

$('#submitOrder').onclick = e => busy(e.currentTarget, async () => {
  $('#orderError').hidden = true;
  $('#orderError').textContent = '';
  try {
    const ids = [...$('#buddies').querySelectorAll('input:checked')].map(x => x.value);
    const r = await api('submit', {
      quoteId: state.quote.id,
      buddyIds: ids,
      pay: $('#pay').checked,
    });
    $('#confirmDialog').close();
    toast(r.message);
    await refreshRecords();
    queryDay();
  } catch (error) {
    $('#orderError').textContent = error.message;
    $('#orderError').hidden = false;
    throw error;
  }
});

let captchaPoints = [];
let captchaWords = [];

function setCaptchaStatus(text, kind = '') {
  const el = $('#captchaStatus');
  if (!text) {
    el.hidden = true;
    el.textContent = '';
    el.className = 'captcha-status';
    return;
  }
  el.hidden = false;
  el.textContent = text;
  el.className = 'captcha-status' + (kind ? ' ' + kind : '');
}

async function loadCaptcha() {
  const r = await api('captcha', { quoteId: state.quote.id });
  captchaPoints = [];
  captchaWords = r.words || [];
  $('#captchaWords').innerHTML = captchaWords.map((w, i) =>
    `<span class="word-chip">${i + 1}. ${esc(w)}</span>`
  ).join('');
  $('#captchaImage').src = 'data:image/png;base64,' + r.image;
  $('#captchaMarks').innerHTML = '';
  setCaptchaStatus('');
  $('#submitOrder').disabled = true;
}

$('#refreshCaptcha').onclick = e => busy(e.currentTarget, loadCaptcha);

$('#captchaImage').onclick = e => {
  if (captchaPoints.length >= captchaWords.length) return;
  const rect = e.target.getBoundingClientRect();
  captchaPoints.push({
    x: Math.round((e.clientX - rect.left) / rect.width * 310),
    y: Math.round((e.clientY - rect.top) / rect.height * 155),
  });
  $('#captchaMarks').innerHTML = captchaPoints.map((p, i) =>
    `<span class="captcha-mark" style="left:${p.x / 310 * 100}%;top:${p.y / 155 * 100}%">${i + 1}</span>`
  ).join('');
};

async function verifyCaptcha(auto) {
  try {
    await api('captcha/verify', { quoteId: state.quote.id, auto, points: captchaPoints });
    setCaptchaStatus('验证码校验通过，可以提交订单', 'is-ok');
    $('#submitOrder').disabled = false;
  } catch (e) {
    setCaptchaStatus(e.message + '，请换一张重试', 'is-err');
    throw e;
  }
}

$('#verifyCaptcha').onclick = e => busy(e.currentTarget, () => verifyCaptcha(false));
$('#autoCaptcha').onclick = e => busy(e.currentTarget, () => verifyCaptcha(true));

/* ==================== Tab Navigation ==================== */
const navEl = $('.navigation');

function syncNavIndicator() {
  const activeBtn = navEl.querySelector('.nav.active');
  if (!activeBtn || activeBtn.offsetWidth === 0) return;
  navEl.style.setProperty('--nav-x', `${activeBtn.offsetLeft}px`);
  navEl.style.setProperty('--nav-w', `${activeBtn.offsetWidth}px`);
  navEl.classList.add('has-indicator');
}

if (typeof ResizeObserver !== 'undefined') {
  new ResizeObserver(() => syncNavIndicator()).observe(navEl);
}
window.addEventListener('resize', syncNavIndicator);
requestAnimationFrame(syncNavIndicator);

function showTab(name) {
  if (name === 'settings' && !state.loggedIn) {
    openLoginDialog();
    return;
  }
  const activeBtn = document.querySelector(`[data-tab="${name}"]`);
  $$('.tab').forEach(t => { t.hidden = t.id !== name; });
  $$('.nav').forEach(n => {
    const active = n === activeBtn;
    n.classList.toggle('active', active);
    if (active) n.setAttribute('aria-current', 'page');
    else n.removeAttribute('aria-current');
  });
  syncNavIndicator();

  $('#pageTitle').textContent = activeBtn.querySelector('span').textContent;
  $('#pageSubtitle').textContent = PAGE_SUBTITLES[name] || '';
  $('#reserveTopActions').hidden = name !== 'reserve';
  document.body.classList.toggle('show-selection', name === 'reserve' && !!state.selection);

  if (name === 'tasks') {
    renderTaskLocations(!state.taskEdited);
    syncTaskDate();
  }
  if (name === 'tasks' || name === 'history') {
    refreshRecords().catch(e => toast(e.message));
  }
  if (name === 'settings') {
    loadSettings().catch(e => toast(e.message));
  }
}

$$('[data-tab]').forEach(b => { b.onclick = () => showTab(b.dataset.tab); });

/* ==================== Scheduled Tasks Tab ==================== */
function renderTaskLocations(sync = false) {
  if (!state.tree) {
    loadTaskBuddies();
    return;
  }
  const ids = sortedCampusIds(state.tree.venueInfo);
  if (sync) {
    state.taskCampus = state.campus;
    state.taskVenue = state.venue;
    state.taskSite = state.site;
  }
  if (!ids.includes(state.taskCampus)) state.taskCampus = ids[0] || null;

  $('#taskCampuses').innerHTML = ids.map(id => {
    const label = CAMPUS_NAMES[id] || state.tree.venueInfo[id]?.[0]?.campusName || id;
    return `<button type="button" class="tag-btn ${state.taskCampus === id ? 'active' : ''}" data-campus="${esc(id)}">${esc(label)}</button>`;
  }).join('');

  $('#taskCampuses').querySelectorAll('.tag-btn').forEach(btn => {
    btn.onclick = () => {
      state.taskEdited = true;
      state.taskCampus = btn.dataset.campus;
      renderTaskLocations(false);
    };
  });

  const venues = state.tree.venueInfo[state.taskCampus] || [];
  if (!venues.some(v => String(v.id) === String(state.taskVenue))) {
    state.taskVenue = venues.length ? String(venues[0].id) : null;
  }
  $('#taskVenues').innerHTML = venues.length
    ? venues.map(v => `<button type="button" class="tag-btn ${String(v.id) === String(state.taskVenue) ? 'active' : ''}" data-venue="${esc(v.id)}">${esc(v.venueName)}</button>`).join('')
    : '<span class="tag-hint">暂无场馆</span>';

  $('#taskVenues').querySelectorAll('.tag-btn').forEach(btn => {
    btn.onclick = () => {
      state.taskEdited = true;
      state.taskVenue = btn.dataset.venue;
      renderTaskLocations(false);
    };
  });

  const sites = state.tree.venueSiteInfo[state.taskVenue] || [];
  if (!sites.some(s => String(s.id) === String(state.taskSite))) {
    state.taskSite = sites.length ? String(sites[0].id) : null;
  }
  $('#taskSites').innerHTML = sites.length
    ? sites.map(s => `<button type="button" class="tag-btn ${String(s.id) === String(state.taskSite) ? 'active' : ''}" data-site="${esc(s.id)}">${esc(s.siteName)}</button>`).join('')
    : '<span class="tag-hint">暂无运动项目</span>';

  $('#taskSites').querySelectorAll('.tag-btn').forEach(btn => {
    btn.onclick = () => {
      state.taskEdited = true;
      state.taskSite = btn.dataset.site;
      renderTaskLocations(false);
    };
  });

  const activeSite = sites.find(s => String(s.id) === String(state.taskSite));
  const activeVenue = venues.find(v => String(v.id) === String(state.taskVenue));
  const targetBadge = $('#taskTarget');
  if (activeSite) {
    targetBadge.textContent = (activeVenue ? activeVenue.venueName + ' · ' : '') + activeSite.siteName;
    targetBadge.hidden = false;
  } else {
    targetBadge.hidden = true;
  }

  if (!$('#tasks').hidden) loadTaskBuddies();
}

const buddyOptions = $('#taskBuddyOptions');
const buddyStatus = $('#taskBuddyStatus');
const buddyRefresh = $('#refreshTaskBuddies');
const buddyAdd = $('#addTaskBuddy');
const buddyDialog = $('#buddyDialog');
let buddySource = '';
let buddyRequest = 0;
let buddyMaximum = 0;

const DEFAULT_PRIORITY_SLOTS = Array.from({ length: 14 }, (_, i) => {
  const h = i + 8;
  return {
    beginTime: `${String(h).padStart(2, '0')}:00`,
    endTime: `${String(h + 1).padStart(2, '0')}:00`,
  };
});
let sitePrioritySlots = null;
let priorityList = ['19:00', '20:00'];
let priorityEdited = false;
let justAddedPriority = '';

function normalizeHM(raw) {
  const m = String(raw || '').trim().match(/^(\d{1,2}):(\d{2})$/);
  if (!m) return null;
  const hh = Number(m[1]);
  const mm = Number(m[2]);
  if (hh < 0 || hh > 23 || mm < 0 || mm > 59) return null;
  return `${String(hh).padStart(2, '0')}:${String(mm).padStart(2, '0')}`;
}

function togglePriorityTime(hm) {
  priorityEdited = true;
  if (priorityList.includes(hm)) {
    priorityList = priorityList.filter(x => x !== hm);
    justAddedPriority = '';
  } else {
    if (priorityList.length >= 24) {
      toast('最多可设置 24 个优先时段');
      return;
    }
    justAddedPriority = hm;
    priorityList = [...priorityList, hm];
  }
  renderPriorityPicker();
}

function renderPriorityPicker() {
  const newlyAdded = justAddedPriority;
  justAddedPriority = '';

  const baseSlots = (sitePrioritySlots && sitePrioritySlots.length)
    ? sitePrioritySlots
    : DEFAULT_PRIORITY_SLOTS;
  const map = new Map();
  for (const slot of baseSlots) {
    const hm = normalizeHM(slot.beginTime);
    if (hm && !map.has(hm)) map.set(hm, slot.endTime || '');
  }
  for (const hm of priorityList) {
    if (!map.has(hm)) map.set(hm, '');
  }
  const orderedSlots = [...map.entries()].sort((a, b) => a[0].localeCompare(b[0]));

  $('#priorityHint').textContent = (sitePrioritySlots && sitePrioritySlots.length)
    ? '已同步该项目开放时段，按点击先后排序'
    : '点击时段按先后顺序排列优先级';
  $('#clearPriority').disabled = priorityList.length === 0;

  const grid = $('#priorityGrid');
  grid.innerHTML = orderedSlots.map(([hm, end]) => {
    const rank = priorityList.indexOf(hm);
    const active = rank !== -1;
    const isNew = active && hm === newlyAdded;
    const tip = end ? `${hm} – ${end}` : hm;
    return (
      `<button type="button" class="time-chip ${active ? 'active' : ''} ${isNew ? 'is-new' : ''}" data-time="${esc(hm)}" title="${esc(tip)}" aria-pressed="${active}">` +
      (active ? `<span class="time-rank">${rank + 1}</span>` : '') +
      `<span>${esc(hm)}</span>` +
      `</button>`
    );
  }).join('');

  grid.querySelectorAll('.time-chip').forEach(btn => {
    btn.onclick = () => togglePriorityTime(btn.dataset.time);
  });

  const seq = $('#prioritySequence');
  if (!priorityList.length) {
    seq.innerHTML = '<span>未指定优先时段（若开启「允许顺延其他空闲时段」，将从早到晚自动抢空场）</span>';
  } else {
    seq.innerHTML =
      `<span>抢场顺序：</span>` +
      priorityList.map((hm, idx) =>
        (idx > 0 ? `<span class="seq-arrow" aria-hidden="true">→</span>` : '') +
        `<button type="button" class="seq-pill ${hm === newlyAdded ? 'is-new' : ''}" data-seq-remove="${esc(hm)}" title="点击移除 ${esc(hm)}">` +
        `<b>${idx + 1}</b><span>${esc(hm)}</span><i aria-hidden="true">×</i>` +
        `</button>`
      ).join('');
    seq.querySelectorAll('[data-seq-remove]').forEach(btn => {
      btn.onclick = () => togglePriorityTime(btn.dataset.seqRemove);
    });
  }
}

$('#clearPriority').onclick = () => {
  priorityEdited = true;
  priorityList = [];
  renderPriorityPicker();
};

$('#toggleCustomTime').onclick = () => {
  const row = $('#customTimeRow');
  row.hidden = !row.hidden;
  if (!row.hidden) $('#customTimeInput').focus();
};

function addCustomPriorityTime() {
  const hm = normalizeHM($('#customTimeInput').value);
  if (!hm) {
    toast('请选择有效的时间（HH:MM）');
    return;
  }
  priorityEdited = true;
  if (!priorityList.includes(hm)) {
    if (priorityList.length >= 24) {
      toast('最多可设置 24 个优先时段');
      return;
    }
    justAddedPriority = hm;
    priorityList = [...priorityList, hm];
  }
  renderPriorityPicker();
}

$('#addCustomTime').onclick = addCustomPriorityTime;
$('#customTimeInput').addEventListener('keydown', e => {
  if (e.key === 'Enter') {
    e.preventDefault();
    addCustomPriorityTime();
  }
});

renderPriorityPicker();

function selectedTaskBuddies() {
  return [...buddyOptions.querySelectorAll('input:checked')].map(input => input.value);
}

function updateBuddyLimit() {
  const atLimit = buddyMaximum > 0 && selectedTaskBuddies().length >= buddyMaximum;
  buddyOptions.querySelectorAll('input').forEach(input => {
    input.disabled = atLimit && !input.checked;
  });
}

async function loadTaskBuddies(force = false) {
  const site = state.loggedIn && state.tree ? (state.taskSite || '') : '';
  const source = site ? state.username + ':' + site : '';
  if (source === buddySource && !force) return;
  if (source !== buddySource) buddyOptions.replaceChildren();
  buddySource = source;

  const id = ++buddyRequest;
  buddyOptions.setAttribute('aria-busy', String(!!site));
  buddyRefresh.hidden = !site;
  buddyRefresh.disabled = !!site;
  buddyAdd.hidden = !site;
  buddyAdd.disabled = true;

  if (!site) {
    sitePrioritySlots = null;
    renderPriorityPicker();
    buddyStatus.textContent = state.loggedIn ? '请选择运动项目' : '登录账号后自动读取常用同伴';
    return;
  }
  buddyStatus.textContent = '正在读取学校平台常用同伴…';

  try {
    const { buddies, minBuddies, maxBuddies, times, limitsKnown } = await api('buddies?siteId=' + encodeURIComponent(site));
    if (id !== buddyRequest) return;
    sitePrioritySlots = Array.isArray(times) && times.length ? times : null;
    if (sitePrioritySlots && !priorityEdited) {
      const validSet = new Set(sitePrioritySlots.map(t => normalizeHM(t.beginTime)).filter(Boolean));
      priorityList = priorityList.filter(hm => validSet.has(hm));
    }
    renderPriorityPicker();

    const previous = new Set(selectedTaskBuddies());
    buddyOptions.replaceChildren();
    buddyMaximum = Math.max(0, Number(maxBuddies) || 0);
    let restored = 0;
    for (const buddy of buddies) {
      const label = document.createElement('label');
      label.className = 'buddy-choice';
      const input = document.createElement('input');
      input.type = 'checkbox';
      input.value = buddy.id;
      if (previous.has(buddy.id) && (!buddyMaximum || restored < buddyMaximum)) {
        input.checked = true;
        restored++;
      }
      const span = document.createElement('span');
      span.textContent = buddy.name;
      label.append(input, span);
      buddyOptions.append(label);
    }
    updateBuddyLimit();
    const limits = [
      minBuddies > 0 ? `至少 ${minBuddies} 位` : '',
      buddyMaximum > 0 ? `最多 ${buddyMaximum} 位` : '',
    ].filter(Boolean).join('，');
    if (!buddies.length) buddyStatus.textContent = '当前账号在学校平台暂无常用同伴';
    else if (!limitsKnown) buddyStatus.textContent = '同伴人数限制将在预约时核对';
    else buddyStatus.textContent = limits ? limits + (minBuddies > 0 ? ' · 未选满时将自动补齐' : '') : '可按需选择同行伙伴';
    buddyAdd.disabled = false;
    return buddies;
  } catch (error) {
    if (id === buddyRequest) buddyStatus.textContent = error.message || '未能读取常用同伴';
  } finally {
    if (id === buddyRequest) {
      buddyOptions.setAttribute('aria-busy', 'false');
      buddyRefresh.disabled = false;
    }
  }
}

buddyOptions.addEventListener('change', updateBuddyLimit);
buddyRefresh.onclick = () => loadTaskBuddies(true);
buddyAdd.onclick = () => {
  $('#buddyError').hidden = true;
  buddyDialog.showModal();
};
buddyDialog.onclose = () => $('#buddyForm').reset();
$('#buddyForm').onsubmit = e => {
  e.preventDefault();
  const name = $('#buddyName').value.trim();
  const uid = $('#buddyUid').value.trim();
  const source = buddySource;
  const before = new Set([...buddyOptions.querySelectorAll('input')].map(i => i.value));
  const error = $('#buddyError');
  error.hidden = true;
  buddyAdd.disabled = true;
  busy($('#saveBuddy'), async () => {
    try {
      await api('buddies', { userUid: uid, checkName: name });
    } catch (err) {
      if (source === buddySource) buddyAdd.disabled = false;
      if (!buddyDialog.open) return toast(err.message);
      error.textContent = err.message;
      error.hidden = false;
      return;
    }
    buddyDialog.close();
    if (source !== buddySource) return toast('已添加同伴');
    const buddies = await loadTaskBuddies(true);
    const added = buddies?.filter(b => !before.has(b.id) && b.name === name);
    if (added?.length !== 1) return toast('已添加同伴，请刷新名单核对');
    const input = [...buddyOptions.querySelectorAll('input')].find(i => i.value === added[0].id);
    if (input.disabled) return toast('已添加同伴，当前场次已选满');
    input.checked = true;
    updateBuddyLimit();
    toast('已添加并选中同伴');
  });
};
$('#refreshTaskVenues').onclick = e => busy(e.currentTarget, async () => {
  if (!state.loggedIn) {
    openLoginDialog();
    return;
  }
  await loadVenues();
  await loadTaskBuddies(true);
  toast('已刷新场馆与项目时段');
});

function planTime(value) {
  if (!value) return '—';
  return new Intl.DateTimeFormat('zh-CN', {
    timeZone: 'Asia/Shanghai',
    month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
    hour12: false,
  }).format(new Date(value));
}

function updateSchedulePreview() {
  const value = $('#runAt').value;
  const el = $('#schedulePreview');
  if (!value) {
    el.hidden = true;
    return;
  }
  const open = new Date(value + '+08:00');
  const lead = Number($('#loginLead').value) * 60000;
  if (!Number.isFinite(open.getTime()) || !Number.isFinite(lead)) {
    el.hidden = true;
    return;
  }
  const loginTime = planTime(new Date(open.getTime() - lead).toISOString());
  const openTime = planTime(open.toISOString());
  el.hidden = false;
  el.innerHTML =
    `<span>提前登录：<b>${esc(loginTime)}</b></span>` +
    `<span aria-hidden="true">→</span>` +
    `<span>准点刷新预约：<b>${esc(openTime)}</b></span>`;
}

function syncTaskDate(now = new Date()) {
  const date = $('#taskDate');
  const runAt = $('#runAt');
  const today = schoolDate(now);
  date.min = today;
  if (date.dataset.edited || runAt.dataset.edited) return;

  const opening = new Date(today + 'T08:00:00+08:00');
  date.value = now < opening ? today : shiftDate(today, 1);
  runAt.value = date.value + 'T08:00:00';
  updateSchedulePreview();
}

$('#runAt').oninput = () => { $('#runAt').dataset.edited = '1'; };
$('#taskDate').oninput = () => { $('#taskDate').dataset.edited = '1'; };
$('#taskDate').onchange = () => {
  if (!$('#runAt').dataset.edited) $('#runAt').value = $('#taskDate').value + 'T08:00:00';
  updateSchedulePreview();
};
$('#taskForm').addEventListener('input', updateSchedulePreview);
syncTaskDate();

$('#taskForm').onsubmit = async e => {
  e.preventDefault();
  await busy(e.submitter, async () => {
    if (!state.loggedIn) throw Error('请先登录账号');
    if (!state.tree || !state.taskSite) throw Error('请先选择运动项目');
    if (buddyOptions.getAttribute('aria-busy') === 'true') throw Error('正在读取常用同伴，请稍候');
    await api('tasks', {
      siteId: state.taskSite,
      date: $('#taskDate').value,
      runAt: $('#runAt').value,
      loginLeadSeconds: Number($('#loginLead').value) * 60,
      refreshWindowSeconds: Number($('#refreshWindow').value),
      refreshIntervalSeconds: Number($('#refreshInterval').value),
      priority: [...priorityList],
      buddyIds: selectedTaskBuddies(),
      flexible: $('#flexible').checked,
      pay: $('#taskPay').checked,
      daily: $('#daily').checked,
    });
    toast('抢场计划已创建，到点将自动登录执行');
    await refreshRecords();
  });
};

function phaseBadge(phase) {
  if (phase === 'completed') return { cls: 'badge badge-success', text: '已完成' };
  if (phase === 'failed') return { cls: 'badge badge-danger', text: '执行失败' };
  if (phase === 'missed') return { cls: 'badge badge-danger', text: '已错过' };
  if (phase === 'uncertain') return { cls: 'badge badge-warning', text: '结果待核对' };
  if (phase === 'cancelled') return { cls: 'badge', text: '已取消' };
  if (phase === 'refreshing' || phase === 'submitting' || phase === 'captcha') {
    return { cls: 'badge badge-warning', text: '抢场执行中' };
  }
  if (phase === 'logging_in' || phase === 'preparing') {
    return { cls: 'badge badge-brand', text: '准备中' };
  }
  return { cls: 'badge badge-brand', text: '等待执行' };
}

const planActions = {
  cancel: ['取消计划', 'ghost', '已取消该预约计划'],
  restore: ['恢复计划', 'secondary', '已按原设置恢复计划'],
  delete: ['删除计划', 'danger-ghost', '已永久删除计划'],
};

function planButtons(t) {
  if (t.phase === 'submitting') return '';
  const actions = ['delete'];
  if (t.canCancel) actions.unshift('cancel');
  if (t.canRestore) actions.unshift('restore');
  const expired = t.phase === 'cancelled' && t.canRestore === false;
  return (expired ? '<div class="helper-text">原放场时间已过，请重新创建计划。</div>' : '') +
    '<div class="record-actions">' + actions.map(action => {
      const [label, style] = planActions[action];
      return `<button type="button" class="btn btn-${style} btn-xs" data-plan-action="${action}" data-id="${esc(t.id)}">${label}</button>`;
    }).join('') + '</div>';
}

function bindPlanActions(list, tasks) {
  list.querySelectorAll('[data-plan-action]').forEach(b => {
    b.onclick = () => {
      const { planAction: action, id } = b.dataset;
      const t = tasks.find(item => item.id === id);
      const label = `${t.date} · ${t.siteName}`;
      if (action === 'delete' && !confirm(`永久删除「${label}」计划？删除后无法恢复，已有订单和执行记录会保留。`)) return;
      if (action === 'restore' && !confirm(`恢复「${label}」计划？将按原设置自动预约。${t.daily ? '每天重复，已过的放场时间顺延至下一次。' : ''}`)) return;
      busy(b, async () => {
        await api('tasks/' + action, { id });
        toast(planActions[action][2]);
        await refreshRecords();
      });
    };
  });
}

function renderPlans(tasks) {
  $('#planCountBadge').textContent = String(tasks.length);
  const activeCount = tasks.filter(t => ACTIVE_PHASES.has(t.phase)).length;
  const navBadge = $('#navTaskBadge');
  navBadge.textContent = String(activeCount);
  navBadge.hidden = activeCount === 0;
  syncNavIndicator();

  if (!tasks.length) {
    $('#taskList').innerHTML = '<div class="empty-state compact"><p>暂无定时预约计划</p></div>';
    return;
  }

  $('#taskList').innerHTML = tasks.map(t => {
    const countdown = t.phase === 'pending_login' ? t.loginAt : t.phase === 'waiting_open' ? t.runAt : null;
    const badge = phaseBadge(t.phase);
    return (
      `<div class="record-card">` +
      `<div class="record-top">` +
      `<div class="record-title"><span>${esc(t.siteName)}</span>` +
      `<span class="badge ${t.pay ? 'badge-success' : ''}">免费订单自动支付${t.pay ? '已开启' : '已关闭'}</span>` +
      (t.daily ? `<span class="badge">每天重复</span>` : '') +
      `</div>` +
      `<span class="${badge.cls}">${esc(badge.text)}</span>` +
      `</div>` +
      `<div class="record-meta">` +
      `<span>${esc(t.venueName || '场馆')} · 预约 ${esc(t.date)}</span>` +
      `<span>优先：${esc((t.priority || []).join(' → ') || '全部空闲时段')}${t.flexible ? '（允许顺延）' : ''}</span>` +
      `</div>` +
      `<div class="plan-times">` +
      `<div><span>提前登录</span><b>${esc(planTime(t.loginAt))}</b></div>` +
      `<div><span>开放抢场</span><b>${esc(planTime(t.runAt))}</b></div>` +
      `</div>` +
      `<div class="plan-status-bar">` +
      `<span>${esc(t.status)}</span>` +
      (countdown ? `<span class="plan-countdown" data-countdown="${esc(countdown)}"></span>` : '') +
      `</div>` +
      (t.lastMessage ? `<div class="helper-text">${esc(t.lastMessage)}</div>` : '') +
      (t.lastResult && t.daily ? `<div class="helper-text">上次结果：${esc(t.lastResult)}</div>` : '') +
      planButtons(t) +
      `</div>`
    );
  }).join('');

  bindPlanActions($('#taskList'), tasks);
  updateCountdowns();
}

function updateCountdowns() {
  $$('[data-countdown]').forEach(el => {
    const seconds = Math.max(0, Math.ceil((new Date(el.dataset.countdown) - Date.now()) / 1000));
    const hours = Math.floor(seconds / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    const secs = seconds % 60;
    el.textContent = seconds
      ? `倒计时 ${hours ? hours + 'h ' : ''}${String(minutes).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`
      : '即将触发';
  });
}
setInterval(() => {
  updateCountdowns();
  // 页面跨过放场时间时，只更新尚未手动修改的默认日期和时间。
  const runAt = $('#runAt');
  if (!$('#tasks').hidden && !runAt.dataset.edited && !$('#taskDate').dataset.edited &&
      Date.now() >= Date.parse(runAt.value + '+08:00')) syncTaskDate();
}, 1000);

/* ==================== History & Records ==================== */
function historyBadge(status) {
  if (status === 'cancelled') return { cls: 'badge', text: '已取消' };
  if (status === 'cancel_pending') return { cls: 'badge badge-warning', text: '取消待核对' };
  if (status === 'paid') return { cls: 'badge badge-success', text: '预约成功' };
  if (status === 'unpaid') return { cls: 'badge badge-warning', text: '待支付' };
  if (status === 'paying') return { cls: 'badge badge-warning', text: '支付中' };
  if (status === 'unknown') return { cls: 'badge badge-warning', text: '结果待核对' };
  if (status === 'info') return { cls: 'badge badge-brand', text: '运行日志' };
  return { cls: 'badge badge-danger', text: '未完成' };
}

function renderHistory(history) {
  const countBadge = $('#historyCountBadge');
  if (history.length) {
    countBadge.textContent = `${history.length} 条`;
    countBadge.hidden = false;
  } else {
    countBadge.hidden = true;
  }

  const list = $('#historyList');
  if (!history.length) {
    list.className = 'empty-state compact';
    list.innerHTML = '<p>暂无执行记录</p>';
    return;
  }

  list.className = 'record-stack';
  list.innerHTML = history.map(x => {
    const b = historyBadge(x.status);
    const needSchoolPay = x.paymentUrl && x.status === 'unpaid';
    const canZeroPay = x.tradeNo && x.status === 'unpaid' && !(Number(x.amount) > 0);
    const pending = x.status === 'cancel_pending';
    const upcoming = !x.reservationDate || x.reservationDate > schoolDate() ||
      (x.reservationDate === schoolDate() && (!x.startTime || x.startTime.slice(0, 5) > currentSchoolHM()));
    const canCancel = x.tradeNo && (pending || (upcoming && ['paid', 'unpaid'].includes(x.status)));
    const session = [x.venueName, x.siteName, x.spaceName, x.reservationDate,
      x.startTime && `${x.startTime}–${x.endTime || ''}`].filter(Boolean).join(' · ');
    return (
      `<div class="record-card">` +
      `<div class="record-top">` +
      `<span class="record-title">${esc(x.message)}</span>` +
      `<span class="${b.cls}">${esc(b.text)}</span>` +
      `</div>` +
      (session && x.tradeNo ? `<div>${esc(session)}</div>` : '') +
      `<div class="record-meta">` +
      `<span>时间：${esc(x.at)}</span>` +
      (x.tradeNo ? `<span>订单号：${esc(x.tradeNo)}</span>` : '') +
      (x.amount !== undefined && x.amount !== '' ? `<span>金额：¥ ${esc(x.amount)}</span>` : '') +
      `</div>` +
      ((needSchoolPay || canZeroPay || canCancel)
        ? `<div class="record-actions">` +
          (needSchoolPay ? `<a class="btn btn-secondary btn-xs" href="${esc(x.paymentUrl)}" target="_blank" rel="noopener">前往学校平台支付 ↗</a>` : '') +
          (canZeroPay ? `<button type="button" class="btn btn-primary btn-xs" data-pay="${esc(x.id)}">确认免费订单</button>` : '') +
          (canCancel ? `<button type="button" class="btn btn-danger-ghost btn-xs" data-cancel-order="${esc(x.id)}">${pending ? '核对取消结果' : '取消预约'}</button>` : '') +
          `</div>`
        : '') +
      `</div>`
    );
  }).join('');

  list.querySelectorAll('[data-pay]').forEach(b => {
    b.onclick = () => busy(b, async () => {
      const r = await api('pay', { recordId: b.dataset.pay });
      toast(r.message);
      await refreshRecords();
    });
  });
  list.querySelectorAll('[data-cancel-order]').forEach(b => {
    b.onclick = () => busy(b, async () => {
      const recordId = b.dataset.cancelOrder;
      const info = await api('orders/cancel-preview', { recordId });
      if (info.cancelled || info.schoolOnly) return showCancelResult(info, b);
      const dialog = $('#cancelOrderDialog');
      $('#cancelPlace').textContent = info.place;
      $('#cancelPeriod').textContent = info.period;
      $('#cancelNumber').textContent = `订单号 ${info.tradeNo}`;
      $('#cancelDeadline').textContent = `取消截止 ${info.deadline.slice(0, 16).replace('T', ' ')}`;
      $('#cancelTip').hidden = !info.tip;
      $('#cancelTip').textContent = info.tip;
      $('#confirmCancelOrder').onclick = () => {
        dialog.close();
        busy(b, async () => {
          const result = await api('orders/cancel', { recordId, confirmation: info.confirmation });
          await showCancelResult(result, b);
        });
      };
      dialog.showModal();
    });
  });
}

async function showCancelResult(result, button) {
  if (result.schoolOnly) {
    const link = document.createElement('a');
    link.className = 'btn btn-secondary btn-xs';
    link.href = 'https://ggtypt.nju.edu.cn/venue/orders';
    link.target = '_blank';
    link.rel = 'noopener';
    link.textContent = '前往学校核对或退订 ↗';
    button.replaceWith(link);
    toast('请在学校预约记录中核对订单或办理退款');
    return;
  }
  toast(result.cancelled ? '预约已取消' : '取消结果待核对，请勿重复提交');
  await refreshRecords();
  if (result.cancelled && state.day && !state.selection) queryDay();
}

async function refreshRecords() {
  if (!state.loggedIn) return;
  const r = await api('records');
  renderHistory(r.history || []);
  renderPlans(r.tasks || []);
}

$('#refreshHistory').onclick = e => busy(e.currentTarget, refreshRecords);
setInterval(() => {
  if (state.loggedIn && !$('#tasks').hidden) refreshRecords().catch(() => {});
}, 3000);

/* ==================== Settings & Notifications ==================== */
function applyNotificationSettings(value) {
  $('#serverchanEnabled').checked = !!value.serverchanEnabled;
  $('#astrbotEnabled').checked = !!value.astrbotEnabled;
  $('#sendKey').value = '';
  $('#astrbotUrl').value = '';
  $('#sendKey').placeholder = value.hasSendKey ? '密钥已加密保存，留空保持不变' : '填写 SCT 开头的 SendKey';
  $('#astrbotUrl').placeholder = value.hasAstrbotUrl ? '地址已加密保存，留空保持不变' : '粘贴插件生成的完整 /api/v1/venue/... 地址';
  $('#serverchanKeyBadge').hidden = !value.hasSendKey;
  $('#astrbotUrlBadge').hidden = !value.hasAstrbotUrl;
  $('#clearSendKey').checked = false;
  $('#clearAstrbotUrl').checked = false;
}

function deliveryBadge(status) {
  if (status === 'sent') return { cls: 'badge badge-success', text: '已提交' };
  if (status === 'failed') return { cls: 'badge badge-danger', text: '发送失败' };
  if (status === 'sending') return { cls: 'badge badge-warning', text: '提交中' };
  return { cls: 'badge badge-brand', text: '等待发送' };
}

function renderNotificationRecords(rows) {
  if (!rows || !rows.length) {
    $('#notificationList').innerHTML = '<div class="empty-state compact"><p>暂无通知发送记录</p></div>';
    return;
  }
  $('#notificationList').innerHTML = rows.map(row => {
    const b = deliveryBadge(row.status);
    return (
      `<div class="record-card">` +
      `<div class="record-top">` +
      `<span class="record-title">${row.channel === 'astrbot' ? 'AstrBot 抢场通道' : 'Server 酱推送'}</span>` +
      `<span class="${b.cls}">${esc(b.text)}</span>` +
      `</div>` +
      `<div class="record-meta">` +
      `<span>更新时间：${esc(planTime(new Date(row.updatedAt * 1000).toISOString()))}</span>` +
      `<span>尝试 ${esc(row.attempts)} 次</span>` +
      `</div>` +
      (row.error ? `<div class="helper-text">${esc(row.error)}</div>` : '') +
      (row.status === 'failed'
        ? `<div class="record-actions"><button type="button" class="btn btn-ghost btn-xs" data-retry-delivery="${esc(row.id)}">重试发送</button></div>`
        : '') +
      `</div>`
    );
  }).join('');

  $('#notificationList').querySelectorAll('[data-retry-delivery]').forEach(b => {
    b.onclick = () => busy(b, async () => {
      await api('settings/retry', { id: b.dataset.retryDelivery });
      await refreshNotificationRecords();
      toast('通知已重新加入发送队列');
    });
  });
}

async function loadSettings() {
  const r = await api('settings');
  $('#savedAccount').textContent = r.account.username;
  applyNotificationSettings(r.settings);
  renderNotificationRecords(r.deliveries);
}

async function refreshNotificationRecords() {
  if (!state.loggedIn) return;
  const r = await api('settings');
  renderNotificationRecords(r.deliveries);
}

async function saveNotificationSettings() {
  const r = await api('settings', {
    serverchanEnabled: $('#serverchanEnabled').checked,
    sendKey: $('#sendKey').value,
    clearSendKey: $('#clearSendKey').checked,
    astrbotEnabled: $('#astrbotEnabled').checked,
    astrbotUrl: $('#astrbotUrl').value,
    clearAstrbotUrl: $('#clearAstrbotUrl').checked,
  });
  applyNotificationSettings(r.settings);
}

$('#settingsForm').onsubmit = e => {
  e.preventDefault();
  busy(e.submitter, async () => {
    await saveNotificationSettings();
    toast('通知设置已加密保存');
  });
};

$$('[data-test-notification]').forEach(b => {
  b.onclick = () => busy(b, async () => {
    await saveNotificationSettings();
    const r = await api('settings/test', { channel: b.dataset.testNotification });
    toast(r.message);
    await refreshNotificationRecords();
  });
});

$('#refreshNotifications').onclick = e => busy(e.currentTarget, refreshNotificationRecords);

$('#changeAccount').onclick = () => {
  $('#username').value = state.loggedIn ? $('#savedAccount').textContent : '';
  $('#password').value = '';
  openLoginDialog();
};

$('#logoutAccount').onclick = e => busy(e.currentTarget, async () => {
  await api('logout', {});
  location.reload();
});

$('#forgetAccount').onclick = e => {
  if (!confirm('确认删除本机保存的此账号、待执行计划及通知密钥？该操作不可撤销。')) return;
  busy(e.currentTarget, async () => {
    await api('account/forget', {});
    location.reload();
  });
};

setInterval(() => {
  if (state.loggedIn && !$('#settings').hidden) refreshNotificationRecords().catch(() => {});
}, 3000);

/* ==================== Initial Bootstrap ==================== */
api('status')
  .then(async r => {
    setAccount(r.username);
    if (r.loggedIn) {
      await loadVenues();
      refreshRecords().catch(() => {});
    }
  })
  .catch(e => toast(e.message));
