'use strict';
const $ = id => document.getElementById(id);
const KEY_STORAGE = 'hbs_vault_key_v1';
const FAV_STORAGE = 'hbs_fav_overrides_v1';
const PBKDF2_ITERATIONS = 210000;

let state = null;
let currentNote = null;
let filterCategory = '';
let filterTag = '';
let filterFavorite = false;
let filterArchive = false;
let queryTimer = null;
let toastTimer = null;
let encryptedVault = null;

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}

function toast(text) {
  const node = $('toast');
  node.textContent = text;
  node.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { node.hidden = true; }, 1800);
}

function loadFavOverrides() {
  try { return JSON.parse(localStorage.getItem(FAV_STORAGE) || '{}'); } catch { return {}; }
}

function saveFavOverride(id, value) {
  const map = loadFavOverrides();
  map[id] = value;
  try { localStorage.setItem(FAV_STORAGE, JSON.stringify(map)); } catch {}
}

function b64Encode(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function b64Decode(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

async function fetchVault(fresh = false) {
  const url = fresh ? './vault.bin?fresh=' + Date.now() : './vault.bin';
  const res = await fetch(url);
  if (!res.ok) throw new Error('无法读取加密资料库（状态 ' + res.status + '）');
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.length < 48 || buf[0] !== 0x48 || buf[1] !== 0x42 || buf[2] !== 0x53 || buf[3] !== 0x31) {
    throw new Error('加密资料库格式无效。');
  }
  return buf;
}

async function deriveAesKey(passphrase, salt) {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    baseKey,
    256
  );
  return new Uint8Array(bits);
}

async function decryptVaultBytes(vaultBytes, rawKeyBytes) {
  const iv = vaultBytes.subarray(20, 32);
  const ciphertext = vaultBytes.subarray(32);
  const aesKey = await crypto.subtle.importKey('raw', rawKeyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
  const compressed = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, ciphertext);
  const ds = new DecompressionStream('gzip');
  const stream = new Blob([compressed]).stream().pipeThrough(ds);
  const jsonText = await new Response(stream).text();
  return JSON.parse(jsonText);
}

function applyVaultData(data) {
  const favs = loadFavOverrides();
  for (const n of data.notes) {
    n.tags = n.tags || [];
    n.category = n.category || '未分类';
    if (Object.prototype.hasOwnProperty.call(favs, n.id)) n.favorite = !!favs[n.id];
  }
  state = data;
  $('syncStamp').textContent = data.updatedAt ? '同步于 ' + data.updatedAt.slice(0, 10) : '离线就绪';
  updateCounts();
  refresh();
}

function categoryNames() {
  if (!state) return [];
  return [...new Set([...(state.categories || []), ...state.notes.map(n => n.category), '未分类'])]
    .filter(Boolean)
    .sort((a, b) => a.localeCompare(b, 'zh'));
}

function updateCounts() {
  if (!state) return;
  const active = state.notes.filter(n => !n.archived);
  $('totalCount').textContent = active.length;
  $('favoriteCount').textContent = active.filter(n => n.favorite).length;
  $('categoryCount').textContent = categoryNames().length;
}

/* Exact port of Library.cs Terms / Score / Snippet / Search */
function parseTerms(query) {
  const matches = (query || '').toLowerCase().match(/[a-z0-9_]+|[\u4e00-\u9fff]+/g);
  return matches ? [...new Set(matches)].filter(Boolean) : [];
}

function scoreText(text, terms) {
  const lower = (text || '').toLowerCase();
  let s = 0;
  for (const term of terms) {
    const at = lower.indexOf(term);
    if (at >= 0) s += term.length + (at < 120 ? 1 : 0);
  }
  return s;
}

function previewText(value, max) {
  const clean = (value || '').replace(/\s+/g, ' ').trim();
  return clean.length <= max ? clean : clean.slice(0, max) + '…';
}

function makeSnippet(text, terms, length = 160) {
  const raw = text || '';
  const lower = raw.toLowerCase();
  let best = Infinity;
  for (const t of terms) {
    const pos = lower.indexOf(t);
    if (pos >= 0 && pos < best) best = pos;
  }
  const start = best === Infinity ? 0 : Math.max(0, best - 40);
  return previewText(raw.slice(start, start + length), length);
}

function searchNotes(query, category, favorites, archived) {
  const terms = parseTerms(query);
  let list = state.notes.filter(x => !!x.archived === archived && (!category || x.category === category) && (!favorites || x.favorite));
  if ((query || '').trim() !== '') {
    if (terms.length === 0) return [];
    list = list.filter(x => {
      const fields = [x.title, x.category, (x.tags || []).join(' '), x.summary, x.body].map(v => (v || '').toLowerCase());
      return terms.every(term => fields.some(f => f.includes(term)));
    });
  }
  return list.map(x => ({
    note: x,
    score: terms.length === 0 ? 1 :
      scoreText(x.title, terms) * 5 +
      scoreText((x.tags || []).join(' '), terms) * 3 +
      scoreText(x.category, terms) * 3 +
      scoreText(x.summary, terms) * 2 +
      scoreText(x.body, terms),
    excerpt: makeSnippet(x.body, terms, 160)
  })).sort((a, b) => b.score - a.score || a.note.title.localeCompare(b.note.title, 'zh'));
}

function renderCategories(matches) {
  const cats = categoryNames();
  const allBtn = el('button', filterCategory === '' ? 'active' : '', '全部 ' + matches.length);
  allBtn.type = 'button';
  allBtn.onclick = () => { filterCategory = ''; refresh(); };
  $('categories').replaceChildren(allBtn, ...cats.map(c => {
    const count = matches.filter(m => m.note.category === c).length;
    const b = el('button', filterCategory === c ? 'active' : '', c + ' ' + count);
    b.type = 'button';
    b.onclick = () => { filterCategory = c; refresh(); };
    return b;
  }));
  const hasQuery = $('query').value.trim().length > 0;
  $('listTitle').firstChild.textContent = hasQuery ? '搜索结果 ' : filterArchive ? '归档资料 ' : filterFavorite ? '我的收藏 ' : '我的方案库 ';
  for (const [id, on] of [['navLibrary', !filterFavorite && !filterArchive], ['navFavorites', filterFavorite], ['navArchive', filterArchive]]) {
    $(id).classList.toggle('active', on);
  }
}

function refresh() {
  if (!state) return;
  const query = $('query').value.trim();
  $('clearQuery').hidden = !query;
  const allMatches = searchNotes(query, '', filterFavorite, filterArchive)
    .filter(m => !filterTag || m.note.tags.includes(filterTag));
  renderCategories(allMatches);

  const filtered = allMatches.filter(m => !filterCategory || m.note.category === filterCategory);
  if (!query) {
    const byTitle = $('sort').value === 'title';
    filtered.sort((a, b) => byTitle
      ? a.note.title.localeCompare(b.note.title, 'zh')
      : (b.note.updated || '').localeCompare(a.note.updated || ''));
  }

  $('cards').replaceChildren(...filtered.map(renderCard));
  $('resultCount').textContent = filtered.length + ' 份';
  $('empty').hidden = filtered.length > 0;
  $('emptyTitle').textContent = query ? '没有找到相关方案' : (filterFavorite ? '暂无收藏方案' : '当前分类暂无资料');
  $('emptyText').textContent = query ? '换个关键词，或点击搜索框右侧 × 清空筛选。' : '切换到其他分类查看方案。';
  $('activeTag').hidden = !filterTag;
  $('activeTag').textContent = '标签：' + filterTag + ' ×';
}

function renderCard({ note: n, excerpt }) {
  const c = el('article', 'solution-card');
  c.tabIndex = 0;
  c.setAttribute('role', 'button');
  c.dataset.noteId = n.id;

  const top = el('div', 'card-top');
  top.append(el('span', 'card-type', n.category));
  const fav = el('button', 'favorite' + (n.favorite ? ' on' : ''), n.favorite ? '★' : '☆');
  fav.type = 'button';
  fav.setAttribute('aria-label', n.favorite ? '取消收藏' : '收藏方案');
  fav.onclick = e => {
    e.stopPropagation();
    n.favorite = !n.favorite;
    saveFavOverride(n.id, n.favorite);
    updateCounts();
    refresh();
    toast(n.favorite ? '已加入本机收藏' : '已取消收藏');
  };
  top.append(fav);

  const summary = ($('query').value.trim() ? excerpt : (n.summary || excerpt)) || '点击查看详细正文。';
  c.append(top, el('h3', '', n.title), el('p', 'summary', summary));

  if (n.tags && n.tags.length) {
    const tags = el('div', 'tags');
    for (const t of n.tags.slice(0, 5)) {
      const b = el('button', '', t);
      b.type = 'button';
      b.onclick = e => { e.stopPropagation(); filterTag = t; refresh(); };
      tags.append(b);
    }
    c.append(tags);
  }
  if (n.warning) c.append(el('p', 'card-warning', n.warning));

  const foot = el('div', 'card-bottom');
  foot.append(el('span', '', (n.updated || '').slice(0, 10)), el('b', '', '阅读全文 →'));
  c.append(foot);

  c.onclick = () => openNote(n.id, true);
  c.onkeydown = e => {
    if (e.target === c && (e.key === 'Enter' || e.key === ' ')) {
      e.preventDefault();
      openNote(n.id, true);
    }
  };
  return c;
}

async function copyText(text, btn, okLabel = '已复制', resetLabel = '复制正文') {
  if (!text) { toast('暂无可复制内容'); return; }
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = el('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.append(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }
  if (btn) {
    btn.textContent = okLabel;
    setTimeout(() => { btn.textContent = resetLabel; }, 1500);
  }
  toast('已复制到剪贴板');
}

function inlineFormat(node, text) {
  const pattern = /(\*\*([^*]+)\*\*|`([^`]+)`)/g;
  let at = 0, m;
  while ((m = pattern.exec(text))) {
    node.append(document.createTextNode(text.slice(at, m.index)));
    node.append(el(m[2] ? 'strong' : 'code', '', m[2] || m[3]));
    at = pattern.lastIndex;
  }
  node.append(document.createTextNode(text.slice(at)));
}

function renderCodeBlock(lang, codeText) {
  const wrap = el('div', 'code-block');
  const bar = el('div', 'code-bar');
  bar.append(el('span', '', lang || '提示词 / 代码'));
  const copyBtn = el('button', '', '复制此段');
  copyBtn.type = 'button';
  copyBtn.onclick = () => copyText(codeText, copyBtn, '✓ 已复制', '复制此段');
  bar.append(copyBtn);
  wrap.append(bar, el('pre', '', codeText));
  return wrap;
}

function renderMarkdown(target, text) {
  target.replaceChildren();
  const lines = (text || '').replace(/\r/g, '').split('\n');
  let inCode = false, codeLang = '', buffer = [];
  for (const line of lines) {
    if (line.startsWith('```')) {
      if (inCode) {
        target.append(renderCodeBlock(codeLang, buffer.join('\n')));
        buffer = [];
        codeLang = '';
      } else {
        codeLang = line.slice(3).trim();
      }
      inCode = !inCode;
      continue;
    }
    if (inCode) { buffer.push(line); continue; }
    if (!line.trim()) continue;
    const h = /^(#{1,3})\s+(.+)/.exec(line);
    const list = /^\s*(?:[-*]|\d+\.)\s+(.+)/.exec(line);
    const n = el(h ? 'h' + h[1].length : 'p', list ? 'list-line' : '');
    inlineFormat(n, h ? h[2] : list ? list[1] : line);
    target.append(n);
  }
  if (buffer.length) target.append(renderCodeBlock(codeLang, buffer.join('\n')));
}

function showView(viewName) {
  $('libraryPage').hidden = viewName !== 'library';
  $('detailPage').hidden = viewName !== 'detail';
  window.scrollTo(0, 0);
}

function openNote(id, pushHistory = false) {
  const note = state?.notes.find(n => n.id === id);
  if (!note) return;
  currentNote = note;
  $('detailTitle').textContent = note.title;
  $('detailSummary').textContent = note.summary || '';
  $('detailSummary').hidden = !note.summary;
  $('detailCategory').textContent = note.category;
  $('detailDate').textContent = '创建 ' + (note.created || '').slice(0, 10) + ' · 更新 ' + (note.updated || '').slice(0, 10);
  $('detailTags').replaceChildren(...(note.tags || []).map(t => el('span', '', t)));
  $('detailFavorite').textContent = note.favorite ? '★ 已收藏' : '☆ 收藏';
  $('detailWarning').hidden = !note.warning;
  $('detailWarning').textContent = note.warning || '';
  renderMarkdown($('detailBody'), note.body || '该资料暂无提取正文。');
  showView('detail');
  if (pushHistory) history.pushState({ noteId: id }, '', '#note-' + id);
}

function showLibrary(favorite = false, archive = false) {
  filterFavorite = favorite;
  filterArchive = archive;
  filterCategory = '';
  filterTag = '';
  currentNote = null;
  showView('library');
  refresh();
}

function lockVault() {
  state = null;
  currentNote = null;
  try { localStorage.removeItem(KEY_STORAGE); } catch {}
  $('passphrase').value = '';
  $('lockError').hidden = true;
  $('appShell').hidden = true;
  $('lockScreen').hidden = false;
  $('passphrase').focus();
}

async function tryAutoUnlock() {
  let saved = null;
  try { saved = localStorage.getItem(KEY_STORAGE); } catch {}
  if (!saved) return false;
  try {
    const parsed = JSON.parse(saved);
    encryptedVault = encryptedVault || await fetchVault(false);
    const saltHex = Array.from(encryptedVault.subarray(4, 20)).map(b => b.toString(16).padStart(2, '0')).join('');
    if (parsed.salt !== saltHex) return false;
    const data = await decryptVaultBytes(encryptedVault, b64Decode(parsed.key));
    $('lockScreen').hidden = true;
    $('appShell').hidden = false;
    applyVaultData(data);
    return true;
  } catch {
    try { localStorage.removeItem(KEY_STORAGE); } catch {}
    return false;
  }
}

$('unlockForm').onsubmit = async e => {
  e.preventDefault();
  if (!window.crypto?.subtle) {
    $('lockError').textContent = '当前环境未启用安全加密接口（请通过 HTTPS 网址或 localhost 访问）。';
    $('lockError').hidden = false;
    return;
  }
  const pass = $('passphrase').value;
  const btn = $('unlockBtn');
  btn.disabled = true;
  btn.textContent = '正在解密…';
  $('lockError').hidden = true;
  try {
    encryptedVault = encryptedVault || await fetchVault(false);
    const salt = encryptedVault.subarray(4, 20);
    const rawKey = await deriveAesKey(pass, salt);
    const data = await decryptVaultBytes(encryptedVault, rawKey);
    if ($('rememberKey').checked) {
      const saltHex = Array.from(salt).map(b => b.toString(16).padStart(2, '0')).join('');
      try { localStorage.setItem(KEY_STORAGE, JSON.stringify({ salt: saltHex, key: b64Encode(rawKey) })); } catch {}
    } else {
      try { localStorage.removeItem(KEY_STORAGE); } catch {}
    }
    $('passphrase').value = '';
    $('lockScreen').hidden = true;
    $('appShell').hidden = false;
    applyVaultData(data);
  } catch (err) {
    $('lockError').textContent = err.name === 'OperationError' ? '口令不正确，请重新输入。' : (err.message || '解密失败');
    $('lockError').hidden = false;
  } finally {
    btn.disabled = false;
    btn.textContent = '解锁方案库';
  }
};

$('brand').onclick = $('navLibrary').onclick = () => showLibrary(false, false);
$('navFavorites').onclick = () => showLibrary(true, false);
$('navArchive').onclick = () => showLibrary(false, true);
$('backLibrary').onclick = () => {
  if (location.hash.startsWith('#note-')) history.back();
  else { showView('library'); refresh(); }
};
window.addEventListener('popstate', () => {
  const m = /^#note-(.+)$/.exec(location.hash);
  if (m && state) openNote(m[1], false);
  else if (state) { showView('library'); refresh(); }
});

$('query').oninput = () => { clearTimeout(queryTimer); queryTimer = setTimeout(refresh, 160); };
$('query').onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); refresh(); } };
$('clearQuery').onclick = () => { $('query').value = ''; refresh(); $('query').focus(); };
$('searchButton').onclick = refresh;
$('sort').onchange = refresh;
$('activeTag').onclick = () => { filterTag = ''; refresh(); };

$('detailFavorite').onclick = () => {
  if (!currentNote) return;
  currentNote.favorite = !currentNote.favorite;
  saveFavOverride(currentNote.id, currentNote.favorite);
  $('detailFavorite').textContent = currentNote.favorite ? '★ 已收藏' : '☆ 收藏';
  updateCounts();
  toast(currentNote.favorite ? '已加入本机收藏' : '已取消收藏');
};
$('detailCopy').onclick = e => copyText(currentNote?.body, e.currentTarget);
$('articleCopy').onclick = e => copyText(currentNote?.body, e.currentTarget);
$('lockBtn').onclick = lockVault;

$('syncBtn').onclick = async () => {
  const btn = $('syncBtn');
  btn.disabled = true;
  btn.textContent = '更新中…';
  try {
    const nextVault = await fetchVault(true);
    encryptedVault = nextVault;
    if (!(await tryAutoUnlock())) {
      toast('发现新加密包，请重新输入口令解锁');
      lockVault();
    } else {
      toast('已同步最新资料库');
    }
  } catch {
    toast('当前处于离线或未连上 GitHub，继续使用本机缓存');
  } finally {
    btn.disabled = false;
    btn.textContent = '↻ 更新';
  }
};

if ('serviceWorker' in navigator && location.protocol.startsWith('http')) {
  navigator.serviceWorker.register('./sw.js').catch(() => {});
}

tryAutoUnlock();
