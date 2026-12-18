'use strict';
/* ふたりの家計簿 — GitHub Pages で配信し、データは非公開リポジトリの JSON に保存する */

const API = 'https://api.github.com';
const LS_CONN = 'kakeibo.conn';
const LS_ME = 'kakeibo.me';      // 前回ログインした人（ログイン画面の初期選択だけに使う）
const LS_AUTH = 'kakeibo.auth';  // ログイン状態 {m, hash}
const MEMBERS = ['a', 'b'];
const DEFAULT_START_DAY = 16;
const PBKDF2_ITER = 150000;
const MIN_PASS = 4;
const RATIO_ERR = '按分の比率を入れてください。両方0にはできません';

/* ストレージが使えない環境でも止まらないように */
const store = {
  get(k) { try { return localStorage.getItem(k) ?? sessionStorage.getItem(k); } catch (_) { return null; } },
  set(k, v, session) { try { (session ? sessionStorage : localStorage).setItem(k, v); } catch (_) { /* ignore */ } },
  del(k) { try { localStorage.removeItem(k); sessionStorage.removeItem(k); } catch (_) { /* ignore */ } },
};

const state = {
  conn: null,        // {owner, repo, path, token}
  data: null,
  sha: null,
  period: null,      // 'YYYY-MM' = その月の期初日から始まる1期間
  tab: 'report',
  reportKind: 'personal',
  form: null,
  editId: null,
  fixedForm: null,
  fixedEditId: null,
  budgetDirty: false,
  budgetSnap: null,  // 予算設定の保存前の入力（再描画で消えないように）
  needInit: false,
  busy: false,
  me: null,          // ログイン中の人（'a'|'b'）。null ならログイン画面
  authHash: null,    // ログインに使ったパスワードのハッシュ（変更されたら自動でログアウト）
  loginWho: null,    // ログイン画面で選んでいる人
  authPending: false, // パスワードの設定・変更を保存中（その間はログインの検査をしない）
};

/* ---------- utils ---------- */
const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => Array.from(root.querySelectorAll(s));
const pad = n => String(n).padStart(2, '0');
function todayStr() { const d = new Date(); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; }
function addMonth(m, n) {
  let [y, mo] = m.split('-').map(Number);
  mo += n;
  y += Math.floor((mo - 1) / 12);
  mo = (((mo - 1) % 12) + 12) % 12 + 1;
  return `${y}-${pad(mo)}`;
}
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function yen(n) { n = Math.round(n || 0); return (n < 0 ? '-' : '') + '¥' + Math.abs(n).toLocaleString('ja-JP'); }
function uid() { return (crypto.randomUUID ? crypto.randomUUID() : Date.now().toString(36) + Math.random().toString(36).slice(2)); }
function clamp(n, lo, hi) { return Math.min(hi, Math.max(lo, n)); }
function parseYen(s) { const n = parseInt(String(s ?? '').replace(/[^0-9]/g, ''), 10); return Number.isFinite(n) ? n : 0; }
const isPeriodKey = s => /^\d{4}-(0[1-9]|1[0-2])$/.test(s || '');
const isDate = s => /^\d{4}-\d{2}-\d{2}$/.test(s || '');
const byFrom = arr => [...arr].sort((x, y) => (x.from < y.from ? -1 : x.from > y.from ? 1 : 0));
function fmtDay(date) {
  const dt = new Date(date + 'T00:00:00');
  return `${dt.getMonth() + 1}/${dt.getDate()}（${'日月火水木金土'[dt.getDay()]}）`;
}

/* ---------- 期間（期初日〜翌月の期初日前日） ---------- */
function startDay(d = state.data) { return clamp(parseInt(d?.startDay, 10) || DEFAULT_START_DAY, 1, 28); }
function periodOf(date, d = state.data) {
  const day = Number(date.slice(8, 10));
  const m = date.slice(0, 7);
  return day >= startDay(d) ? m : addMonth(m, -1);
}
function periodStart(p, d = state.data) { return `${p}-${pad(startDay(d))}`; }
function periodEndLabel(p, d = state.data) {
  const sd = startDay(d);
  const next = addMonth(p, 1);
  if (sd === 1) { const [y, m] = p.split('-').map(Number); return `${m}/${new Date(y, m, 0).getDate()}`; }
  return `${Number(next.slice(5))}/${sd - 1}`;
}
function fmtPeriod(p, d = state.data) {
  const [y, m] = p.split('-').map(Number);
  if (startDay(d) === 1) return `${y}年${m}月`;
  return `${y}年 ${m}/${startDay(d)}〜${periodEndLabel(p, d)}`;
}
function fmtPeriodShort(p, d = state.data) {
  const m = Number(p.slice(5));
  return startDay(d) === 1 ? `${p.slice(0, 4)}年${m}月` : `${p.slice(0, 4)}年${m}月期`;
}
function currentPeriod() { return periodOf(todayStr()); }

/* ---------- base64 (UTF-8) ---------- */
function b64encode(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}
function b64decode(b64) {
  const bin = atob(String(b64).replace(/\s/g, ''));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

/* ---------- パスワード（PBKDF2-SHA256。データにはハッシュだけを保存） ---------- */
const toHex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const fromHex = hex => new Uint8Array((hex.match(/../g) || []).map(h => parseInt(h, 16)));
async function hashPass(pass, salt, iter = PBKDF2_ITER) {
  if (!crypto?.subtle) throw new Error('このブラウザではパスワードを扱えません。https で開いてください');
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: fromHex(salt), iterations: iter }, key, 256);
  return toHex(new Uint8Array(bits));
}
async function makeAuth(pass) {
  const salt = toHex(crypto.getRandomValues(new Uint8Array(16)));
  return { salt, iter: PBKDF2_ITER, hash: await hashPass(pass, salt) };
}
async function checkPass(auth, pass) {
  return !!auth && (await hashPass(pass, auth.salt, auth.iter || PBKDF2_ITER)) === auth.hash;
}

/* ---------- 按分の比率 [1人目, 2人目] ---------- */
function gcd(a, b) { while (b) [a, b] = [b, a % b]; return a; }
/* 古いデータ（1人目の % の数値）も比率に直す */
function normRatio(r) {
  if (Array.isArray(r) && r.length === 2) {
    const x = r.map(Number);
    if (x.every(n => Number.isFinite(n) && n >= 0) && x[0] + x[1] > 0) return x;
  }
  if (typeof r === 'number' && Number.isFinite(r)) {
    const a = clamp(Math.round(r), 0, 100), b = 100 - a, g = gcd(a, b) || 1;
    return [a / g, b / g];
  }
  return [1, 1];
}
/* 入力値 → 比率。不正（空・両方0）なら null */
function parseRatio(vals) {
  const x = vals.map(v => parseFloat(String(v ?? '').replace(/[^0-9.]/g, '')));
  if (!x.every(n => Number.isFinite(n) && n >= 0) || x[0] + x[1] <= 0) return null;
  return x.map(n => Math.round(n * 100) / 100);
}
const ratioEq = (x, y) => x[0] === y[0] && x[1] === y[1];

/* ---------- GitHub API ---------- */
async function gh(method, url, body) {
  const c = state.conn;
  const headers = {
    'Authorization': 'Bearer ' + c.token,
    'Accept': 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
  };
  if (body) headers['Content-Type'] = 'application/json';
  let res;
  try {
    res = await fetch(API + url, { method, headers, cache: 'no-store', body: body ? JSON.stringify(body) : undefined });
  } catch (e) {
    const err = new Error('通信できませんでした。ネットワークを確認してください');
    err.status = 0; throw err;
  }
  if (!res.ok) {
    let detail = '';
    try { detail = (await res.json()).message || ''; } catch (_) { /* ignore */ }
    const msg = {
      401: 'トークンが無効か期限切れです。トークンを入れ直して接続し直してください',
      403: '権限が足りません。トークンに Contents の Read and write が必要です',
      404: 'リポジトリまたはファイルが見つかりません',
    }[res.status] || `GitHubエラー (${res.status}) ${detail}`;
    const err = new Error(msg); err.status = res.status; throw err;
  }
  return res.status === 204 ? null : res.json();
}
const repoUrl = () => `/repos/${encodeURIComponent(state.conn.owner)}/${encodeURIComponent(state.conn.repo)}`;
const contentsUrl = () => repoUrl() + '/contents/' + state.conn.path.split('/').filter(Boolean).map(encodeURIComponent).join('/');

async function loadRemote() {
  try {
    const j = await gh('GET', contentsUrl());
    let b64 = j.content;
    if (!b64 && j.size > 0) b64 = (await gh('GET', `${repoUrl()}/git/blobs/${j.sha}`)).content; // 1MB超
    return { data: normalize(JSON.parse(b64decode(b64))), sha: j.sha };
  } catch (e) {
    if (e.status === 404) return { data: null, sha: null };
    throw e;
  }
}
async function saveRemote(data, sha, message) {
  const body = { message, content: b64encode(JSON.stringify(data, null, 1)) };
  if (sha) body.sha = sha;
  const j = await gh('PUT', contentsUrl(), body);
  return j.content.sha;
}

/* 最新を取り直して変更を当て直す方式で、二人同時の書き込みでも上書きしない */
async function mutate(fn, message) {
  syncForms();
  setBusy(true);
  try {
    for (let i = 0; i < 4; i++) {
      if (i > 0) {
        const r = await loadRemote();
        if (!r.data) throw new Error('データファイルが見つかりません');
        state.data = r.data; state.sha = r.sha;
      }
      const draft = structuredClone(state.data);
      fn(draft);
      draft.updatedAt = new Date().toISOString();
      try {
        state.sha = await saveRemote(draft, state.sha, `${message} (${memberName(me())})`);
        state.data = draft;
        return true;
      } catch (e) {
        if (e.status === 409 || e.status === 422) continue;
        throw e;
      }
    }
    throw new Error('同時に更新されたため保存できませんでした。もう一度お試しください');
  } catch (e) {
    toast(e.message, true);
    return false;
  } finally {
    setBusy(false);
    render();
  }
}

async function refresh(silent) {
  if (state.busy || !state.conn) return;
  if (silent && state.budgetDirty) return; // 予算の入力途中は自動更新しない
  setBusy(true);
  try {
    const r = await loadRemote();
    if (r.data) { state.data = r.data; state.sha = r.sha; if (!silent) toast('最新の状態です'); }
  } catch (e) { if (!silent) toast(e.message, true); }
  finally { setBusy(false); syncForms(); render(); }
}

/* ---------- data model ----------
   category: 共有 { id, name, kind:'shared', ratio, frozen:{期間: ratio}, plan:[{from, amount}], special? }
             個人 { id, name, kind:'personal', owner:'a'|'b', plan:[{from, amount}], special? }
   plan は「その期間からの予算」。変更は表示中の期間から適用し、前の期間は変えない。
   按分の比率 ratio は精算が済んでいない全期間に効く。比率を変えたとき、精算済みの期間には前の比率を frozen に残す。
   special（特例）はその期間だけの種別。値は期間 'YYYY-MM'。
   categories の並び順がそのまま表示順。
   予算 = 自分の個人種別の予算 + 共有種別の予算 × 自分の按分 の合計。
   按分のルールはひとつ：決済・固定費に ratio があればそれ、なければ種別の比率。 */
const SHARED_DEFAULTS = ['家賃', '食費', '日用品', '光熱費・通信', '外食', 'サブスク'];
const PERSONAL_DEFAULTS = ['昼食', '趣味', '衣服・美容', '交際費', 'サブスク', 'その他'];

function initialData(names) {
  const p = periodOf(todayStr(), { startDay: DEFAULT_START_DAY });
  return {
    version: 4,
    startDay: DEFAULT_START_DAY,
    members: { a: { name: names.a }, b: { name: names.b } }, // auth: {salt, iter, hash} は各自が初回ログインで設定
    carryover: true,
    carryFrom: p,
    categories: [
      ...SHARED_DEFAULTS.map(name => ({ id: uid(), name, kind: 'shared', ratio: [1, 1], frozen: {}, plan: [{ from: p, amount: 0 }] })),
      ...MEMBERS.flatMap(owner => PERSONAL_DEFAULTS.map(name => ({ id: uid(), name, kind: 'personal', owner, plan: [{ from: p, amount: 0 }] }))),
    ],
    fixed: [],
    entries: [],
    settled: {},
    createdAt: new Date().toISOString(),
  };
}
function normalize(d) {
  const ver = d.version || 1;
  d.startDay = clamp(parseInt(d.startDay, 10) || DEFAULT_START_DAY, 1, 28);
  d.members = d.members || { a: { name: 'A' }, b: { name: 'B' } };
  MEMBERS.forEach(m => { d.members[m] = d.members[m] || { name: m.toUpperCase() }; });
  d.carryover = d.carryover !== false;
  d.carryFrom = isPeriodKey(d.carryFrom) ? d.carryFrom : periodOf(todayStr(), d);
  d.settled = d.settled || {};
  /* 旧形式（片方が押したら精算済み）は両者承認済みとして扱う */
  Object.values(d.settled).forEach(r => {
    if (!r.ok) r.ok = r.at ? { a: r.at, b: r.at } : {};
    delete r.at; delete r.by;
  });
  d.fixed = (d.fixed || []).filter(it => Array.isArray(it.versions) && it.versions.length);
  d.fixed.forEach(it => it.versions.forEach(v => { if (v.ratio != null) v.ratio = normRatio(v.ratio); }));
  d.entries = d.entries || [];
  d.categories = (d.categories || []).map(c => {
    if (!Array.isArray(c.plan) || !c.plan.length) c.plan = [{ from: d.carryFrom, amount: 0, ...(c.kind === 'shared' && ver < 4 ? { ratio: c.ratio ?? [1, 1] } : {}) }];
    if (c.kind === 'personal' && !c.owner) c.owner = 'a';
    if (!isPeriodKey(c.special)) delete c.special;
    return c;
  });
  if (ver < 4) {
    /* 前の形式：比率は期間ごとの版（plan[].ratio）。最新の版を種別の比率にし、精算済みの期間だけ当時の比率を残す */
    const planRatio = (c, p) => normRatio((versionAt(c.plan, p) || byFrom(c.plan)[0])?.ratio);
    d.entries.forEach(e => {
      if (e.kind !== 'shared' || e.ratio == null) { delete e.ratio; return; }
      e.ratio = normRatio(e.ratio);
      const c = d.categories.find(x => x.id === e.categoryId);
      if (c && ratioEq(e.ratio, planRatio(c, periodOf(e.date, d)))) delete e.ratio;
    });
    const done = Object.keys(d.settled).filter(p => d.settled[p].ok?.a && d.settled[p].ok?.b);
    d.categories.forEach(c => {
      if (c.kind !== 'shared') return;
      c.ratio = planRatio(c, '9999-12');
      c.frozen = {};
      done.forEach(p => { const r = planRatio(c, p); if (!ratioEq(r, c.ratio)) c.frozen[p] = r; });
      c.plan.forEach(x => { delete x.ratio; });
    });
  }
  d.categories.forEach(c => {
    if (c.kind === 'shared') {
      c.ratio = normRatio(c.ratio);
      c.frozen = c.frozen && typeof c.frozen === 'object' ? c.frozen : {};
      Object.keys(c.frozen).forEach(p => { c.frozen[p] = normRatio(c.frozen[p]); });
    } else { delete c.ratio; delete c.frozen; }
  });
  d.version = 4;
  return d;
}
const me = () => state.me;
const other = m => (m === 'a' ? 'b' : 'a');
const memberName = m => state.data?.members?.[m]?.name || String(m || '').toUpperCase();
const catById = id => state.data.categories.find(c => c.id === id);
const catName = id => catById(id)?.name || '削除された種別';
/* 特例の種別はその期間だけ */
const catLive = (c, p) => !c.special || c.special === p;
/* 見える種別：共有は全部、個人は自分のものだけ。p を渡すとその期間にある種別だけ */
const visibleCats = (kind, p) => state.data.categories.filter(c => c.kind === kind && (kind === 'shared' || c.owner === me()) && (!p || catLive(c, p)));
const activeCats = (kind, p) => visibleCats(kind, p).filter(c => !c.archived);

/* 期間 p に効いている版：from が p 以前で一番新しいもの（種別の予算・固定費の両方で使う） */
function versionAt(list, p) { let v = null; byFrom(list).forEach(x => { if (x.from <= p) v = x; }); return v; }
const catBudget = (c, p) => (catLive(c, p) && versionAt(c.plan, p)?.amount) || 0;
/* 精算済みの期間は比率を変える前の比率（frozen）、それ以外は今の比率 */
const catRatio = (c, p) => normRatio(c.frozen?.[p] || c.ratio);
/* ふたりが承認していて、承認後に金額が変わっていない期間 */
function isSettled(d, p) { const r = d.settled[p]; return !!(r?.ok?.a && r.ok.b) && recMatches(r, periodBalance(d, p)); }
/* 種別の比率を変える。精算済みの期間には今の比率を残してから変える */
function setCatRatio(d, c, ratio) {
  if (ratioEq(ratio, c.ratio)) return;
  Object.keys(d.settled).filter(p => isSettled(d, p)).forEach(p => { if (!c.frozen[p]) c.frozen[p] = c.ratio; });
  c.ratio = ratio;
  Object.keys(c.frozen).forEach(p => { if (ratioEq(c.frozen[p], ratio)) delete c.frozen[p]; });
}

/* 按分：自分の比率 own があればそれ、なければ種別の比率 */
function ratioOf(d, categoryId, p, own) {
  if (own != null) return normRatio(own);
  const c = d.categories.find(x => x.id === categoryId);
  return c ? catRatio(c, p) : [1, 1];
}
/* 保存用：種別と同じ比率なら持たない（undefined） */
const ownRatio = (d, categoryId, p, ratio) => (ratioEq(ratio, ratioOf(d, categoryId, p)) ? undefined : ratio);
/* 金額を比率で分ける */
function split(amount, ratio) {
  const r = normRatio(ratio);
  const a = Math.round(amount * r[0] / (r[0] + r[1]));
  return { a, b: amount - a };
}
/* 1件の負担。共有の ratio は periodEntries / fixedFor で解決済みのもの */
function shares(e) {
  if (e.kind === 'personal') return { a: e.owner === 'a' ? e.amount : 0, b: e.owner === 'b' ? e.amount : 0 };
  return split(e.amount, e.ratio);
}
/* 種別の予算のうち m の分 */
function catShare(c, p, m) {
  if (c.kind === 'personal') return c.owner === m ? catBudget(c, p) : 0;
  return split(catBudget(c, p), catRatio(c, p))[m];
}
const budgetOf = (d, p, m) => d.categories.reduce((t, c) => t + catShare(c, p, m), 0);
/* 期間 p の決済。共有は按分を解決して持たせる（ownRatio = 個別に比率を変えたもの） */
function periodEntries(d, p) {
  return d.entries.filter(e => periodOf(e.date, d) === p)
    .map(e => (e.kind === 'shared' ? { ...e, ratio: ratioOf(d, e.categoryId, p, e.ratio), ownRatio: e.ratio != null } : e));
}

/* ---------- 固定費（固定支出タブ） ----------
   item = { id, name, to?, versions: [{ from, categoryId, amount, cycle, billMonth?, payer?, ratio? }] }
   共有か個人かは種別で決まる。按分は決済と同じルール。to は最後に計上する期間（解約）。 */
function fixedActive(item, p) {
  if (item.to && p > item.to) return null;
  const v = versionAt(item.versions, p);
  if (!v) return null;
  if (v.cycle === 'yearly' && Number(p.slice(5)) !== v.billMonth) return null;
  return v;
}
function fixedFor(d, p) {
  const out = [];
  d.fixed.forEach(it => {
    const v = fixedActive(it, p);
    const c = v && d.categories.find(x => x.id === v.categoryId);
    if (!c) return;
    out.push({
      id: `fx:${it.id}:${p}`, fixedId: it.id, fixed: true, name: it.name,
      kind: c.kind, categoryId: c.id, amount: v.amount, cycle: v.cycle, billMonth: v.billMonth,
      ...(c.kind === 'shared' ? { payer: v.payer || 'a', ratio: ratioOf(d, c.id, p, v.ratio), ownRatio: v.ratio != null } : { owner: c.owner }),
    });
  });
  return out;
}
const latestVersion = it => byFrom(it.versions).slice(-1)[0];
/* 固定支出に出す固定費：共有のもの + 自分の個人のもの */
function visibleFixed() {
  const m = me();
  return state.data.fixed.filter(it => { const c = catById(latestVersion(it).categoryId); return !c || c.kind === 'shared' || c.owner === m; });
}
/* 期間 p の支出 = 記録した決済 + 固定費 */
function allEntries(d, p) { return periodEntries(d, p).concat(fixedFor(d, p)); }

function spentOf(d, p) {
  const r = { a: { personal: 0, shared: 0, fixed: 0 }, b: { personal: 0, shared: 0, fixed: 0 } };
  allEntries(d, p).forEach(e => {
    const s = shares(e);
    MEMBERS.forEach(m => { r[m][e.kind] += s[m]; if (e.fixed) r[m].fixed += s[m]; });
  });
  return r;
}
function summary(d, p, m) {
  let carry = 0;
  if (d.carryover && p > d.carryFrom) {
    for (let x = d.carryFrom; x < p; x = addMonth(x, 1)) {
      const sp = spentOf(d, x)[m];
      carry += budgetOf(d, x, m) - sp.personal - sp.shared;
    }
  }
  const sp = spentOf(d, p)[m];
  const budget = budgetOf(d, p, m);
  const used = sp.personal + sp.shared;
  return { budget, carry, avail: budget + carry, used, personal: sp.personal, shared: sp.shared, fixed: sp.fixed, remain: budget + carry - used };
}
/* 期間 p の立替：正の値 = その人が多く払っている */
function periodBalance(d, p) {
  const bal = { a: 0, b: 0 }, paid = { a: 0, b: 0 };
  allEntries(d, p).filter(e => e.kind === 'shared').forEach(e => {
    const s = shares(e);
    bal[e.payer] += e.amount; paid[e.payer] += e.amount; bal.a -= s.a; bal.b -= s.b;
  });
  const owe = Math.round(Math.abs(bal.a));
  const from = bal.a > 0 ? 'b' : 'a';
  return { owe, from, to: other(from), paid };
}

/* ---------- UI helpers ---------- */
let toastTimer;
function toast(msg, err) {
  const t = $('#toast');
  t.textContent = msg;
  t.classList.toggle('err', !!err);
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), err ? 4500 : 2000);
}
/* 画面内の確認ダイアログ（ブラウザの confirm が使えない環境でも動く） */
function ask(message, okLabel = 'OK') {
  return new Promise(resolve => {
    const wrap = document.createElement('div');
    wrap.className = 'modal';
    wrap.innerHTML = '<div class="dialog" role="alertdialog" aria-modal="true"><p></p><div class="actions"><button type="button" class="btn" data-r="0">やめる</button><button type="button" class="btn primary" data-r="1"></button></div></div>';
    $('p', wrap).textContent = message;
    $('[data-r="1"]', wrap).textContent = okLabel;
    const back = document.activeElement;
    const onKey = e => { if (e.key === 'Escape') { e.preventDefault(); done(false); } };
    const done = v => { document.removeEventListener('keydown', onKey); wrap.remove(); back?.focus?.(); resolve(v); };
    document.addEventListener('keydown', onKey);
    wrap.addEventListener('click', e => {
      e.stopPropagation();
      const b = e.target.closest('[data-r]');
      if (b) done(b.dataset.r === '1'); else if (e.target === wrap) done(false);
    });
    document.body.appendChild(wrap);
    $('[data-r="1"]', wrap).focus();
  });
}
function setBusy(b) {
  state.busy = b;
  document.body.classList.toggle('busy', b);
  $$('button[type=submit], [data-busy]').forEach(el => { el.disabled = b; });
}
function memberRadios(name, value) {
  return `<div class="seg">${MEMBERS.map(m => `<label><input type="radio" name="${name}" value="${m}" ${value === m ? 'checked' : ''}><span>${esc(memberName(m))}</span></label>`).join('')}</div>`;
}
function ratioText(r) { r = normRatio(r); return `${esc(memberName('a'))} ${r[0]} : ${esc(memberName('b'))} ${r[1]}`; }
/* ラベルの下に添える補足（薄い文字） */
const hint = t => `<span class="hint">${t}</span>`;
/* 期間の選択肢（前後の期間から選ぶ。数字は打たせない） */
function periodSelect(name, value) {
  const cur = currentPeriod();
  const list = [];
  for (let x = addMonth(cur, -24); x <= addMonth(cur, 12); x = addMonth(x, 1)) list.push(x);
  if (isPeriodKey(value) && !list.includes(value)) { list.push(value); list.sort(); }
  return `<select name="${name}">${list.map(x => `<option value="${x}" ${x === value ? 'selected' : ''}>${esc(fmtPeriodShort(x))}</option>`).join('')}</select>`;
}
/* 予算の入力が保存済みの値と違うか（違うときだけ「予算を保存」を出す）。並び替え・追加中の種別も含む */
function budgetChanged() {
  if (state.tab !== 'budget' || !$('#budgetForm')) return false;
  const p = state.period, rows = budgetRows();
  const edited = rows.some(r => {
    if (r.isNew) return !r.blank;
    const c = catById(r.id);
    return !!c && ((r.name && r.name !== c.name) || r.amount !== catBudget(c, p)
      || (r.kind === 'shared' && (!r.ratio || !ratioEq(r.ratio, c.ratio))));
  });
  const moved = ['shared', 'personal'].some(k => rows.filter(r => !r.isNew && r.kind === k).map(r => r.id).join() !== activeCats(k, p).map(c => c.id).join());
  return edited || moved;
}
function updateBudgetDirty() {
  state.budgetDirty = budgetChanged();
  const bar = $('#budgetForm .savebar');
  if (bar) bar.hidden = !state.budgetDirty;
}
/* 予算の1行を読む。ratio は共有だけ（不正なら null、個人は undefined） */
function readBudgetRow(row) {
  const v = f => $(`[data-f=${f}]`, row)?.value ?? '';
  const isNew = !!row.dataset.new, kind = row.dataset.kind;
  const rawRatio = kind === 'shared' ? [v('ra'), v('rb')] : null;
  const type = $('[data-f=type]:checked', row)?.value || '';
  const name = v('name').trim();
  return {
    id: row.dataset.id, isNew, kind, name, type, rawRatio,
    amountRaw: v('amount'), amount: parseYen(v('amount')),
    ratio: rawRatio ? parseRatio(rawRatio) : undefined,
    blank: isNew && !name && !v('amount').trim() && !type && !(rawRatio || []).some(x => String(x).trim()),
  };
}
const budgetRows = () => $$('#budgetForm .brow[data-id]').map(readBudgetRow);
/* 保存前の確認。空のまま追加した行は無視する */
function budgetDraft() {
  const rows = budgetRows().filter(r => !r.blank);
  for (const r of rows) {
    if (r.isNew && !r.name) return { error: '追加する種別の名前を入れてください' };
    if (r.isNew && !r.type) return { error: `「${r.name}」の通常・特例を選んでください` };
    if (r.kind === 'shared' && !r.ratio) return { error: `「${r.name || '共有の種別'}」の${RATIO_ERR}` };
  }
  return { rows };
}
/* 比率の入力欄「1人目 [ ] : [ ] 2人目」。attrs(i) は i 番目（0=1人目）の input の属性 */
function ratioInputs(r, attrs, small) {
  const inp = i => `<input type="text" inputmode="decimal" ${attrs(i)} value="${esc(r[i])}" aria-label="${esc(memberName(MEMBERS[i]))}の比率">`;
  return `<div class="ratio-in${small ? ' small' : ''}"><span class="nm">${esc(memberName('a'))}</span>${inp(0)}<span class="colon">:</span>${inp(1)}<span class="nm">${esc(memberName('b'))}</span></div>`;
}
/* 決済・固定費フォーム共通の按分欄 */
function ratioField(r) {
  return `<fieldset><legend>按分の比率</legend>${ratioInputs(r, i => `name="ratio${i ? 'B' : 'A'}"`)}</fieldset><p class="preview"></p>`;
}
const readRatioField = form => [form.elements.ratioA?.value, form.elements.ratioB?.value];
/* 種別の選択肢（決済・固定費で共通）。共有と自分の個人に分けて並べ、最初は未選択。
   p を渡すとその期間にある種別だけ。固定費（forFixed）には特例の種別を出さない */
function catOptions(selected, p, forFixed) {
  const cur = catById(selected);
  const list = kind => {
    const l = activeCats(kind, p).filter(c => !(forFixed && c.special));
    if (cur && cur.kind === kind && !l.includes(cur)) l.push(cur); // 非表示にした種別のものを編集するとき
    return l;
  };
  const opt = c => `<option value="${esc(c.id)}" ${c.id === selected ? 'selected' : ''}>${esc(c.name)}</option>`;
  return `<option value="" disabled ${cur ? '' : 'selected'}>選んでください</option>
    <optgroup label="共有">${list('shared').map(opt).join('')}</optgroup>
    <optgroup label="${esc(memberName(me()))}の個人">${list('personal').map(opt).join('')}</optgroup>`;
}
/* 日付のホイール（年・月・日をくるくる回して選ぶ）。値は hidden の name="date" */
const WHEEL_ROW = 40;
function wheelCol(part, items, value) {
  return `<div class="wcol" data-part="${part}" tabindex="0" aria-label="${{ y: '年', m: '月', d: '日' }[part]}">
    ${items.map(([v, label]) => `<div class="witem" data-v="${v}" ${v === value ? 'aria-selected="true"' : ''}>${label}</div>`).join('')}</div>`;
}
function dateWheel(date) {
  const [y, m, dd] = date.split('-').map(Number);
  const ty = new Date().getFullYear();
  const years = []; for (let x = Math.min(y, ty - 2); x <= Math.max(y, ty + 1); x++) years.push([x, `${x}年`]);
  return `<div class="wheel" data-date="${esc(date)}">
    ${wheelCol('y', years, y)}
    ${wheelCol('m', Array.from({ length: 12 }, (_, i) => [i + 1, `${i + 1}月`]), m)}
    ${wheelCol('d', Array.from({ length: 31 }, (_, i) => [i + 1, `${i + 1}日`]), dd)}
    <input type="hidden" name="date" value="${esc(date)}">
  </div>`;
}
const daysIn = (y, m) => new Date(y, m, 0).getDate();
function wheelValue(w) { return $('input[name=date]', w).value; }
/* 描画後に、選んでいる値が真ん中に来るようにスクロールしておく */
function initWheels() {
  $$('.wheel').forEach(w => {
    const [y, m, d] = wheelValue(w).split('-').map(Number);
    const vals = { y, m, d };
    $$('.wcol', w).forEach(col => {
      const items = $$('.witem', col);
      const i = Math.max(0, items.findIndex(it => Number(it.dataset.v) === vals[col.dataset.part]));
      col.scrollTop = i * WHEEL_ROW;
    });
    markDays(w);
  });
}
/* その月にない日（2/30 など）は薄くする */
function markDays(w) {
  const [y, m] = wheelValue(w).split('-').map(Number);
  const max = daysIn(y, m);
  $$('[data-part=d] .witem', w).forEach(it => it.classList.toggle('off', Number(it.dataset.v) > max));
}
/* スクロールが止まったら、真ん中の項目を値にする */
function wheelSettle(col) {
  const w = col.closest('.wheel');
  const items = $$('.witem', col);
  let i = clamp(Math.round(col.scrollTop / WHEEL_ROW), 0, items.length - 1);
  const cur = wheelValue(w).split('-').map(Number);
  const part = { y: 0, m: 1, d: 2 }[col.dataset.part];
  cur[part] = Number(items[i].dataset.v);
  const max = daysIn(cur[0], cur[1]);
  if (cur[2] > max) cur[2] = max;
  const next = `${cur[0]}-${pad(cur[1])}-${pad(cur[2])}`;
  const prev = wheelValue(w);
  $('input[name=date]', w).value = next;
  $$('.wcol', w).forEach(c => {
    const p = { y: 0, m: 1, d: 2 }[c.dataset.part];
    const its = $$('.witem', c);
    const k = its.findIndex(it => Number(it.dataset.v) === cur[p]);
    its.forEach((it, j) => it.toggleAttribute('aria-selected', j === k));
    if (Math.abs(c.scrollTop - k * WHEEL_ROW) > 1) c.scrollTo({ top: k * WHEEL_ROW, behavior: 'smooth' });
  });
  markDays(w);
  if (next !== prev) onDateChange(w, prev, next);
}
/* 日付が変わって期間が変わったら、その期間の種別（特例）に合わせて選択肢を入れ直す */
function onDateChange(w, prev, next) {
  const form = w.closest('form');
  if (!form || form.id !== 'entryForm' || periodOf(prev) === periodOf(next)) return;
  const sel = form.elements.categoryId;
  const c = catById(sel.value);
  const keep = c && catLive(c, periodOf(next)) ? c.id : '';
  sel.innerHTML = catOptions(keep, periodOf(next));
  if (!keep && c) { syncForms(); render(); }
}

/* ---------- render ---------- */
/* 入力途中のフォームの値を state に退避（再描画で消えないように） */
function syncForms() {
  if (state.tab === 'input' && $('#entryForm')) state.form = readForm();
  if (state.tab === 'fixed' && $('#fixedForm')) state.fixedForm = readFixedForm();
  if (state.tab === 'budget' && $('#budgetForm')) state.budgetSnap = budgetChanged() ? budgetRows() : null;
}
/* 入力途中のフォームを片付ける */
function resetEntryForm() { state.editId = null; state.form = null; }
function resetFixedForm() { state.fixedEditId = null; state.fixedForm = null; }
/* 固定費の保存・解約・削除が済んだあと */
function fixedDone(msg) { resetFixedForm(); toast(msg); render(); }
/* 予算設定の入力途中を捨てる（保存した・移動した） */
function clearBudget() { state.budgetSnap = null; state.budgetDirty = false; }
/* 予算設定に保存していない変更があれば、移動してよいか確かめる */
async function leaveBudgetOk() {
  if (state.tab !== 'budget' || !budgetChanged()) return true;
  if (!await ask('予算設定に保存していない変更があります。保存せずに移動しますか？', '保存せずに移動')) return false;
  clearBudget();
  return true;
}
function render() {
  const view = $('#view');
  /* 相手がパスワードを変えた・データが差し替わった等でログインが無効になったら閉じる */
  if (state.me && state.data && !state.authPending && state.data.members[state.me]?.auth?.hash !== state.authHash) {
    logout(); toast('パスワードが変更されたため、ログインし直してください', true);
  }
  const ready = state.conn && state.data && state.me;
  $('#top').hidden = !ready;
  $('#tabs').hidden = !ready;
  if (!ready) {
    view.innerHTML = state.conn && state.data ? renderLogin() : state.needInit ? renderInit() : renderSetup();
    return;
  }
  $('#monthLabel').textContent = fmtPeriod(state.period);
  $$('#tabs button').forEach(b => b.classList.toggle('active', b.dataset.tab === state.tab));
  const fn = { report: renderReport, budget: renderBudget, input: renderInput, fixed: renderFixed, settings: renderSettings }[state.tab] || renderReport;
  view.innerHTML = fn();
  $$('[data-pct]').forEach(el => { el.style.width = clamp(Number(el.dataset.pct), 0, 100) + '%'; });
  initWheels();
  updatePreview();
  updateBudgetDirty();
}

function renderSetup() {
  const c = state.conn || {};
  return `<div class="setup">
  <h1>ふたりの家計簿</h1>
  <p class="muted">データを保存する<strong>非公開</strong>リポジトリと、そのリポジトリだけを読み書きできるトークンを入力してください。</p>
  <form id="connForm" class="card" autocomplete="off">
    <h2>GitHub に接続</h2>
    <label>GitHubのユーザー名<input name="owner" value="${esc(c.owner)}" placeholder="ここに記入" autocapitalize="off" spellcheck="false" required></label>
    <label>データ用リポジトリ名<input name="repo" value="${esc(c.repo)}" placeholder="ここに記入" autocapitalize="off" spellcheck="false" required></label>
    <label>ファイルのパス<input name="path" value="${esc(c.path || 'kakeibo.json')}" autocapitalize="off" spellcheck="false" required></label>
    <label>トークン<input name="token" type="password" autocomplete="off" required></label>
    <label class="check"><input type="checkbox" name="remember" checked> この端末に記憶する</label>
    <div class="actions"><button type="submit" class="btn primary">接続する</button></div>
  </form>
</div>`;
}

function renderInit() {
  return `<div class="setup">
  <h1>はじめの設定</h1>
  <form id="initForm" class="card" autocomplete="off">
    <h2>ふたりの名前</h2>
    <label>1人目の名前<input name="nameA" value="A" required></label>
    <label>2人目の名前<input name="nameB" value="B" required></label>
    <fieldset><legend>この端末を使うのは</legend>
      <div class="seg"><label><input type="radio" name="me" value="a" checked><span>1人目</span></label><label><input type="radio" name="me" value="b"><span>2人目</span></label></div>
    </fieldset>
    <label>あなたのパスワード${hint(`${MIN_PASS}文字以上`)}<input name="pass" type="password" autocomplete="new-password" required></label>
    <label>もう一度<input name="pass2" type="password" autocomplete="new-password" required></label>
    <div class="actions"><button type="submit" class="btn primary">作成してはじめる</button></div>
  </form>
</div>`;
}

function renderLogin() {
  const who = state.loginWho || (store.get(LS_ME) === 'b' ? 'b' : 'a');
  const hasPass = !!state.data.members[who]?.auth;
  return `<div class="setup">
  <h1>ふたりの家計簿</h1>
  <form id="loginForm" class="card" autocomplete="off">
    <h2>ログイン</h2>
    <fieldset><legend>使う人</legend>${memberRadios('who', who)}</fieldset>
    ${hasPass
      ? `<label>パスワード<input name="pass" type="password" autocomplete="current-password" required></label>`
      : `<p class="warn">${esc(memberName(who))}さんのパスワードはまだありません。${MIN_PASS}文字以上で決めてください。</p>
         <label>新しいパスワード<input name="pass" type="password" autocomplete="new-password" required></label>
         <label>もう一度<input name="pass2" type="password" autocomplete="new-password" required></label>`}
    <label class="check"><input type="checkbox" name="remember" checked> この端末でログインしたままにする</label>
    <div class="actions"><button type="submit" class="btn primary">${hasPass ? 'ログイン' : 'パスワードを決めてはじめる'}</button></div>
  </form>
</div>`;
}

/* ---------- レポート ---------- */
function renderReport() {
  const d = state.data, p = state.period, m = me();
  const s = summary(d, p, m);
  const pct = s.avail > 0 ? (s.used / s.avail) * 100 : (s.used > 0 ? 100 : 0);
  const mine = `<section class="card member ${m}">
    <div class="head"><span class="name">${esc(memberName(m))}の予算</span><span class="muted">残り</span></div>
    <div class="remain ${s.remain < 0 ? 'neg' : ''}">${yen(s.remain)}</div>
    <div class="bar ${s.remain < 0 ? 'over' : ''}"><span data-pct="${pct.toFixed(1)}"></span></div>
    <dl class="kv">
      <dt>予算</dt><dd>${yen(s.budget)}</dd>
      ${d.carryover ? `<dt>前期からの繰越</dt><dd>${yen(s.carry)}</dd>` : ''}
      <dt>使った額</dt><dd>${yen(s.used)}</dd>
      <dt class="sub">個人 / 共有の負担</dt><dd class="sub">${yen(s.personal)} / ${yen(s.shared)}</dd>
      <dt class="sub">うち固定費</dt><dd class="sub">${yen(s.fixed)}</dd>
    </dl>
  </section>`;

  return `${mine}${renderSettleCard()}
  <div class="seg sticky-seg">
    <button type="button" data-act="rkind" data-kind="personal" class="${state.reportKind === 'personal' ? 'on' : ''}">個人</button>
    <button type="button" data-act="rkind" data-kind="shared" class="${state.reportKind === 'shared' ? 'on' : ''}">共有</button>
  </div>
  ${renderGroups(state.reportKind)}`;
}

/* 精算の記録：settled[p] = { amount, from, to, ok: { a?: 'YYYY-MM-DD', b?: ... } }
   ふたりとも承認（ok.a と ok.b がそろう）したら精算済み。承認後に金額が変わったら承認はやり直し。 */
const recMatches = (rec, b) => !!rec && rec.amount === b.owe && (b.owe === 0 || rec.from === b.from);
const fmtMD = s => s ? s.slice(5).replace('-', '/') : '';
function renderSettleCard() {
  const d = state.data, p = state.period, m = me(), o = other(m);
  const b = periodBalance(d, p);
  const { owe, from, to, paid } = b;
  const rec = d.settled[p];
  const paidLine = `<p class="muted">共有の支払い：${esc(memberName('a'))} ${yen(paid.a)} ／ ${esc(memberName('b'))} ${yen(paid.b)}</p>`;
  if (owe === 0 && !rec) return `<section class="card"><h2>今期の精算</h2><p>今期の立替の差額はありません</p>${paidLine}</section>`;

  const same = recMatches(rec, b);
  const ok = same ? (rec.ok || {}) : {};
  const both = ok.a && ok.b;
  const chip = x => `<span class="appr ${ok[x] ? 'on' : ''}">${esc(memberName(x))} ${ok[x] ? `✓ 承認 ${esc(fmtMD(ok[x]))}` : '未承認'}</span>`;
  let action;
  if (both) {
    const at = ok.a > ok.b ? ok.a : ok.b;
    action = `<div class="actions"><span class="done">✓ 精算済み　${esc(fmtMD(at))}</span><button type="button" class="btn small" data-act="unapprove" data-busy>承認を取り消す</button></div>`;
  } else if (ok[m]) {
    action = `<div class="actions"><button type="button" class="btn small" data-act="unapprove" data-busy>承認を取り消す</button></div>`;
  } else {
    action = `${rec && !same ? `<p class="warn">承認した後に金額が変わりました。承認時は ${yen(rec.amount)} でした。もう一度承認してください</p>` : ''}
      <div class="actions"><button type="button" class="btn primary" data-act="approve" data-busy>${ok[o] ? '承認して精算済みにする' : '精算を承認する'}</button></div>`;
  }
  return `<section class="card"><h2>今期の精算</h2>
    <p class="big">${owe ? `${esc(memberName(from))} → ${esc(memberName(to))}　${yen(owe)}` : '差額なし'}</p>${paidLine}
    <div class="apprs">${MEMBERS.map(chip).join('')}</div>
    ${action}</section>`;
}

function itemRow(e, m) {
  const s = shares(e);
  const left = `<span class="date">${e.fixed ? '固定費' : esc(fmtDay(e.date))}</span>`;
  const title = e.fixed ? e.name : (e.memo || catName(e.categoryId));
  const sub = e.kind === 'shared'
    ? `${esc(memberName(e.payer))}が支払い ・ あなたの負担 ${yen(s[m])}${e.ownRatio ? ` ・ 按分 ${e.ratio.join(' : ')}` : ''}${e.cycle === 'yearly' ? ' ・ 年払い' : ''}`
    : (e.cycle === 'yearly' ? '年払い' : '');
  return `<button type="button" class="item" data-act="${e.fixed ? 'fixed-edit' : 'edit'}" data-id="${esc(e.fixed ? e.fixedId : e.id)}">
    <span class="il dated">${left}<span class="it">${esc(title)}</span></span>
    <span class="amt">${yen(e.amount)}</span>
    ${sub ? `<span class="is">${sub}</span>` : ''}
  </button>`;
}
const sortItems = list => list.sort((x, y) => (y.fixed ? 1 : 0) - (x.fixed ? 1 : 0) || (y.date || '').localeCompare(x.date || '') || (y.createdAt || '').localeCompare(x.createdAt || ''));

function groupHtml({ title, used, budget, subline, items, m }) {
  const pct = budget > 0 ? used / budget * 100 : (used > 0 ? 100 : 0);
  const over = used > budget;
  return `<section class="group">
    <div class="ghead"><span class="gname">${esc(title)}</span><span class="gnum">${yen(used)}<small> / ${yen(budget)}</small></span></div>
    <div class="bar thin ${over ? 'over' : ''}"><span data-pct="${pct.toFixed(1)}"></span></div>
    <div class="gsub">${subline}</div>
    <div class="items">${items.length ? sortItems(items).map(e => itemRow(e, m)).join('') : '<p class="none">決済なし</p>'}</div>
  </section>`;
}

/* レポートの種別ごとの一覧（個人・共有で共通） */
function renderGroups(kind) {
  const d = state.data, p = state.period, m = me(), shared = kind === 'shared';
  const sum = (list, f) => list.reduce((t, x) => t + f(x), 0);
  const used = list => sum(list, e => e.amount);
  const mine = list => sum(list, e => shares(e)[m]);
  const items = allEntries(d, p).filter(e => e.kind === kind && (shared || e.owner === m));
  const cats = visibleCats(kind);
  const groups = cats.map(c => ({ c, budget: catBudget(c, p), items: items.filter(e => e.categoryId === c.id) }))
    .filter(g => g.budget || g.items.length);
  const orphan = items.filter(e => !cats.some(c => c.id === e.categoryId));
  if (!groups.length && !orphan.length) return '<p class="empty">この期間の決済はありません</p>';
  const subline = g => (shared
    ? `按分 ${ratioText(catRatio(g.c, p))} ・ あなたの負担 ${yen(mine(g.items))} / ${yen(catShare(g.c, p, m))} ・ ${g.items.length}件`
    : `残り ${yen(g.budget - used(g.items))} ・ ${g.items.length}件`);
  return `<div class="ksum"><span>${shared ? '共有' : '個人'}の合計</span><span>${yen(used(items))} <small>/ ${yen(sum(groups, g => g.budget))}</small></span></div>`
    + (shared ? `<p class="ksub">あなたの負担 ${yen(mine(items))} ／ 予算 ${yen(sum(groups, g => catShare(g.c, p, m)))}</p>` : '')
    + groups.map(g => groupHtml({ title: g.c.name, used: used(g.items), budget: g.budget, subline: subline(g), items: g.items, m })).join('')
    + (orphan.length ? groupHtml({ title: '削除された種別', used: used(orphan), budget: 0, subline: `${orphan.length}件`, items: orphan, m }) : '');
}

/* ---------- 決済登録 ---------- */
function defaultDate() {
  const p = state.period;
  return p === currentPeriod() ? todayStr() : periodStart(p);
}
/* 新しい決済の入力欄。日付のほかは何も入れておかない */
function newForm(date) {
  return { date: date || defaultDate(), categoryId: '', amount: '', payer: '', ratio: null, memo: '' };
}
function readForm() {
  const f = $('#entryForm');
  if (!f) return state.form;
  const fd = new FormData(f);
  return {
    date: fd.get('date') || '',
    categoryId: fd.get('categoryId') || '',
    amount: fd.get('amount') || '',
    payer: fd.get('payer') || '',
    ratio: f.elements.ratioA ? readRatioField(f) : state.form?.ratio ?? null,
    memo: fd.get('memo') || '',
  };
}
function renderInput() {
  const f = state.form || (state.form = newForm());
  const editing = !!state.editId;
  const c = catById(f.categoryId);
  return `<form id="entryForm" class="card" autocomplete="off">
    <h2>${editing ? '決済を編集' : '決済を登録'}</h2>
    <label>金額<input class="amount" name="amount" inputmode="numeric" value="${esc(f.amount)}" placeholder="ここに記入" required></label>
    <label>種別<select name="categoryId">${catOptions(f.categoryId, isDate(f.date) ? periodOf(f.date) : state.period)}</select></label>
    ${c?.kind === 'shared' ? `<fieldset><legend>支払った人</legend>${memberRadios('payer', f.payer)}</fieldset>${ratioField(f.ratio || catRatio(c, periodOf(f.date)))}` : ''}
    <fieldset><legend>日付</legend>${dateWheel(f.date)}</fieldset>
    <label>メモ<input name="memo" maxlength="100" value="${esc(f.memo)}" placeholder="ここに記入"></label>
    <div class="actions">
      <button type="submit" class="btn primary">${editing ? '更新' : '登録'}</button>
      ${editing ? '<button type="button" class="btn danger" data-act="delete-entry" data-busy>削除</button><button type="button" class="btn" data-act="cancel-edit">やめる</button>' : ''}
    </div>
  </form>`;
}
function updatePreview() {
  const form = $('#entryForm') || $('#fixedForm');
  const el = form && $('.preview', form);
  if (!el) return;
  const ratio = parseRatio(readRatioField(form));
  if (!ratio) { el.textContent = RATIO_ERR; return; }
  const s = split(parseYen(form.elements.amount?.value), ratio);
  el.textContent = `負担：${memberName('a')} ${yen(s.a)} ／ ${memberName('b')} ${yen(s.b)}`;
}

/* ---------- 予算設定（種別ごとの予算） ---------- */
const CHEV_UP = '<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="M6 15l6-6 6 6"/></svg>';
const CHEV_DOWN = '<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="M6 9l6 6 6-6"/></svg>';
/* 予算設定の1行。r = { id, kind, isNew, name, amountRaw, rawRatio, type } */
function budgetRowHtml(r, p, m, fixedIn) {
  const c = r.isNew ? null : catById(r.id);
  const shared = r.kind === 'shared';
  const notes = [];
  if (c?.special) notes.push('<span class="sp">特例</span>');
  if (c && shared) notes.push(`あなたの負担 ${yen(catShare(c, p, m))}`);
  if (c && fixedIn(c.id)) notes.push(`固定費 ${yen(fixedIn(c.id))} を含む`);
  const ph = r.isNew ? 'placeholder="ここに記入"' : '';
  const typeSeg = `<div class="seg mini">${[['normal', '通常'], ['special', '特例']].map(([v, l]) =>
    `<label><input type="radio" name="type-${esc(r.id)}" data-f="type" value="${v}" ${r.type === v ? 'checked' : ''}><span>${l}</span></label>`).join('')}</div>`;
  return `<div class="brow" data-id="${esc(r.id)}" data-kind="${r.kind}" ${r.isNew ? 'data-new="1"' : ''}>
    <div class="mv"><button type="button" data-act="cat-move" data-dir="-1" aria-label="上へ">${CHEV_UP}</button><button type="button" data-act="cat-move" data-dir="1" aria-label="下へ">${CHEV_DOWN}</button></div>
    <input class="name" data-f="name" value="${esc(r.name)}" maxlength="30" aria-label="種別名" ${ph}>
    <input class="amt" data-f="amount" inputmode="numeric" value="${esc(r.amountRaw)}" aria-label="${shared ? 'ふたりの予算' : '予算'}" ${ph}>
    <button type="button" class="x" data-act="${r.isNew ? 'cat-drop' : 'cat-del'}" data-id="${esc(r.id)}" aria-label="削除" ${r.isNew ? '' : 'data-busy'}>×</button>
    ${shared ? ratioInputs(r.rawRatio || ['', ''], i => `data-f="r${i ? 'b' : 'a'}"`, true) : ''}
    ${r.isNew ? typeSeg : ''}
    ${notes.length ? `<span class="fxnote">${notes.join(' ・ ')}</span>` : ''}
  </div>`;
}
/* 表示する行：保存前の入力（budgetSnap）があればその並びと値、なければデータから */
function budgetRowList(kind, p) {
  const live = activeCats(kind, p);
  const fromData = c => ({ id: c.id, kind, isNew: false, name: c.name, amountRaw: String(catBudget(c, p)), rawRatio: kind === 'shared' ? c.ratio : null, type: '' });
  if (!state.budgetSnap) return live.map(fromData);
  const rows = state.budgetSnap.filter(r => r.kind === kind && (r.isNew || live.some(c => c.id === r.id)));
  return rows.concat(live.filter(c => !rows.some(r => r.id === c.id)).map(fromData));
}
function renderBudget() {
  const d = state.data, p = state.period, m = me();
  const fixedIn = id => fixedFor(d, p).filter(e => e.categoryId === id).reduce((t, e) => t + e.amount, 0);
  const personal = activeCats('personal', p);
  const shared = activeCats('shared', p);
  const archived = visibleCats('personal').concat(visibleCats('shared')).filter(c => c.archived);
  const myPersonal = personal.reduce((t, c) => t + catShare(c, p, m), 0);
  const myShared = shared.reduce((t, c) => t + catShare(c, p, m), 0);
  const section = (kind, title, head) => `<section class="card" data-kind="${kind}">
    <h2>${title}</h2>
    <div class="bhead"><span></span><span>${head[0]}</span><span>${head[1]}</span><span></span></div>
    <div class="brows">${budgetRowList(kind, p).map(r => budgetRowHtml(r, p, m, fixedIn)).join('')}</div>
    <button type="button" class="addrow" data-act="cat-add" data-kind="${kind}" aria-label="${title}を追加">＋</button>
  </section>`;

  return `<section class="card member ${m}">
    <div class="head"><span class="name">${esc(memberName(m))}の予算</span><span class="muted">${esc(fmtPeriodShort(p))}</span></div>
    <div class="remain">${yen(myPersonal + myShared)}</div>
    <p class="muted">個人 ${yen(myPersonal)} ＋ 共有の負担 ${yen(myShared)}</p>
    <p class="note">変更は今期から適用されます。</p>
  </section>
  <form id="budgetForm" autocomplete="off">
  ${section('personal', '個人の種別', ['種別', '予算'])}
  ${section('shared', '共有の種別', ['種別 ／ 按分の比率', 'ふたりの予算'])}
  <div class="savebar" hidden><button type="submit" class="btn primary">予算を保存</button></div>
  </form>
  ${archived.length ? `<section class="card"><h2>非表示にした種別</h2>${archived.map(c => `<div class="catline"><span>${esc(c.name)}${c.kind === 'shared' ? ' <span class="tag">共有</span>' : ''}</span><button type="button" class="btn small" data-act="cat-restore" data-id="${esc(c.id)}" data-busy>戻す</button></div>`).join('')}</section>` : ''}`;
}

/* 予算設定の入力をデータに反映する。予算は表示中の期間から、比率は精算が済んでいない全期間に効く */
function collectBudget(d, p, rows) {
  rows.forEach(r => {
    if (r.isNew) {
      if (d.categories.some(c => c.id === r.id)) return;
      const c = { id: r.id, name: r.name, kind: r.kind, plan: [{ from: p, amount: r.amount }] };
      if (r.kind === 'shared') { c.ratio = r.ratio; c.frozen = {}; } else c.owner = me();
      if (r.type === 'special') c.special = p;
      d.categories.push(c);
      return;
    }
    const c = d.categories.find(x => x.id === r.id);
    if (!c) return;
    if (r.name) c.name = r.name;
    if (!versionAt(c.plan, p) || r.amount !== catBudget(c, p)) setPlan(c, p, r.amount);
    if (c.kind === 'shared' && r.ratio) setCatRatio(d, c, r.ratio);
  });
  ['shared', 'personal'].forEach(k => applyOrder(d, rows.filter(r => r.kind === k).map(r => r.id)));
}
/* ids の並び順に種別を並べ替える（ids にない種別の位置はそのまま） */
function applyOrder(d, ids) {
  const byId = new Map(d.categories.map(c => [c.id, c]));
  const ordered = ids.map(id => byId.get(id)).filter(Boolean);
  const set = new Set(ordered.map(c => c.id));
  let k = 0;
  d.categories = d.categories.map(c => (set.has(c.id) ? ordered[k++] : c));
}
function setPlan(c, p, amount) {
  c.plan = byFrom(c.plan.filter(x => x.from !== p).concat([{ from: p, amount }]));
}
const categoryInUse = (d, id) => d.entries.some(e => e.categoryId === id) || d.fixed.some(it => it.versions.some(v => v.categoryId === id));

/* ---------- 固定支出（固定費） ---------- */
/* 新しい固定費の入力欄。始める期間のほかは何も入れておかない */
function newFixedForm() {
  return { name: '', categoryId: '', amount: '', payer: '', ratio: null, cycle: '', from: state.period };
}
function fixedFormFromItem(item) {
  const p = state.period;
  const first = byFrom(item.versions)[0];
  const v = versionAt(item.versions, p) || first;
  const from = first.from > p ? first.from : p;
  return {
    name: item.name, categoryId: v.categoryId, amount: String(v.amount), payer: v.payer || me(),
    ratio: ratioOf(state.data, v.categoryId, from, v.ratio),
    cycle: v.cycle === 'yearly' ? `y${v.billMonth}` : 'monthly', from,
  };
}
function readFixedForm() {
  const f = $('#fixedForm');
  if (!f) return state.fixedForm;
  const fd = new FormData(f);
  const prev = state.fixedForm || {};
  return {
    name: fd.get('name') || '', categoryId: fd.get('categoryId') || '', amount: fd.get('amount') || '',
    payer: fd.get('payer') || '',
    ratio: f.elements.ratioA ? readRatioField(f) : prev.ratio ?? null,
    cycle: fd.get('cycle') || '', from: fd.get('from') || state.period,
  };
}
function renderFixed() {
  const d = state.data, p = state.period, m = me();
  const list = visibleFixed();
  const active = fixedFor(d, p).filter(e => list.some(it => it.id === e.fixedId));
  const activeIds = new Set(active.map(e => e.fixedId));
  const others = list.filter(it => !activeIds.has(it.id));
  const myTotal = active.reduce((t, e) => t + shares(e)[m], 0);

  const row = (it, e) => {
    const v = e || versionAt(it.versions, p) || byFrom(it.versions)[0];
    const c = catById(v.categoryId);
    const shared = c?.kind === 'shared';
    let status = '';
    if (!e) {
      if (it.to && p > it.to) status = `${fmtPeriodShort(it.to)}で解約`;
      else if (byFrom(it.versions)[0].from > p) status = `${fmtPeriodShort(byFrom(it.versions)[0].from)}から`;
      else if (v.cycle === 'yearly') status = `毎年${v.billMonth}月期に計上`;
    } else if (v.cycle === 'yearly') status = '年払い';
    const parts = [esc(c?.name || '種別なし')];
    if (shared) {
      parts.push(`${esc(memberName(v.payer || 'a'))}が支払い`);
      if (e ? e.ownRatio : v.ratio != null) parts.push(`按分 ${normRatio(v.ratio).join(' : ')}`); // 個別に変えたときだけ
    } else parts.push('個人');
    const sub = parts.join(' ・ ');
    return `<button type="button" class="item ${e ? '' : 'off'} ${state.fixedEditId === it.id ? 'editing' : ''}" data-act="fixed-edit" data-id="${esc(it.id)}">
      <span class="il"><span class="it">${esc(it.name)}</span></span>
      <span class="amt">${yen(v.amount)}</span>
      <span class="is">${sub}${status ? ` ・ ${esc(status)}` : ''}</span>
    </button>`;
  };

  return `<section class="card">
    <div class="total"><h2>${esc(fmtPeriodShort(p))}の固定費</h2><span>${yen(active.reduce((t, e) => t + e.amount, 0))}</span></div>
    <p class="muted">あなたの負担 ${yen(myTotal)}</p>
  </section>
  <div class="items flat">${active.length ? active.map(e => row(list.find(it => it.id === e.fixedId), e)).join('') : '<p class="empty">この期間の固定費はありません</p>'}</div>
  ${others.length ? `<div class="items flat">${others.map(it => row(it, null)).join('')}</div>` : ''}
  ${renderFixedForm()}`;
}
function renderFixedForm() {
  const f = state.fixedForm || (state.fixedForm = newFixedForm());
  const editing = state.fixedEditId && state.data.fixed.find(it => it.id === state.fixedEditId);
  const c = catById(f.categoryId);
  const isShared = c?.kind === 'shared';
  const cycleOpts = [['', '選んでください'], ['monthly', '毎月']].concat(Array.from({ length: 12 }, (_, i) => [`y${i + 1}`, `年払い・毎年${i + 1}月期に計上`]))
    .map(([v, l]) => `<option value="${v}" ${f.cycle === v ? 'selected' : ''} ${v ? '' : 'disabled'}>${l}</option>`).join('');
  return `<form id="fixedForm" class="card" autocomplete="off">
    <h2>${editing ? `変更：${esc(editing.name)}` : '固定費を追加'}</h2>
    <label>名前<input name="name" value="${esc(f.name)}" maxlength="40" placeholder="ここに記入" required></label>
    <label>種別<select name="categoryId">${catOptions(f.categoryId, undefined, true)}</select></label>
    <label>1回の金額<input class="amount" name="amount" inputmode="numeric" value="${esc(f.amount)}" placeholder="ここに記入" required></label>
    ${isShared ? `<fieldset><legend>支払う人</legend>${memberRadios('payer', f.payer)}</fieldset>${ratioField(f.ratio || catRatio(c, f.from))}` : ''}
    <label>計上のしかた<select name="cycle">${cycleOpts}</select></label>
    <label>${editing ? '変更を適用する期間' : '計上を始める期間'}${periodSelect('from', f.from)}</label>
    <div class="actions">
      <button type="submit" class="btn primary">${editing ? '変更を保存' : '追加'}</button>
      ${editing ? `${editing.to
        ? '<button type="button" class="btn" data-act="fixed-resume" data-busy>解約を取り消す</button>'
        : '<button type="button" class="btn danger" data-act="fixed-stop" data-busy>今期で解約</button>'}
        <button type="button" class="btn" data-act="fixed-cancel">やめる</button>` : ''}
    </div>
    ${editing ? '<p class="note"><button type="button" class="linkbtn" data-act="fixed-delete" data-busy>完全に削除</button></p>' : ''}
  </form>`;
}

async function saveFixed() {
  const f = readFixedForm();
  const name = f.name.trim();
  const amount = parseYen(f.amount);
  const c = catById(f.categoryId);
  if (!name) return toast('名前を入力してください', true);
  if (amount <= 0) return toast('金額を入力してください', true);
  if (!c) return toast('種別を選んでください', true);
  if (c.kind === 'shared' && !MEMBERS.includes(f.payer)) return toast('支払う人を選んでください', true);
  if (!f.cycle) return toast('計上のしかたを選んでください', true);
  if (!isPeriodKey(f.from)) return toast('期間を選んでください', true);
  const ratio = c.kind === 'shared' ? parseRatio(f.ratio) : null;
  if (c.kind === 'shared' && !ratio) return toast(RATIO_ERR, true);
  const v = { from: f.from, categoryId: c.id, amount };
  if (f.cycle.startsWith('y')) { v.cycle = 'yearly'; v.billMonth = clamp(parseInt(f.cycle.slice(1), 10) || 1, 1, 12); }
  else v.cycle = 'monthly';
  if (c.kind === 'shared') {
    v.payer = f.payer;
    const own = ownRatio(state.data, c.id, f.from, ratio);
    if (own) v.ratio = own;
  }

  const editId = state.fixedEditId;
  const newId = uid();
  const ok = await mutate(d => {
    const it = editId && d.fixed.find(x => x.id === editId);
    if (it) {
      it.name = name;
      it.versions = byFrom(it.versions.filter(x => x.from !== v.from).concat([v]));
      if (it.to && it.to < v.from) delete it.to;
      it.updatedAt = new Date().toISOString();
    } else {
      d.fixed.push({ id: newId, name, versions: [v], createdAt: new Date().toISOString() });
    }
  }, `固定費の${editId ? '変更' : '追加'}: ${name} ${amount}円`);
  if (!ok) return;
  fixedDone(editId ? `${fmtPeriodShort(v.from)}から変更しました` : '追加しました');
}
function startFixedEdit(id) {
  const it = state.data.fixed.find(x => x.id === id);
  if (!it) return;
  state.fixedEditId = id;
  state.fixedForm = fixedFormFromItem(it);
  state.tab = 'fixed';
  render();
  /* フォームの見出しがヘッダーのすぐ下に来る位置まで送る */
  const form = $('#fixedForm');
  if (form) window.scrollTo({ top: window.scrollY + form.getBoundingClientRect().top - $('#top').offsetHeight - 6, behavior: 'smooth' });
}

/* ---------- 詳細設定 ---------- */
function renderSettings() {
  const d = state.data;
  return `<section class="card"><h2>ログイン中</h2>
    <p><strong>${esc(memberName(me()))}</strong> としてログインしています。</p>
    <div class="actions"><button type="button" class="btn" data-act="logout">ログアウト</button></div>
  </section>

  <form id="passForm" class="card" autocomplete="off"><h2>パスワードの変更</h2>
    <label>今のパスワード<input name="cur" type="password" autocomplete="current-password" required></label>
    <label>新しいパスワード${hint(`${MIN_PASS}文字以上`)}<input name="pass" type="password" autocomplete="new-password" required></label>
    <label>もう一度<input name="pass2" type="password" autocomplete="new-password" required></label>
    <div class="actions"><button type="submit" class="btn">パスワードを変更</button></div>
  </form>

  <form id="namesForm" class="card" autocomplete="off"><h2>名前</h2>
    <label>1人目<input name="a" value="${esc(memberName('a'))}" maxlength="20" required></label>
    <label>2人目<input name="b" value="${esc(memberName('b'))}" maxlength="20" required></label>
    <div class="actions"><button type="submit" class="btn">名前を保存</button></div>
  </form>

  <form id="periodForm" class="card" autocomplete="off"><h2>期間と繰越</h2>
    <label>期初日<select name="startDay">${Array.from({ length: 28 }, (_, i) => `<option value="${i + 1}" ${i + 1 === startDay() ? 'selected' : ''}>${i + 1}日</option>`).join('')}</select></label>
    <label class="check"><input type="checkbox" name="carryover" ${d.carryover ? 'checked' : ''}> <span>残りの予算を翌期に繰り越す</span></label>
    <label>繰越を始める期間${periodSelect('carryFrom', d.carryFrom)}</label>
    <div class="actions"><button type="submit" class="btn">保存</button></div>
  </form>

  <section class="card"><h2>接続</h2>
    <p class="muted">${esc(state.conn.owner)}/${esc(state.conn.repo)} ・ ${esc(state.conn.path)}</p>
    <div class="actions">
      <button type="button" class="btn" data-act="export">自分と共有のデータを書き出す</button>
      <button type="button" class="btn danger" data-act="disconnect">この端末の接続を解除</button>
    </div>
  </section>`;
}

/* ---------- actions ---------- */
async function connect(form) {
  const fd = new FormData(form);
  const conn = {
    owner: String(fd.get('owner')).trim(),
    repo: String(fd.get('repo')).trim(),
    path: String(fd.get('path')).trim().replace(/^\/+/, ''),
    token: String(fd.get('token')).trim(),
  };
  if (!conn.owner || !conn.repo || !conn.path || !conn.token) return toast('すべて入力してください', true);
  state.conn = conn;
  setBusy(true);
  try {
    const repo = await gh('GET', repoUrl());
    if (!repo.private) {
      state.conn = null;
      return toast('このリポジトリは公開されています。データ用は非公開リポジトリにしてください', true);
    }
    const r = await loadRemote();
    store.set(LS_CONN, JSON.stringify(conn), !fd.get('remember'));
    if (r.data) { state.data = r.data; state.sha = r.sha; state.period = currentPeriod(); state.needInit = false; restoreAuth(); }
    else state.needInit = true;
  } catch (e) {
    state.conn = null;
    toast(e.status === 404 ? 'リポジトリが見つからないか、トークンにそのリポジトリへのアクセス権がありません' : e.message, true);
  } finally { setBusy(false); render(); }
}

/* ---------- ログイン ---------- */
function passError(pass, pass2) {
  if (pass.length < MIN_PASS) return `パスワードは${MIN_PASS}文字以上にしてください`;
  if (pass !== pass2) return 'パスワードが一致しません';
  return null;
}
function setLogin(m, remember) {
  state.me = m;
  state.authHash = state.data.members[m].auth.hash;
  state.loginWho = null;
  $('#toast').classList.remove('show'); // 「パスワードが違います」を残さない
  store.set(LS_ME, m);
  store.del(LS_AUTH);
  store.set(LS_AUTH, JSON.stringify({ m, hash: state.authHash }), !remember);
}
function logout() {
  store.del(LS_AUTH);
  state.me = null; state.authHash = null;
  resetEntryForm(); resetFixedForm();
  clearBudget(); state.tab = 'report';
}
/* 端末に残したログインが今のデータのパスワードと合えば復元 */
function restoreAuth() {
  let a = null;
  try { a = JSON.parse(store.get(LS_AUTH) || 'null'); } catch (_) { a = null; }
  if (a && MEMBERS.includes(a.m) && state.data.members[a.m]?.auth?.hash === a.hash) { state.me = a.m; state.authHash = a.hash; }
  else { state.me = null; state.authHash = null; }
}
async function login(form) {
  const fd = new FormData(form);
  const who = fd.get('who') === 'b' ? 'b' : 'a';
  const pass = String(fd.get('pass') || ''), remember = !!fd.get('remember');
  const auth = state.data.members[who]?.auth;
  if (!auth) { const err = passError(pass, String(fd.get('pass2') || '')); if (err) return toast(err, true); }
  /* パスワードの計算は少し時間がかかるので、その間だけ busy にする */
  let ok, newAuth;
  setBusy(true);
  try { if (auth) ok = await checkPass(auth, pass); else newAuth = await makeAuth(pass); }
  catch (e) { return toast(e.message, true); }
  finally { setBusy(false); }
  if (auth) {
    if (!ok) return toast('パスワードが違います', true);
    setLogin(who, remember);
    state.period = currentPeriod();
    render(); window.scrollTo(0, 0);
    return;
  }
  {
    state.me = who; // mutate のコミットメッセージ用
    state.authPending = true;
    const ok = await mutate(d => {
      if (d.members[who].auth) throw new Error('先にパスワードが設定されました。そのパスワードでログインしてください');
      d.members[who].auth = newAuth;
    }, 'パスワードを設定');
    state.authPending = false;
    if (!ok) { state.me = null; render(); return; }
    setLogin(who, remember);
    state.period = currentPeriod();
    toast('パスワードを設定しました'); render();
  }
}
async function changePass(form) {
  const fd = new FormData(form);
  const m = me();
  const pass = String(fd.get('pass') || '');
  const err = passError(pass, String(fd.get('pass2') || ''));
  if (err) return toast(err, true);
  let okCur, newAuth;
  setBusy(true);
  try {
    okCur = await checkPass(state.data.members[m].auth, String(fd.get('cur') || ''));
    if (okCur) newAuth = await makeAuth(pass);
  } catch (e) { return toast(e.message, true); }
  finally { setBusy(false); }
  if (!okCur) return toast('今のパスワードが違います', true);
  const curHash = state.authHash;
  const remember = (() => { try { return !!localStorage.getItem(LS_AUTH); } catch (_) { return true; } })();
  state.authPending = true;
  const ok = await mutate(d => {
    if (d.members[m].auth?.hash !== curHash) throw new Error('パスワードが別の端末で変更されています。ログインし直してください');
    d.members[m].auth = newAuth;
  }, 'パスワードを変更');
  state.authPending = false;
  if (!ok) { render(); return; }
  setLogin(m, remember);
  form.reset();
  toast('パスワードを変更しました');
}

async function createInitial(form) {
  const fd = new FormData(form);
  const who = fd.get('me') === 'b' ? 'b' : 'a';
  const pass = String(fd.get('pass') || '');
  const err = passError(pass, String(fd.get('pass2') || ''));
  if (err) return toast(err, true);
  const data = initialData({ a: String(fd.get('nameA')).trim() || 'A', b: String(fd.get('nameB')).trim() || 'B' });
  setBusy(true);
  try {
    data.members[who].auth = await makeAuth(pass);
    state.sha = await saveRemote(data, null, '家計簿データを作成');
    state.data = data; state.needInit = false; state.period = currentPeriod(); state.tab = 'budget';
    setLogin(who, true);
    toast('作成しました。種別ごとの予算を入れてください');
  } catch (e) {
    toast(e.status === 409 || e.status === 422 ? 'すでにファイルがあります。再接続してください' : e.message, true);
  } finally { setBusy(false); render(); }
}

async function saveEntry() {
  const f = readForm();
  const amount = parseYen(f.amount);
  if (amount <= 0) return toast('金額を入力してください', true);
  if (!isDate(f.date)) return toast('日付を選んでください', true);
  const cat = catById(f.categoryId);
  if (!cat) return toast('種別を選んでください', true);
  const kind = cat.kind;
  if (kind === 'shared' && !MEMBERS.includes(f.payer)) return toast('支払った人を選んでください', true);
  const ratio = kind === 'shared' ? parseRatio(f.ratio) : null;
  if (kind === 'shared' && !ratio) return toast(RATIO_ERR, true);
  const now = new Date().toISOString();
  const old = state.editId && state.data.entries.find(e => e.id === state.editId);
  const entry = { id: state.editId || uid(), date: f.date, kind, categoryId: f.categoryId, amount, memo: f.memo.trim(), by: me(), updatedAt: now };
  if (kind === 'personal') entry.owner = (old && old.kind === 'personal' && old.owner) || me();
  else {
    entry.payer = f.payer;
    const own = ownRatio(state.data, f.categoryId, periodOf(f.date), ratio);
    if (own) entry.ratio = own;
  }
  const wasEdit = !!state.editId;
  const ok = await mutate(d => {
    const i = d.entries.findIndex(e => e.id === entry.id);
    if (i >= 0) { entry.createdAt = d.entries[i].createdAt; d.entries[i] = entry; }
    else { entry.createdAt = now; d.entries.push(entry); }
  }, `${wasEdit ? '編集' : '決済'}: ${catName(entry.categoryId)} ${amount}円`);
  if (!ok) return;
  toast(wasEdit ? '更新しました' : `${yen(amount)} を登録しました`);
  state.editId = null;
  state.form = newForm(f.date);
  if (wasEdit) { state.tab = 'report'; state.reportKind = entry.kind; }
  render();
  if (!wasEdit) $('#entryForm input[name=amount]')?.focus();
}

async function deleteEntry() {
  if (!state.editId || !await ask('この決済を削除しますか？', '削除')) return;
  const id = state.editId;
  const ok = await mutate(d => { d.entries = d.entries.filter(e => e.id !== id); }, '削除');
  if (!ok) return;
  resetEntryForm(); state.tab = 'report';
  toast('削除しました'); render();
}

function startEdit(id) {
  const e = state.data.entries.find(x => x.id === id);
  if (!e) return;
  state.editId = id;
  state.form = { date: e.date, categoryId: e.categoryId, amount: String(e.amount), payer: e.payer || '', ratio: ratioOf(state.data, e.categoryId, periodOf(e.date), e.ratio), memo: e.memo || '' };
  state.tab = 'input';
  render();
  window.scrollTo(0, 0);
}

/* 書き出しは自分の分と共有の分だけ（相手の個人データとパスワード情報は含めない） */
function exportJson() {
  const m = me(), d = structuredClone(state.data);
  const mine = new Set(d.categories.filter(c => c.kind === 'shared' || c.owner === m).map(c => c.id));
  d.categories = d.categories.filter(c => mine.has(c.id));
  d.entries = d.entries.filter(e => e.kind === 'shared' || e.owner === m);
  d.fixed = d.fixed.filter(it => it.versions.every(v => mine.has(v.categoryId)));
  MEMBERS.forEach(x => { delete d.members[x].auth; });
  const blob = new Blob([JSON.stringify(d, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `kakeibo-${todayStr()}.json`;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

/* ---------- events ---------- */
document.addEventListener('click', async ev => {
  const t = ev.target.closest('button');
  if (!t) return;
  if (t.dataset.tab) {
    const to = t.dataset.tab;
    if (state.tab === 'input' && to !== 'input' && state.editId) resetEntryForm();
    if (to === 'input' && state.tab !== 'input' && !state.editId) state.form = null;
    if (to === state.tab || !await leaveBudgetOk()) return;
    if (to === 'fixed' && state.tab !== 'fixed') resetFixedForm();
    clearBudget();
    state.tab = to; render(); window.scrollTo(0, 0); return;
  }
  const act = t.dataset.act;
  if (!act || state.busy) return;
  const d = state.data, p = state.period;
  switch (act) {
    case 'prev':
    case 'next':
      if (!await leaveBudgetOk()) return;
      syncForms();
      clearBudget();
      state.period = addMonth(state.period, act === 'prev' ? -1 : 1);
      if (!state.editId) state.form = null;
      if (!state.fixedEditId) state.fixedForm = null;
      render(); break;
    case 'reload':
      if (!await leaveBudgetOk()) return;
      clearBudget(); refresh(false); break;
    case 'rkind': state.reportKind = t.dataset.kind; render(); break;
    case 'edit': startEdit(t.dataset.id); break;
    case 'cancel-edit': resetEntryForm(); state.tab = 'report'; render(); break;
    case 'delete-entry': deleteEntry(); break;

    case 'approve': {
      const m = me(), o = other(m);
      const b = periodBalance(d, p);
      const msg = b.owe ? `${memberName(b.from)} → ${memberName(b.to)} に ${yen(b.owe)} を渡す内容で、${fmtPeriodShort(p)}の精算を承認しますか？` : `${fmtPeriodShort(p)}の精算を、差額なしで承認しますか？`;
      if (!await ask(msg, '承認する')) return;
      let both = false;
      const ok = await mutate(dd => {
        const nb = periodBalance(dd, p);
        if (nb.owe !== b.owe || nb.from !== b.from) throw new Error('精算額が変わりました。内容を確かめてもう一度承認してください');
        const cur = dd.settled[p];
        const prevOk = recMatches(cur, nb) ? (cur.ok || {}) : {};
        dd.settled[p] = { amount: nb.owe, from: nb.from, to: nb.to, ok: { ...prevOk, [m]: todayStr() } };
        both = !!dd.settled[p].ok[o];
      }, `精算の承認: ${fmtPeriodShort(p)} ${b.owe}円`);
      if (ok) toast(both ? 'ふたりが承認したので精算済みになりました' : `承認しました。${memberName(o)}さんの承認待ちです`);
      break;
    }
    case 'unapprove': {
      const m = me();
      if (!await ask(`${fmtPeriodShort(p)}の精算の承認を取り消しますか？${d.settled[p]?.ok?.[other(m)] ? '精算済みではなくなります。' : ''}`, '取り消す')) return;
      if (await mutate(dd => {
        const r = dd.settled[p];
        if (!r) return;
        if (r.ok) delete r.ok[m];
        dd.categories.forEach(c => { if (c.frozen) delete c.frozen[p]; }); // 精算済みでなくなった期間は今の比率に戻る
        if (!r.ok || !Object.keys(r.ok).length) delete dd.settled[p];
      }, `精算の承認取消: ${fmtPeriodShort(p)}`)) toast('承認を取り消しました');
      break;
    }

    case 'fixed-edit':
      if (state.tab !== 'fixed' && !await leaveBudgetOk()) return;
      startFixedEdit(t.dataset.id); break;
    case 'fixed-cancel': resetFixedForm(); render(); break;
    case 'fixed-stop': {
      const id = state.fixedEditId;
      const it = d.fixed.find(x => x.id === id);
      if (!it || !await ask(`「${it.name}」を${fmtPeriodShort(p)}まで計上して、次の期から止めますか？`, '解約する')) return;
      if (await mutate(dd => { const x = dd.fixed.find(y => y.id === id); if (x) x.to = p; }, `固定費の解約: ${it.name}`)) fixedDone('解約しました');
      break;
    }
    case 'fixed-resume': {
      const id = state.fixedEditId;
      if (await mutate(dd => { const x = dd.fixed.find(y => y.id === id); if (x) delete x.to; }, '固定費の解約取消')) fixedDone('解約を取り消しました');
      break;
    }
    case 'fixed-delete': {
      const id = state.fixedEditId;
      const it = d.fixed.find(x => x.id === id);
      if (!it || !await ask(`「${it.name}」を全期間から削除しますか？過去の期間の予算や精算からも消えます。解約なら「今期で解約」を使ってください。`, '削除')) return;
      if (await mutate(dd => { dd.fixed = dd.fixed.filter(x => x.id !== id); }, `固定費の削除: ${it.name}`)) fixedDone('削除しました');
      break;
    }

    case 'cat-add': { // 入力欄の行を足す（保存は「予算を保存」）
      const r = { id: uid(), kind: t.dataset.kind, isNew: true, name: '', amountRaw: '', rawRatio: null, type: '' };
      const box = $('.brows', t.closest('section'));
      box.insertAdjacentHTML('beforeend', budgetRowHtml(r, p, me(), () => 0));
      $('.brow:last-child input[data-f=name]', box).focus();
      updateBudgetDirty();
      break;
    }
    case 'cat-drop': t.closest('.brow').remove(); updateBudgetDirty(); break;
    case 'cat-move': {
      const row = t.closest('.brow');
      const up = Number(t.dataset.dir) < 0;
      const sib = up ? row.previousElementSibling : row.nextElementSibling;
      if (!sib) return;
      if (up) sib.before(row); else sib.after(row);
      t.focus();
      updateBudgetDirty();
      break;
    }
    case 'cat-del': {
      const id = t.dataset.id;
      const c = catById(id);
      const draft = budgetDraft();
      if (draft.error) return toast(draft.error, true);
      const used = categoryInUse(d, id);
      const msg = used
        ? `「${c.name}」は決済や固定費で使われているので、${fmtPeriodShort(p)}から予算を0にして非表示にします。過去の記録は残ります。よろしいですか？`
        : `「${c.name}」を削除しますか？`;
      if (!await ask(msg + (state.budgetDirty ? '保存していない予算の変更も一緒に保存します。' : ''), used ? '非表示にする' : '削除')) return;
      if (await mutate(dd => {
        collectBudget(dd, p, draft.rows);
        const x = dd.categories.find(y => y.id === id);
        if (!x) return;
        if (categoryInUse(dd, id)) { x.archived = true; setPlan(x, p, 0); }
        else dd.categories = dd.categories.filter(y => y.id !== id);
      }, `種別の削除: ${c.name}`)) { clearBudget(); render(); toast(used ? '非表示にしました' : '削除しました'); }
      break;
    }
    case 'cat-restore': {
      const id = t.dataset.id;
      const draft = budgetDraft();
      if (draft.error) return toast(draft.error, true);
      if (await mutate(dd => { collectBudget(dd, p, draft.rows); const x = dd.categories.find(y => y.id === id); if (x) delete x.archived; }, '種別の復元')) {
        clearBudget(); render(); toast('戻しました。予算を入れてください');
      }
      break;
    }
    case 'export': exportJson(); break;
    case 'logout':
      if (!await ask('ログアウトしますか？', 'ログアウト')) return;
      logout(); render(); window.scrollTo(0, 0);
      break;
    case 'disconnect':
      if (await ask('この端末からトークンを消して接続を解除しますか？データは消えません。', '解除する')) {
        store.del(LS_CONN); logout();
        state.conn = null; state.data = null; state.sha = null; render();
      }
      break;
  }
});

document.addEventListener('submit', async ev => {
  ev.preventDefault();
  if (state.busy) return;
  const f = ev.target;
  const fd = new FormData(f);
  switch (f.id) {
    case 'connForm': connect(f); break;
    case 'loginForm': login(f); break;
    case 'passForm': changePass(f); break;
    case 'initForm': createInitial(f); break;
    case 'entryForm': saveEntry(); break;
    case 'fixedForm': saveFixed(); break;
    case 'budgetForm': {
      const p = state.period;
      const draft = budgetDraft();
      if (draft.error) return toast(draft.error, true);
      if (await mutate(d => collectBudget(d, p, draft.rows), `予算の変更: ${fmtPeriodShort(p)}`)) {
        clearBudget(); render(); toast('保存しました');
      }
      break;
    }
    case 'namesForm': {
      const a = String(fd.get('a')).trim(), b = String(fd.get('b')).trim();
      if (!a || !b) return toast('名前を入力してください', true);
      if (await mutate(d => { d.members.a.name = a; d.members.b.name = b; }, '名前の変更')) toast('保存しました');
      break;
    }
    case 'periodForm': {
      const sd = clamp(parseInt(fd.get('startDay'), 10) || DEFAULT_START_DAY, 1, 28);
      const carryFrom = String(fd.get('carryFrom')).trim();
      if (!isPeriodKey(carryFrom)) return toast('繰越を始める期間を選んでください', true);
      const carry = !!fd.get('carryover');
      if (sd !== startDay() && !await ask('期初日を変えると、過去の記録の期間の振り分けも変わります。よろしいですか？', '変更する')) return;
      if (await mutate(d => { d.startDay = sd; d.carryover = carry; d.carryFrom = carryFrom; }, '期間設定の変更')) {
        state.period = currentPeriod(); toast('保存しました'); render();
      }
      break;
    }
  }
});

document.addEventListener('change', ev => {
  const t = ev.target;
  if (t.name === 'who' && t.closest('#loginForm')) { state.loginWho = t.value === 'b' ? 'b' : 'a'; render(); $('#loginForm input[name=pass]')?.focus(); return; }
  /* 種別を変えたら、按分の比率をその種別のものに入れ直す */
  if (t.name === 'categoryId' && t.closest('#entryForm, #fixedForm')) {
    syncForms();
    const c = catById(t.value);
    const isEntry = !!t.closest('#entryForm');
    const f = isEntry ? state.form : state.fixedForm;
    const p = isEntry ? (isDate(f.date) ? periodOf(f.date) : state.period) : (isPeriodKey(f.from) ? f.from : state.period);
    if (c?.kind === 'shared') f.ratio = catRatio(c, p);
    render();
  }
});
document.addEventListener('input', ev => {
  if (ev.target.closest('#entryForm, #fixedForm')) updatePreview();
  if (ev.target.closest('#budgetForm')) updateBudgetDirty();
});
document.addEventListener('change', ev => { if (ev.target.closest('#budgetForm')) updateBudgetDirty(); });
/* 日付のホイール：止まったら値を決める。項目を押したらそこまで回す */
const wheelTimers = new WeakMap();
document.addEventListener('scroll', ev => {
  const col = ev.target;
  if (!(col instanceof Element) || !col.classList.contains('wcol')) return;
  clearTimeout(wheelTimers.get(col));
  wheelTimers.set(col, setTimeout(() => wheelSettle(col), 140));
}, true);
document.addEventListener('click', ev => {
  const it = ev.target.closest('.witem');
  if (!it) return;
  const col = it.parentElement;
  col.scrollTo({ top: $$('.witem', col).indexOf(it) * WHEEL_ROW, behavior: 'smooth' });
});
document.addEventListener('keydown', ev => {
  const col = ev.target.closest?.('.wcol');
  if (!col || !['ArrowUp', 'ArrowDown'].includes(ev.key)) return;
  ev.preventDefault();
  col.scrollTo({ top: col.scrollTop + (ev.key === 'ArrowUp' ? -WHEEL_ROW : WHEEL_ROW), behavior: 'smooth' });
});
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && state.data) refresh(true);
});

/* ---------- boot ---------- */
(async function boot() {
  try { state.conn = JSON.parse(store.get(LS_CONN) || 'null'); } catch (_) { state.conn = null; }
  if (!state.conn) { render(); return; }
  setBusy(true);
  $('#view').innerHTML = '<p class="empty">読み込み中…</p>';
  try {
    const r = await loadRemote();
    if (r.data) { state.data = r.data; state.sha = r.sha; state.period = currentPeriod(); restoreAuth(); }
    else state.needInit = true;
  } catch (e) {
    toast(e.message, true);
    if (e.status === 401) { store.del(LS_CONN); state.conn = null; }
  } finally { setBusy(false); render(); }
})();
