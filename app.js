/* Mis finanzas — app local y cifrada.
   Los datos se guardan SOLO en este aparato (localStorage), cifrados con AES-GCM 256
   usando una clave derivada de tu contraseña (PBKDF2-SHA256, 600.000 iteraciones).
   La contraseña nunca se guarda ni se envía a ningún sitio. */
'use strict';

const STORE_KEY = 'misFinanzas.v1';
const PREF_KEY = 'misFinanzas.prefs';
const ITER = 600000;
const LIMITES = { cuentas: 5, fijosGastos: 15, fijosIngresos: 5, extras: 100, gastos: 1000, etiquetas: 20 };
const ETIQUETAS_DEF = ['Super','Ocio','Mensual','Suscripciones','Transporte','Salud','Hogar','Ropa','Regalos','Restaurantes','Mascotas','Formación','Imprevistos','Otros'];
const COLORES = ['#0f766e','#2563eb','#d97706','#db2777','#7c3aed','#16a34a','#dc2626','#0891b2','#ca8a04','#4f46e5','#ea580c','#059669','#9333ea','#64748b','#be123c','#0284c7','#65a30d','#c026d3','#a16207','#475569'];
const MESES = ['enero','febrero','marzo','abril','mayo','junio','julio','agosto','septiembre','octubre','noviembre','diciembre'];

let KEY = null;       // CryptoKey en memoria mientras está desbloqueada
let SALT = null;
let D = null;         // datos descifrados
let tab = 'inicio';
let mesVista = null;  // 'YYYY-MM' del resumen
let movTipo = 'gastos', movMes = 'todos', movBuscar = '';
let lockTimer = null;

/* ---------- utilidades ---------- */
const $ = (s, el = document) => el.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt = new Intl.NumberFormat('es-ES', { style: 'currency', currency: 'EUR' });
const eur = n => fmt.format(Math.round((+n || 0) * 100) / 100);
const pct = n => (Math.round((n || 0) * 1000) / 10).toLocaleString('es-ES') + ' %';
const num = v => { if (typeof v === 'number') return v; const s = String(v ?? '').trim().replace(/\s|€/g, ''); if (!s) return 0; const t = s.includes(',') ? s.replace(/\./g, '').replace(',', '.') : s; const n = parseFloat(t); return isNaN(n) ? 0 : n; };
const pad = n => String(n).padStart(2, '0');
const hoy = () => { const d = new Date(); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; };
const mesDe = f => f.slice(0, 7);
const mesActual = () => mesDe(hoy());
const finMes = ym => { const [y, m] = ym.split('-').map(Number); return `${ym}-${pad(new Date(y, m, 0).getDate())}`; };
const sumaMes = (ym, k) => { let [y, m] = ym.split('-').map(Number); m += k; y += Math.floor((m - 1) / 12); m = ((m - 1) % 12 + 12) % 12 + 1; return `${y}-${pad(m)}`; };
const difMeses = (a, b) => { const [ya, ma] = a.split('-').map(Number), [yb, mb] = b.split('-').map(Number); return (yb - ya) * 12 + (mb - ma); };
const nombreMes = ym => { const [y, m] = ym.split('-').map(Number); return `${MESES[m - 1]} ${y}`; };
const fechaCorta = f => f ? f.split('-').reverse().join('/') : '';
const sum = (arr, f) => arr.reduce((a, x) => a + (+f(x) || 0), 0);
const uid = () => Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
function toast(msg) { const t = $('#toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(t._t); t._t = setTimeout(() => t.classList.remove('show'), 2600); }
function prefs() { try { return Object.assign({ autolock: 5 }, JSON.parse(localStorage.getItem(PREF_KEY) || '{}')); } catch { return { autolock: 5 }; } }

/* ---------- cifrado ---------- */
async function derivar(pw, salt, iter = ITER) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function cifrar(obj, key, salt) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(obj)));
  return { app: 'mis-finanzas', v: 1, iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(ct) };
}
async function descifrar(env, key) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(env.iv) }, key, unb64(env.ct));
  return JSON.parse(new TextDecoder().decode(pt));
}
async function guardar() {
  D.updatedAt = new Date().toISOString();
  localStorage.setItem(STORE_KEY, JSON.stringify(await cifrar(D, KEY, SALT)));
}

function datosVacios() {
  return { v: 1, updatedAt: null, inicio: mesActual(), cuentas: [], fijosGastos: [], fijosIngresos: [], extras: [], gastos: [], etiquetas: ETIQUETAS_DEF.slice(), reales: {}, previstoManual: null };
}

/* ---------- bloqueo ---------- */
function mostrarBloqueo() {
  KEY = null; D = null; SALT = null;
  $('#main').innerHTML = '';
  $('#app').classList.add('hidden'); $('#lock').classList.remove('hidden');
  const hay = !!localStorage.getItem(STORE_KEY);
  $('#form-crear').classList.toggle('hidden', hay);
  $('#form-entrar').classList.toggle('hidden', !hay);
  $('#lock-msg').textContent = '';
  document.querySelectorAll('#lock input').forEach(i => i.value = '');
  setTimeout(() => (hay ? $('#pw') : $('#pw-new1')).focus(), 50);
}
let fallos = 0;
$('#form-entrar').addEventListener('submit', async e => {
  e.preventDefault();
  const pw = $('#pw').value; $('#pw').value = '';
  $('#lock-msg').textContent = 'Comprobando…';
  try {
    const env = JSON.parse(localStorage.getItem(STORE_KEY));
    const salt = unb64(env.salt);
    const key = await derivar(pw, salt, env.iter || ITER);
    D = Object.assign(datosVacios(), await descifrar(env, key));
    KEY = key; SALT = salt; fallos = 0;
    if ((env.iter || ITER) !== ITER) await guardar();
    entrar();
  } catch {
    fallos++;
    $('#lock-msg').textContent = 'Contraseña incorrecta.';
    if (fallos >= 3) { const b = $('#form-entrar button'); b.disabled = true; setTimeout(() => b.disabled = false, 2000 * fallos); }
  }
});
$('#form-crear').addEventListener('submit', async e => {
  e.preventDefault();
  const a = $('#pw-new1').value, b = $('#pw-new2').value;
  if (a.length < 8) { $('#lock-msg').textContent = 'Mínimo 8 caracteres.'; return; }
  if (a !== b) { $('#lock-msg').textContent = 'Las contraseñas no coinciden.'; return; }
  $('#pw-new1').value = $('#pw-new2').value = '';
  SALT = crypto.getRandomValues(new Uint8Array(16));
  KEY = await derivar(a, SALT);
  D = datosVacios();
  await guardar();
  entrar();
  setTimeout(() => bienvenida(), 300);
});
function entrar() {
  $('#lock').classList.add('hidden'); $('#app').classList.remove('hidden');
  mesVista = mesActual();
  render();
  reiniciarAutobloqueo();
}
function reiniciarAutobloqueo() {
  clearTimeout(lockTimer);
  const min = +prefs().autolock || 5;
  if (KEY) lockTimer = setTimeout(mostrarBloqueo, min * 60000);
}
['click', 'keydown', 'touchstart', 'scroll'].forEach(ev => document.addEventListener(ev, reiniciarAutobloqueo, { passive: true }));
let ocultoDesde = 0;
document.addEventListener('visibilitychange', () => {
  if (document.hidden) ocultoDesde = Date.now();
  else if (KEY && ocultoDesde && Date.now() - ocultoDesde > (+prefs().autolock || 5) * 60000) mostrarBloqueo();
});
$('#btn-lock').onclick = mostrarBloqueo;

/* ---------- cálculos (mismos que el Excel) ---------- */
const enMes = (f, ym) => f && f.slice(0, 7) === ym;
const fijoIngCuenta = n => sum(D.fijosIngresos.filter(x => x.cuenta === n), x => x.importe);
const fijoGasCuenta = n => sum(D.fijosGastos.filter(x => x.cuenta === n), x => x.importe);
const totalFijosIng = () => sum(D.fijosIngresos, x => x.importe);
const totalFijosGas = () => sum(D.fijosGastos, x => x.importe);
const cuentaFijos = ym => ym >= (D.inicio || '0000-00');

function detalleCuenta(c, hasta = hoy()) {
  const fi = fijoIngCuenta(c.nombre), fg = fijoGasCuenta(c.nombre);
  if (!c.fecha) return { fi, fg, meses: 0, ext: 0, gas: 0, est: +c.saldo || 0 };
  const ext = sum(D.extras.filter(x => x.cuenta === c.nombre && x.fecha > c.fecha && x.fecha <= hasta), x => x.importe);
  const gas = sum(D.gastos.filter(x => x.cuenta === c.nombre && x.fecha > c.fecha && x.fecha <= hasta), x => x.importe);
  const meses = Math.max(0, difMeses(mesDe(c.fecha), mesDe(hasta)));
  return { fi, fg, meses, ext, gas, est: (+c.saldo || 0) + ext - gas + (fi - fg) * meses };
}
const totalEstimado = () => sum(D.cuentas, c => detalleCuenta(c).est);
const dineroFinMes = ym => sum(D.cuentas.filter(c => c.nombre && c.fecha), c => detalleCuenta(c, finMes(ym)).est);
const diaMes = ym => sum(D.gastos.filter(x => enMes(x.fecha, ym)), x => x.importe);
const extrasMes = ym => sum(D.extras.filter(x => enMes(x.fecha, ym)), x => x.importe);

function resumenMes(ym) {
  const fijos = cuentaFijos(ym);
  const r = {};
  r.ingFijos = fijos ? totalFijosIng() : 0;
  r.extras = extrasMes(ym);
  r.totalIng = r.ingFijos + r.extras;
  r.gasFijos = fijos ? totalFijosGas() : 0;
  r.dia = diaMes(ym);
  r.totalGas = r.gasFijos + r.dia;
  r.balance = r.totalIng - r.totalGas;
  r.pct = r.totalIng ? r.totalGas / r.totalIng : 0;
  r.porCuenta = D.cuentas.filter(c => c.nombre).map(c => {
    const entra = (fijos ? fijoIngCuenta(c.nombre) : 0) + sum(D.extras.filter(x => x.cuenta === c.nombre && enMes(x.fecha, ym)), x => x.importe);
    const sale = (fijos ? fijoGasCuenta(c.nombre) : 0) + sum(D.gastos.filter(x => x.cuenta === c.nombre && enMes(x.fecha, ym)), x => x.importe);
    return { nombre: c.nombre, entra, sale, neto: entra - sale };
  });
  r.porEtiqueta = D.etiquetas.filter(Boolean).map(e => {
    const dia = sum(D.gastos.filter(x => x.etiqueta === e && enMes(x.fecha, ym)), x => x.importe);
    const fj = fijos ? sum(D.fijosGastos.filter(x => x.etiqueta === e), x => x.importe) : 0;
    return { etiqueta: e, dia, fijos: fj, total: dia + fj };
  });
  r.totalEtiq = sum(r.porEtiqueta, x => x.total);
  r.sinEtiqueta = r.dia - sum(r.porEtiqueta, x => x.dia);
  return r;
}
function anio(y) {
  let acum = 0;
  return MESES.map((m, i) => {
    const ym = `${y}-${pad(i + 1)}`, f = cuentaFijos(ym);
    const ing = (f ? totalFijosIng() : 0) + extrasMes(ym), fj = f ? totalFijosGas() : 0, dia = diaMes(ym);
    const tot = fj + dia, bal = ing - tot; acum += bal;
    return { ym, mes: m, ing, fj, dia, tot, bal, acum };
  });
}
function registros() {
  const act = mesActual(), out = [];
  for (let i = 0; i < 24; i++) {
    const ym = sumaMes(D.inicio, i);
    if (ym > act) { out.push({ ym, futuro: true, real: D.reales[ym] }); continue; }
    const ing = totalFijosIng() + extrasMes(ym), fj = totalFijosGas(), dia = diaMes(ym), tot = fj + dia;
    const calc = dineroFinMes(ym), real = D.reales[ym];
    out.push({ ym, ing, fj, dia, tot, bal: ing - tot, calc, real, dif: (real === undefined || real === null || real === '') ? null : real - calc, estado: finMes(ym) < hoy() ? 'Cerrado' : 'En curso' });
  }
  return out;
}
function gastoPrevisto() {
  if (D.previstoManual !== null && D.previstoManual !== undefined && D.previstoManual !== '') return { v: +D.previstoManual, manual: true };
  const cerr = registros().filter(r => r.estado === 'Cerrado');
  if (cerr.length) return { v: sum(cerr, r => r.dia) / cerr.length, manual: false, n: cerr.length };
  return { v: diaMes(mesActual()), manual: false, n: 0 };
}
function prevision() {
  const p = gastoPrevisto().v, act = mesActual(), out = [];
  let dinero = 0;
  for (let i = 0; i < 3; i++) {
    const ym = sumaMes(act, i), gastado = diaMes(ym);
    const ing = totalFijosIng() + extrasMes(ym), fj = totalFijosGas();
    const dia = i === 0 ? Math.max(p, gastado) : p;
    const bal = ing - fj - dia;
    dinero = i === 0 ? dineroFinMes(ym) - Math.max(0, dia - gastado) : dinero + bal;
    out.push({ ym, ing, fj, dia, bal, dinero });
  }
  return out;
}

/* ---------- gráficos SVG ---------- */
function donut(segs, size = 170) {
  const tot = sum(segs, s => s.value);
  const r = 60, c = 2 * Math.PI * r;
  if (!tot) return `<svg width="${size}" height="${size}" viewBox="0 0 160 160"><circle cx="80" cy="80" r="${r}" fill="none" stroke="var(--line)" stroke-width="22"/><text x="80" y="85" text-anchor="middle" fill="var(--muted)" font-size="13">Sin gastos</text></svg>`;
  let off = 0, arcs = '';
  segs.filter(s => s.value > 0).forEach(s => {
    const len = s.value / tot * c;
    arcs += `<circle cx="80" cy="80" r="${r}" fill="none" stroke="${s.color}" stroke-width="22" stroke-dasharray="${len} ${c - len}" stroke-dashoffset="${-off}" transform="rotate(-90 80 80)"><title>${esc(s.label)}: ${eur(s.value)}</title></circle>`;
    off += len;
  });
  return `<svg width="${size}" height="${size}" viewBox="0 0 160 160">${arcs}<text x="80" y="76" text-anchor="middle" fill="var(--muted)" font-size="11">Total</text><text x="80" y="94" text-anchor="middle" fill="currentColor" font-size="15" font-weight="700">${eur(tot)}</text></svg>`;
}
function barras(filas) {
  const W = 720, H = 220, pl = 46, pb = 24, pt = 10;
  const max = Math.max(1, ...filas.flatMap(f => [f.a, f.b]));
  const bw = (W - pl) / filas.length;
  const y = v => pt + (H - pt - pb) * (1 - v / max);
  let g = '';
  for (let i = 0; i <= 4; i++) { const v = max * i / 4; g += `<line x1="${pl}" x2="${W}" y1="${y(v)}" y2="${y(v)}" stroke="var(--line)"/><text x="${pl - 6}" y="${y(v) + 4}" text-anchor="end" font-size="10" fill="var(--muted)">${Math.round(v)}</text>`; }
  filas.forEach((f, i) => {
    const x = pl + i * bw + bw * .15, w = bw * .33;
    g += `<rect x="${x}" y="${y(f.a)}" width="${w}" height="${y(0) - y(f.a)}" rx="3" fill="var(--pos)"><title>${esc(f.label)} · ingresos ${eur(f.a)}</title></rect>`;
    g += `<rect x="${x + w + 2}" y="${y(f.b)}" width="${w}" height="${y(0) - y(f.b)}" rx="3" fill="var(--neg)" opacity=".8"><title>${esc(f.label)} · gastos ${eur(f.b)}</title></rect>`;
    g += `<text x="${pl + i * bw + bw / 2}" y="${H - 6}" text-anchor="middle" font-size="10" fill="var(--muted)">${esc(f.label)}</text>`;
  });
  return `<svg viewBox="0 0 ${W} ${H}" width="100%" preserveAspectRatio="xMidYMid meet">${g}</svg>`;
}
function lineas(puntos, series) {
  const W = 720, H = 220, pl = 56, pb = 24, pt = 10;
  const vals = puntos.flatMap(p => series.map(s => p[s.k])).filter(v => v !== null && v !== undefined && v !== '' && !isNaN(v));
  if (!vals.length) return '<p class="muted">Aún no hay datos.</p>';
  let mn = Math.min(0, ...vals), mx = Math.max(...vals); if (mx === mn) mx = mn + 1;
  const x = i => pl + (W - pl - 10) * (puntos.length === 1 ? .5 : i / (puntos.length - 1));
  const y = v => pt + (H - pt - pb) * (1 - (v - mn) / (mx - mn));
  let g = '';
  for (let i = 0; i <= 4; i++) { const v = mn + (mx - mn) * i / 4; g += `<line x1="${pl}" x2="${W}" y1="${y(v)}" y2="${y(v)}" stroke="var(--line)"/><text x="${pl - 6}" y="${y(v) + 4}" text-anchor="end" font-size="10" fill="var(--muted)">${Math.round(v)}</text>`; }
  puntos.forEach((p, i) => { g += `<text x="${x(i)}" y="${H - 6}" text-anchor="middle" font-size="10" fill="var(--muted)">${esc(p.label)}</text>`; });
  series.forEach(s => {
    const pts = puntos.map((p, i) => [i, p[s.k]]).filter(([, v]) => v !== null && v !== undefined && v !== '' && !isNaN(v));
    if (pts.length > 1) g += `<polyline fill="none" stroke="${s.color}" stroke-width="2.5" ${s.dash ? 'stroke-dasharray="6 4"' : ''} points="${pts.map(([i, v]) => `${x(i)},${y(v)}`).join(' ')}"/>`;
    pts.forEach(([i, v]) => g += `<circle cx="${x(i)}" cy="${y(v)}" r="3.5" fill="${s.color}"><title>${esc(puntos[i].label)} · ${esc(s.label)}: ${eur(v)}</title></circle>`);
  });
  return `<svg viewBox="0 0 ${W} ${H}" width="100%">${g}</svg><div class="row small muted" style="flex:0">${series.map(s => `<span style="flex:0;white-space:nowrap"><span class="dot" style="display:inline-block;width:10px;height:10px;border-radius:3px;background:${s.color}"></span> ${esc(s.label)}</span>`).join('')}</div>`;
}
const signo = n => n < 0 ? 'neg' : 'pos';

/* ---------- vistas ---------- */
function render() {
  document.querySelectorAll('#nav button').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
  const v = { inicio: vInicio, movs: vMovs, fijos: vFijos, cuentas: vCuentas, registros: vRegistros, ajustes: vAjustes }[tab];
  $('#main').innerHTML = v();
  enlazar();
}
document.querySelectorAll('#nav button').forEach(b => b.onclick = () => { tab = b.dataset.tab; render(); window.scrollTo(0, 0); });

function selectorMes() {
  return `<div class="toolbar"><button class="btn sm" data-act="mes-prev">‹</button><strong style="text-transform:capitalize;min-width:9em;text-align:center">${nombreMes(mesVista)}</strong><button class="btn sm" data-act="mes-next">›</button>${mesVista !== mesActual() ? '<button class="btn sm" data-act="mes-hoy">Hoy</button>' : ''}</div>`;
}

function vInicio() {
  if (!D.cuentas.length && !D.gastos.length && !D.fijosGastos.length) {
    return `<div class="card"><h2>¡Bienvenido!</h2><p>Aún no hay datos en este aparato. Puedes cargar tu Excel actual o una copia cifrada de otro aparato, o empezar creando tus cuentas.</p>
    <div class="row"><button class="btn primary" data-act="importar-xlsx">📥 Cargar mi Excel</button><button class="btn" data-act="cargar-copia">🔐 Cargar copia cifrada</button><button class="btn" data-act="ir-cuentas">🏦 Empezar con mis cuentas</button></div></div>`;
  }
  const r = resumenMes(mesVista), total = totalEstimado();
  const aguanta = r.balance >= 0 ? 'Sin déficit' : (total / -r.balance).toLocaleString('es-ES', { maximumFractionDigits: 1 }) + ' meses';
  const etiq = r.porEtiqueta.map((e, i) => ({ label: e.etiqueta, value: e.total, color: COLORES[i % COLORES.length] })).filter(s => s.value > 0).sort((a, b) => b.value - a.value);
  if (r.sinEtiqueta > 0.005) etiq.push({ label: 'Sin etiqueta', value: r.sinEtiqueta, color: '#94a3b8' });
  const prev = prevision();
  const y = +mesVista.slice(0, 4), an = anio(y);
  return selectorMes() + `
  <div class="grid">
    <div class="card kpi big"><div class="lbl">Dinero total en cuentas (estimado hoy)</div><div class="val">${eur(total)}</div></div>
    <div class="card kpi"><div class="lbl">Balance del mes</div><div class="val ${signo(r.balance)}">${eur(r.balance)}</div><div class="small muted">Entra ${eur(r.totalIng)} · Sale ${eur(r.totalGas)}</div></div>
    <div class="card kpi"><div class="lbl">Meses que aguantas al ritmo de este mes</div><div class="val">${aguanta}</div></div>
    <div class="card kpi"><div class="lbl">% de ingresos gastado</div><div class="val ${r.pct > 1 ? 'neg' : ''}">${pct(r.pct)}</div><div class="bar"><i style="width:${Math.min(100, r.pct * 100)}%;background:${r.pct > 1 ? 'var(--neg)' : 'var(--pri2)'}"></i></div></div>
  </div>
  <div class="grid section">
    <div class="card"><h3>Mis cuentas</h3>${D.cuentas.map(c => { const d = detalleCuenta(c); return `<div class="acc"><div><strong>${esc(c.nombre)}</strong><div class="small muted">Saldo ${eur(c.saldo)} a ${fechaCorta(c.fecha) || '—'}</div></div><div class="${signo(d.est)}" style="font-weight:700">${eur(d.est)}</div></div>`; }).join('') || '<p class="muted">Sin cuentas.</p>'}</div>
    <div class="card"><h3>Gasto por etiqueta</h3><div class="chart-row">${donut(etiq)}<div class="legend">${etiq.slice(0, 8).map(s => `<div><span class="dot" style="background:${s.color}"></span>${esc(s.label)} · <strong>${eur(s.value)}</strong> <span class="muted">${pct(s.value / (r.totalGas || 1))}</span></div>`).join('')}</div></div></div>
  </div>
  <div class="grid section">
    <div class="card"><h3>Balance del mes</h3><table>
      <tr><td>Ingresos fijos</td><td class="n">${eur(r.ingFijos)}</td></tr>
      <tr><td>Ingresos extra del mes</td><td class="n">${eur(r.extras)}</td></tr>
      <tr class="total"><td>Total ingresos</td><td class="n pos">${eur(r.totalIng)}</td></tr>
      <tr><td>Gastos fijos</td><td class="n">${eur(r.gasFijos)}</td></tr>
      <tr><td>Gastos del día a día</td><td class="n">${eur(r.dia)}</td></tr>
      <tr class="total"><td>Total gastos</td><td class="n neg">${eur(r.totalGas)}</td></tr>
      <tr class="total"><td>Balance</td><td class="n ${signo(r.balance)}">${eur(r.balance)}</td></tr></table>
      ${!cuentaFijos(mesVista) ? '<p class="small muted">Los fijos no cuentan antes del mes de inicio (Ajustes).</p>' : ''}</div>
    <div class="card"><h3>Por cuenta (mes)</h3><div class="tbl-wrap"><table><tr><th>Cuenta</th><th class="n">Entra</th><th class="n">Sale</th><th class="n">Neto</th></tr>
      ${r.porCuenta.map(c => `<tr><td>${esc(c.nombre)}</td><td class="n">${eur(c.entra)}</td><td class="n">${eur(c.sale)}</td><td class="n ${signo(c.neto)}">${eur(c.neto)}</td></tr>`).join('')}</table></div></div>
  </div>
  <div class="card section"><h3>Previsión a 2 meses vista</h3><div class="grid">${prev.map((p, i) => `<div><div class="small muted" style="text-transform:capitalize">${nombreMes(p.ym)}${i === 0 ? ' (este mes)' : ''}</div><div style="font-size:1.3rem;font-weight:700" class="${signo(p.dinero)}">${eur(p.dinero)}</div><div class="small muted">Balance previsto <span class="${signo(p.bal)}">${eur(p.bal)}</span></div></div>`).join('')}</div><p class="small muted">Dinero previsto a fin de cada mes. Gasto día a día previsto: ${eur(gastoPrevisto().v)}/mes.</p></div>
  <div class="card section"><h3>Año ${y}</h3>${barras(an.map(m => ({ label: m.mes.slice(0, 3), a: m.ing, b: m.tot })))}
    <details><summary class="muted small" style="cursor:pointer">Ver tabla del año</summary><div class="tbl-wrap"><table><tr><th>Mes</th><th class="n">Ingresos</th><th class="n">Gastos fijos</th><th class="n">Día a día</th><th class="n">Total gastos</th><th class="n">Balance</th><th class="n">Ahorro acumulado</th></tr>
    ${an.map(m => `<tr><td style="text-transform:capitalize">${m.mes}</td><td class="n">${eur(m.ing)}</td><td class="n">${eur(m.fj)}</td><td class="n">${eur(m.dia)}</td><td class="n">${eur(m.tot)}</td><td class="n ${signo(m.bal)}">${eur(m.bal)}</td><td class="n ${signo(m.acum)}">${eur(m.acum)}</td></tr>`).join('')}
    <tr class="total"><td>Total año</td><td class="n">${eur(sum(an, m => m.ing))}</td><td class="n">${eur(sum(an, m => m.fj))}</td><td class="n">${eur(sum(an, m => m.dia))}</td><td class="n">${eur(sum(an, m => m.tot))}</td><td class="n">${eur(sum(an, m => m.bal))}</td><td class="n">${eur(an[11].acum)}</td></tr></table></div></details></div>`;
}

function vMovs() {
  const lista = movTipo === 'gastos' ? D.gastos : D.extras;
  const meses = [...new Set(lista.map(x => mesDe(x.fecha || '')).filter(Boolean))].sort().reverse();
  const q = movBuscar.toLowerCase();
  const filas = lista.map((x, i) => ({ ...x, _i: i }))
    .filter(x => movMes === 'todos' || mesDe(x.fecha || '') === movMes)
    .filter(x => !q || [x.concepto, x.etiqueta, x.cuenta, x.notas].some(v => String(v || '').toLowerCase().includes(q)))
    .sort((a, b) => (b.fecha || '').localeCompare(a.fecha || ''));
  const g = movTipo === 'gastos';
  return `<div class="toolbar"><div class="seg"><button data-act="tipo" data-v="gastos" class="${g ? 'on' : ''}">Gastos</button><button data-act="tipo" data-v="extras" class="${!g ? 'on' : ''}">Ingresos extra</button></div>
    <select data-act="filtro-mes"><option value="todos">Todos los meses</option>${meses.map(m => `<option value="${m}" ${m === movMes ? 'selected' : ''}>${nombreMes(m)}</option>`).join('')}</select>
    <input type="search" placeholder="Buscar…" value="${esc(movBuscar)}" data-act="buscar" style="max-width:220px">
    <button class="btn primary" data-act="nuevo-${g ? 'gasto' : 'extra'}">＋ ${g ? 'Gasto' : 'Ingreso extra'}</button></div>
  <div class="card"><div class="row" style="justify-content:space-between"><span class="muted">${filas.length} ${g ? 'gastos' : 'ingresos'}</span><strong style="flex:0;white-space:nowrap">Total: <span class="${g ? 'neg' : 'pos'}">${eur(sum(filas, x => x.importe))}</span></strong></div>
  <div class="tbl-wrap"><table><tr><th>Fecha</th><th>Concepto</th>${g ? '<th>Etiqueta</th>' : ''}<th>Cuenta</th><th class="n">Importe</th>${g ? '<th class="hide-m">Notas</th>' : ''}</tr>
  ${filas.map(x => `<tr class="click" data-act="editar-${g ? 'gasto' : 'extra'}" data-i="${x._i}"><td>${fechaCorta(x.fecha)}</td><td>${esc(x.concepto)}</td>${g ? `<td>${x.etiqueta ? `<span class="chip">${esc(x.etiqueta)}</span>` : '<span class="chip gray">—</span>'}</td>` : ''}<td>${esc(x.cuenta) || '<span class="neg">sin cuenta</span>'}</td><td class="n">${eur(x.importe)}</td>${g ? `<td class="hide-m muted">${esc(x.notas)}</td>` : ''}</tr>`).join('') || `<tr><td colspan="6" class="muted">Nada apuntado todavía.</td></tr>`}
  </table></div></div>`;
}

function vFijos() {
  const tg = totalFijosGas(), ti = totalFijosIng();
  return `<div class="grid"><div class="card kpi"><div class="lbl">Ingresos fijos /mes</div><div class="val pos">${eur(ti)}</div></div><div class="card kpi"><div class="lbl">Gastos fijos /mes</div><div class="val neg">${eur(tg)}</div></div><div class="card kpi"><div class="lbl">Neto fijo /mes</div><div class="val ${signo(ti - tg)}">${eur(ti - tg)}</div></div></div>
  <div class="card section"><div class="row" style="justify-content:space-between"><h3 style="flex:1">Gastos fijos mensuales</h3><button class="btn primary sm" style="flex:0;white-space:nowrap" data-act="nuevo-fg">＋ Añadir</button></div>
  <div class="tbl-wrap"><table><tr><th>Concepto</th><th>Etiqueta</th><th>Cuenta</th><th class="n">€/mes</th></tr>
  ${D.fijosGastos.map((x, i) => `<tr class="click" data-act="editar-fg" data-i="${i}"><td>${esc(x.concepto)}</td><td><span class="chip">${esc(x.etiqueta) || '—'}</span></td><td>${esc(x.cuenta) || '<span class="neg">sin cuenta</span>'}</td><td class="n">${eur(x.importe)}</td></tr>`).join('')}
  <tr class="total"><td colspan="3">Total gastos fijos</td><td class="n">${eur(tg)}</td></tr></table></div></div>
  <div class="card section"><div class="row" style="justify-content:space-between"><h3 style="flex:1">Ingresos fijos (cada mes)</h3><button class="btn primary sm" style="flex:0;white-space:nowrap" data-act="nuevo-fi">＋ Añadir</button></div>
  <div class="tbl-wrap"><table><tr><th>Concepto</th><th>Cuenta donde lo recibo</th><th class="n">€/mes</th></tr>
  ${D.fijosIngresos.map((x, i) => `<tr class="click" data-act="editar-fi" data-i="${i}"><td>${esc(x.concepto)}</td><td>${esc(x.cuenta) || '<span class="neg">sin cuenta</span>'}</td><td class="n">${eur(x.importe)}</td></tr>`).join('')}
  <tr class="total"><td colspan="2">Total ingresos fijos</td><td class="n">${eur(ti)}</td></tr></table></div></div>`;
}

function vCuentas() {
  const nombres = D.cuentas.map(c => c.nombre);
  const sinC = {
    'Ingresos fijos': sum(D.fijosIngresos.filter(x => !nombres.includes(x.cuenta)), x => x.importe),
    'Gastos fijos': sum(D.fijosGastos.filter(x => !nombres.includes(x.cuenta)), x => x.importe),
    'Extras': sum(D.extras.filter(x => !nombres.includes(x.cuenta)), x => x.importe),
    'Gastos diarios': sum(D.gastos.filter(x => !nombres.includes(x.cuenta)), x => x.importe),
  };
  const avisos = Object.entries(sinC).filter(([, v]) => Math.abs(v) > 0.005);
  return `<p class="muted">Cuando mires el banco, pulsa "Actualizar saldo": pon el saldo real y la fecha, y la app vuelve a cuadrar. Lo apuntado después de esa fecha se suma solo.</p>
  <div class="grid">${D.cuentas.map((c, i) => { const d = detalleCuenta(c); return `<div class="card"><div class="row"><h3 style="flex:1">${esc(c.nombre)}</h3><button class="btn sm" style="flex:0" data-act="editar-cuenta" data-i="${i}">✏️</button></div>
    <div class="kpi"><div class="lbl">Saldo estimado hoy</div><div class="val ${signo(d.est)}">${eur(d.est)}</div></div>
    <table class="small"><tr><td>Saldo real</td><td class="n">${eur(c.saldo)}</td></tr><tr><td>Fecha del saldo</td><td class="n">${fechaCorta(c.fecha) || '—'}</td></tr>
    <tr><td>Ingresos fijos /mes</td><td class="n">${eur(d.fi)}</td></tr><tr><td>Gastos fijos /mes</td><td class="n">${eur(d.fg)}</td></tr>
    <tr><td>Fijos ya aplicados</td><td class="n">${d.meses} meses</td></tr><tr><td>Extras desde la fecha</td><td class="n">${eur(d.ext)}</td></tr><tr><td>Gastos diarios desde la fecha</td><td class="n">${eur(d.gas)}</td></tr></table>
    <button class="btn primary" style="width:100%;margin-top:.6em" data-act="saldo" data-i="${i}">Actualizar saldo</button></div>`; }).join('')}
  <div class="card" style="display:grid;place-items:center;min-height:140px"><button class="btn" data-act="nueva-cuenta">＋ Añadir cuenta</button></div></div>
  <div class="card section"><div class="row"><strong>Total estimado en cuentas</strong><strong style="text-align:right" class="${signo(totalEstimado())}">${eur(totalEstimado())}</strong></div></div>
  ${avisos.length ? `<div class="card section" style="border-color:var(--warn)"><h3>⚠️ Sin cuenta asignada</h3><p class="small muted">Debería ser todo 0. Si no, falta elegir la cuenta en algún apunte.</p>${avisos.map(([k, v]) => `<div class="acc"><span>${k}</span><strong>${eur(v)}</strong></div>`).join('')}</div>` : ''}`;
}

function vRegistros() {
  const gp = gastoPrevisto(), prev = prevision(), regs = registros();
  const hasta = regs.filter(r => !r.futuro);
  return `<div class="card"><h3>Previsión a 2 meses vista</h3>
  <div class="row" style="max-width:520px"><span class="muted" style="flex:2">Gasto día a día previsto al mes: <strong>${eur(gp.v)}</strong> ${gp.manual ? '(tu cifra)' : gp.n ? `(media de ${gp.n} meses cerrados)` : '(lo gastado este mes, aún no hay meses cerrados)'}</span><button class="btn sm" style="flex:0;white-space:nowrap" data-act="previsto">Cambiar</button></div>
  <div class="tbl-wrap"><table><tr><th>Mes</th><th class="n">Ingresos previstos</th><th class="n">Gastos fijos</th><th class="n">Día a día previsto</th><th class="n">Balance previsto</th><th class="n">Dinero a fin de mes</th></tr>
  ${prev.map(p => `<tr><td style="text-transform:capitalize">${nombreMes(p.ym)}</td><td class="n">${eur(p.ing)}</td><td class="n">${eur(p.fj)}</td><td class="n">${eur(p.dia)}</td><td class="n ${signo(p.bal)}">${eur(p.bal)}</td><td class="n ${signo(p.dinero)}"><strong>${eur(p.dinero)}</strong></td></tr>`).join('')}</table></div></div>
  <div class="card section"><h3>Dinero a fin de mes</h3>${lineas(hasta.map(r => ({ label: MESES[+r.ym.slice(5) - 1].slice(0, 3), calc: r.calc, real: r.real ?? null })), [{ k: 'calc', label: 'Calculado', color: 'var(--pri)' }, { k: 'real', label: 'Real en bancos', color: '#d97706', dash: true }])}</div>
  <div class="card section"><h3>Registro de cada mes</h3><p class="small muted">Al cerrar un mes, pulsa la fila y apunta el dinero real que ves en los bancos para comparar.</p>
  <div class="tbl-wrap"><table><tr><th>Mes</th><th class="n">Ingresos</th><th class="n">Gastos fijos</th><th class="n">Día a día</th><th class="n">Total gastos</th><th class="n">Balance</th><th class="n">Dinero fin de mes</th><th class="n">Real en bancos</th><th class="n">Diferencia</th><th>Estado</th></tr>
  ${hasta.map(r => `<tr class="click" data-act="real" data-ym="${r.ym}"><td style="text-transform:capitalize">${nombreMes(r.ym)}</td><td class="n">${eur(r.ing)}</td><td class="n">${eur(r.fj)}</td><td class="n">${eur(r.dia)}</td><td class="n">${eur(r.tot)}</td><td class="n ${signo(r.bal)}">${eur(r.bal)}</td><td class="n">${eur(r.calc)}</td><td class="n">${r.real !== undefined && r.real !== null ? eur(r.real) : '<span class="muted">apuntar</span>'}</td><td class="n ${r.dif !== null ? signo(r.dif) : ''}">${r.dif !== null ? eur(r.dif) : ''}</td><td><span class="chip ${r.estado === 'Cerrado' ? 'gray' : ''}">${r.estado}</span></td></tr>`).join('')}
  </table></div></div>`;
}

function vAjustes() {
  const p = prefs();
  return `<div class="grid">
  <div class="card"><h3>📤 Exportar a Excel</h3><p class="small muted">Descarga un .xlsx con todos tus datos y las mismas hojas y fórmulas que tu Excel (Cuentas, Resumen, Gastos fijos, Ingresos, Gastos, Etiquetas, Registros). El archivo descargado NO lleva contraseña: guárdalo en tu carpeta finanzas y protégelo (ver abajo).</p><button class="btn primary" data-act="exportar-xlsx">Descargar Excel</button></div>
  <div class="card"><h3>📥 Cargar desde Excel</h3><p class="small muted">Lee tu control_finanzas.xlsx y sustituye los datos de la app por los del Excel. Si el Excel tiene contraseña, quítasela antes en una copia.</p><button class="btn" data-act="importar-xlsx">Elegir archivo .xlsx</button></div>
  <div class="card"><h3>🔐 Copia cifrada (para pasar datos PC ⇄ móvil)</h3><p class="small muted">Descarga un archivo cifrado con tu contraseña. Pásalo al otro aparato (Drive, cable, WhatsApp a ti mismo…) y allí pulsa "Cargar copia cifrada". Sin la contraseña nadie puede leerlo.</p><div class="row"><button class="btn primary" data-act="descargar-copia">Descargar copia</button><button class="btn" data-act="cargar-copia">Cargar copia cifrada</button></div>
  <p class="small muted">Última modificación aquí: ${D.updatedAt ? new Date(D.updatedAt).toLocaleString('es-ES') : '—'}</p></div>
  <div class="card"><h3>🏷️ Etiquetas</h3><div>${D.etiquetas.map((e, i) => `<span class="chip" style="margin:.15em;cursor:pointer" data-act="editar-etiqueta" data-i="${i}">${esc(e)} ✏️</span>`).join('')}</div><button class="btn sm" style="margin-top:.6em" data-act="nueva-etiqueta">＋ Añadir etiqueta</button></div>
  <div class="card"><h3>📅 Empiezo a contar desde</h3><p class="small muted">Los ingresos y gastos fijos se cuentan desde este mes (igual que en tu Excel, que empieza en diciembre de 2026). Los registros mensuales empiezan aquí.</p><input type="month" value="${D.inicio}" data-act="inicio"></div>
  <div class="card"><h3>🔑 Seguridad</h3><label>Bloquear tras (minutos sin usarla)<select data-act="autolock">${[1, 2, 5, 10, 15, 30].map(m => `<option ${+p.autolock === m ? 'selected' : ''}>${m}</option>`).join('')}</select></label>
  <div class="row"><button class="btn" data-act="cambiar-pw">Cambiar contraseña</button><button class="btn danger" data-act="borrar-todo">Borrar datos de este aparato</button></div></div>
  </div>
  <div class="card section"><h3>Cómo poner contraseña al archivo Excel</h3><ol class="small">
  <li><strong>Excel:</strong> abre el archivo › <em>Archivo</em> › <em>Información</em> › <em>Proteger libro</em> › <em>Cifrar con contraseña</em>. Escribe la contraseña dos veces y guarda.</li>
  <li><strong>LibreOffice:</strong> <em>Archivo</em> › <em>Guardar como…</em> › marca <em>Guardar con contraseña</em> › <em>Guardar</em> › escribe la contraseña.</li></ol>
  <p class="small muted">Hazlo cada vez que sustituyas tu Excel por uno exportado desde la app.</p></div>`;
}

/* ---------- diálogos ---------- */
function dialogo(titulo, html, { ok = 'Guardar', borrar = false } = {}) {
  return new Promise(res => {
    const dlg = $('#dlg'), f = $('#dlg-form');
    f.innerHTML = `<h2>${titulo}</h2>${html}<div class="dlg-actions">${borrar ? '<button value="borrar" class="btn danger" formnovalidate style="margin-right:auto">Borrar</button>' : ''}<button value="cancelar" class="btn" formnovalidate>Cancelar</button><button value="ok" class="btn primary">${ok}</button></div>`;
    dlg.onclose = () => {
      const v = dlg.returnValue;
      if (v === 'ok') { const out = {}; f.querySelectorAll('[name]').forEach(i => out[i.name] = i.value); res(out); }
      else res(v === 'borrar' ? 'borrar' : null);
    };
    dlg.returnValue = '';
    dlg.showModal();
    const first = f.querySelector('input:not([type=hidden]),select'); first && first.focus();
  });
}
const optCuentas = sel => `<option value="">— Elige —</option>${D.cuentas.map(c => `<option ${c.nombre === sel ? 'selected' : ''}>${esc(c.nombre)}</option>`).join('')}`;
const optEtiq = sel => `<option value="">— Elige —</option>${D.etiquetas.map(e => `<option ${e === sel ? 'selected' : ''}>${esc(e)}</option>`).join('')}`;
const campo = (lbl, name, val = '', type = 'text', extra = '') => `<label>${lbl}<input name="${name}" type="${type}" value="${esc(val)}" ${extra}></label>`;
const campoImporte = (val, lbl = 'Importe (€)') => `<label>${lbl}<input name="importe" inputmode="decimal" required value="${val !== undefined && val !== '' ? String(val).replace('.', ',') : ''}" placeholder="0,00"></label>`;
function ultimoUsado(lista, k) { const x = lista[lista.length - 1]; return x ? x[k] : ''; }

async function dlgGasto(i) {
  const x = i !== undefined ? D.gastos[i] : { fecha: hoy(), cuenta: ultimoUsado(D.gastos, 'cuenta') };
  if (i === undefined && D.gastos.length >= LIMITES.gastos) return toast(`Máximo ${LIMITES.gastos} gastos (como en el Excel).`);
  const r = await dialogo(i !== undefined ? 'Editar gasto' : 'Nuevo gasto',
    campo('Fecha', 'fecha', x.fecha, 'date', 'required') + campo('Concepto', 'concepto', x.concepto, 'text', 'required') +
    `<div class="row"><label>Etiqueta<select name="etiqueta">${optEtiq(x.etiqueta)}</select></label><label>Cuenta<select name="cuenta">${optCuentas(x.cuenta)}</select></label></div>` +
    campoImporte(x.importe) + campo('Notas', 'notas', x.notas), { borrar: i !== undefined });
  if (!r) return;
  if (r === 'borrar') { if (confirm('¿Borrar este gasto?')) D.gastos.splice(i, 1); else return; }
  else { const v = { fecha: r.fecha, concepto: r.concepto.trim(), etiqueta: r.etiqueta, cuenta: r.cuenta, importe: num(r.importe), notas: r.notas.trim() }; if (i !== undefined) D.gastos[i] = v; else D.gastos.push(v); }
  await guardar(); render(); toast('Guardado');
}
async function dlgExtra(i) {
  const x = i !== undefined ? D.extras[i] : { fecha: hoy(), cuenta: ultimoUsado(D.extras, 'cuenta') };
  if (i === undefined && D.extras.length >= LIMITES.extras) return toast(`Máximo ${LIMITES.extras} ingresos extra (como en el Excel).`);
  const r = await dialogo(i !== undefined ? 'Editar ingreso extra' : 'Nuevo ingreso extra',
    campo('Fecha', 'fecha', x.fecha, 'date', 'required') + campo('Concepto', 'concepto', x.concepto, 'text', 'required') +
    `<label>Cuenta donde lo recibo<select name="cuenta">${optCuentas(x.cuenta)}</select></label>` + campoImporte(x.importe), { borrar: i !== undefined });
  if (!r) return;
  if (r === 'borrar') { if (confirm('¿Borrar este ingreso?')) D.extras.splice(i, 1); else return; }
  else { const v = { fecha: r.fecha, concepto: r.concepto.trim(), cuenta: r.cuenta, importe: num(r.importe) }; if (i !== undefined) D.extras[i] = v; else D.extras.push(v); }
  await guardar(); render(); toast('Guardado');
}
async function dlgFG(i) {
  const x = i !== undefined ? D.fijosGastos[i] : {};
  if (i === undefined && D.fijosGastos.length >= LIMITES.fijosGastos) return toast(`Máximo ${LIMITES.fijosGastos} gastos fijos (como en el Excel).`);
  const r = await dialogo(i !== undefined ? 'Editar gasto fijo' : 'Nuevo gasto fijo',
    campo('Concepto', 'concepto', x.concepto, 'text', 'required') + `<div class="row"><label>Etiqueta<select name="etiqueta">${optEtiq(x.etiqueta)}</select></label><label>Cuenta<select name="cuenta">${optCuentas(x.cuenta)}</select></label></div>` + campoImporte(x.importe, 'Importe (€/mes)'), { borrar: i !== undefined });
  if (!r) return;
  if (r === 'borrar') { if (confirm('¿Borrar este gasto fijo?')) D.fijosGastos.splice(i, 1); else return; }
  else { const v = { concepto: r.concepto.trim(), etiqueta: r.etiqueta, cuenta: r.cuenta, importe: num(r.importe) }; if (i !== undefined) D.fijosGastos[i] = v; else D.fijosGastos.push(v); }
  await guardar(); render(); toast('Guardado');
}
async function dlgFI(i) {
  const x = i !== undefined ? D.fijosIngresos[i] : {};
  if (i === undefined && D.fijosIngresos.length >= LIMITES.fijosIngresos) return toast(`Máximo ${LIMITES.fijosIngresos} ingresos fijos (como en el Excel).`);
  const r = await dialogo(i !== undefined ? 'Editar ingreso fijo' : 'Nuevo ingreso fijo',
    campo('Concepto', 'concepto', x.concepto, 'text', 'required') + `<label>Cuenta donde lo recibo<select name="cuenta">${optCuentas(x.cuenta)}</select></label>` + campoImporte(x.importe, 'Importe (€/mes)'), { borrar: i !== undefined });
  if (!r) return;
  if (r === 'borrar') { if (confirm('¿Borrar este ingreso fijo?')) D.fijosIngresos.splice(i, 1); else return; }
  else { const v = { concepto: r.concepto.trim(), cuenta: r.cuenta, importe: num(r.importe) }; if (i !== undefined) D.fijosIngresos[i] = v; else D.fijosIngresos.push(v); }
  await guardar(); render(); toast('Guardado');
}
function renombrarEnTodo(k, viejo, nuevo) {
  ['fijosGastos', 'fijosIngresos', 'extras', 'gastos'].forEach(l => D[l].forEach(x => { if (x[k] === viejo) x[k] = nuevo; }));
}
async function dlgCuenta(i) {
  const x = i !== undefined ? D.cuentas[i] : { fecha: hoy() };
  if (i === undefined && D.cuentas.length >= LIMITES.cuentas) return toast(`Máximo ${LIMITES.cuentas} cuentas (como en el Excel).`);
  const r = await dialogo(i !== undefined ? 'Editar cuenta' : 'Nueva cuenta', campo('Nombre', 'nombre', x.nombre, 'text', 'required') + campoImporte(x.saldo, 'Saldo real (€)') + campo('Fecha del saldo', 'fecha', x.fecha, 'date', 'required'), { borrar: i !== undefined });
  if (!r) return;
  if (r === 'borrar') { if (confirm('¿Borrar esta cuenta? Los apuntes que la usan quedarán "sin cuenta".')) D.cuentas.splice(i, 1); else return; }
  else {
    const nombre = r.nombre.trim();
    if (D.cuentas.some((c, j) => j !== i && c.nombre === nombre)) return toast('Ya existe una cuenta con ese nombre.');
    if (i !== undefined && x.nombre !== nombre) renombrarEnTodo('cuenta', x.nombre, nombre);
    const v = { nombre, saldo: num(r.importe), fecha: r.fecha };
    if (i !== undefined) D.cuentas[i] = v; else D.cuentas.push(v);
  }
  await guardar(); render(); toast('Guardado');
}
async function dlgSaldo(i) {
  const c = D.cuentas[i];
  const r = await dialogo(`Actualizar saldo · ${esc(c.nombre)}`, `<p class="small muted">Escribe el saldo que ves hoy en el banco. Lo apuntado hasta esta fecha ya se da por incluido.</p>` + campoImporte('', 'Saldo real (€)') + campo('Fecha del saldo', 'fecha', hoy(), 'date', 'required'));
  if (!r) return;
  c.saldo = num(r.importe); c.fecha = r.fecha;
  await guardar(); render(); toast('Saldo actualizado');
}
async function dlgEtiqueta(i) {
  const viejo = i !== undefined ? D.etiquetas[i] : '';
  if (i === undefined && D.etiquetas.length >= LIMITES.etiquetas) return toast(`Máximo ${LIMITES.etiquetas} etiquetas (como en el Excel).`);
  const r = await dialogo(i !== undefined ? 'Editar etiqueta' : 'Nueva etiqueta', campo('Nombre', 'nombre', viejo, 'text', 'required'), { borrar: i !== undefined });
  if (!r) return;
  if (r === 'borrar') { if (confirm('¿Borrar esta etiqueta? Los apuntes que la usan quedarán sin etiqueta.')) { D.etiquetas.splice(i, 1); renombrarEnTodo('etiqueta', viejo, ''); } else return; }
  else { const n = r.nombre.trim(); if (i !== undefined) { D.etiquetas[i] = n; renombrarEnTodo('etiqueta', viejo, n); } else D.etiquetas.push(n); }
  await guardar(); render();
}
async function dlgReal(ym) {
  const r = await dialogo(`Dinero real · ${nombreMes(ym)}`, `<p class="small muted">Suma lo que ves en todos tus bancos al cerrar el mes. Déjalo vacío para quitarlo.</p><label>Dinero real (€)<input name="real" inputmode="decimal" value="${D.reales[ym] !== undefined ? String(D.reales[ym]).replace('.', ',') : ''}"></label>`);
  if (!r) return;
  if (r.real.trim() === '') delete D.reales[ym]; else D.reales[ym] = num(r.real);
  await guardar(); render();
}
async function dlgPrevisto() {
  const r = await dialogo('Gasto día a día previsto', `<p class="small muted">Déjalo vacío para que se calcule solo (media de los meses cerrados).</p><label>€ al mes<input name="v" inputmode="decimal" value="${D.previstoManual ?? ''}"></label>`);
  if (!r) return;
  D.previstoManual = r.v.trim() === '' ? null : num(r.v);
  await guardar(); render();
}
async function dlgCambiarPw() {
  const r = await dialogo('Cambiar contraseña', `<label>Contraseña actual<input name="a" type="password" required autocomplete="current-password"></label><label>Nueva contraseña<input name="b" type="password" minlength="8" required autocomplete="new-password"></label><label>Repite la nueva<input name="c" type="password" minlength="8" required autocomplete="new-password"></label>`, { ok: 'Cambiar' });
  if (!r) return;
  try { const env = JSON.parse(localStorage.getItem(STORE_KEY)); await descifrar(env, await derivar(r.a, unb64(env.salt), env.iter || ITER)); }
  catch { return toast('La contraseña actual no es correcta.'); }
  if (r.b.length < 8 || r.b !== r.c) return toast('La nueva no coincide o es muy corta.');
  SALT = crypto.getRandomValues(new Uint8Array(16)); KEY = await derivar(r.b, SALT);
  await guardar(); toast('Contraseña cambiada. Las copias antiguas siguen con la contraseña anterior.');
}
async function bienvenida() {
  const r = await dialogo('¿Cargar tus datos?', '<p>Puedes cargar ahora tu Excel actual (control_finanzas.xlsx) para tener aquí todo lo que ya apuntaste, o una copia cifrada de otro aparato.</p><input type="hidden" name="x">', { ok: 'Cargar mi Excel' });
  if (r) importarXlsx();
}

/* ---------- archivos ---------- */
function descargar(blob, nombre) {
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = nombre;
  document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}
function elegirArchivo(accept) {
  return new Promise(res => { const i = document.createElement('input'); i.type = 'file'; i.accept = accept; i.onchange = () => res(i.files[0] || null); i.click(); });
}
function cargarScript(src) {
  return new Promise((res, rej) => { if (document.querySelector(`script[src="${src}"]`)) return res(); const s = document.createElement('script'); s.src = src; s.onload = res; s.onerror = () => rej(new Error('No se pudo cargar ' + src)); document.head.appendChild(s); });
}
async function excelLib() { await cargarScript('exceljs.min.js'); return window.ExcelJS; }
const fechaExcel = f => { const [y, m, d] = f.split('-').map(Number); return new Date(Date.UTC(y, m - 1, d)); };

async function exportarXlsx() {
  for (const [k, max] of Object.entries(LIMITES)) if (D[k].length > max) return toast(`Hay más ${k} (${D[k].length}) de los que caben en el Excel (${max}).`);
  toast('Preparando Excel…');
  const ExcelJS = await excelLib(); await cargarScript('plantilla.js');
  const wb = new ExcelJS.Workbook();
  await wb.xlsx.load(unb64(window.PLANTILLA_XLSX_B64).buffer);
  const put = (ws, ref, v) => { wb.getWorksheet(ws).getCell(ref).value = v === undefined || v === '' ? null : v; };
  D.cuentas.forEach((c, i) => { put('Cuentas', 'A' + (6 + i), c.nombre); put('Cuentas', 'B' + (6 + i), +c.saldo || 0); put('Cuentas', 'C' + (6 + i), c.fecha ? fechaExcel(c.fecha) : null); });
  D.fijosGastos.forEach((x, i) => { const r = 5 + i; put('Gastos fijos', 'A' + r, x.concepto); put('Gastos fijos', 'B' + r, x.etiqueta); put('Gastos fijos', 'C' + r, x.cuenta); put('Gastos fijos', 'D' + r, +x.importe); });
  D.fijosIngresos.forEach((x, i) => { const r = 5 + i; put('Ingresos', 'A' + r, x.concepto); put('Ingresos', 'B' + r, x.cuenta); put('Ingresos', 'C' + r, +x.importe); });
  [...D.extras].sort((a, b) => (a.fecha || '').localeCompare(b.fecha || '')).forEach((x, i) => { const r = 15 + i; put('Ingresos', 'A' + r, x.fecha ? fechaExcel(x.fecha) : null); put('Ingresos', 'B' + r, x.concepto); put('Ingresos', 'C' + r, x.cuenta); put('Ingresos', 'D' + r, +x.importe); });
  [...D.gastos].sort((a, b) => (a.fecha || '').localeCompare(b.fecha || '')).forEach((x, i) => { const r = 5 + i; put('Gastos', 'A' + r, x.fecha ? fechaExcel(x.fecha) : null); put('Gastos', 'B' + r, x.concepto); put('Gastos', 'C' + r, x.etiqueta); put('Gastos', 'D' + r, x.cuenta); put('Gastos', 'E' + r, +x.importe); put('Gastos', 'F' + r, x.notas); });
  D.etiquetas.forEach((e, i) => put('Etiquetas', 'A' + (4 + i), e));
  const [iy, im] = D.inicio.split('-').map(Number);
  put('Registros', 'A17', { formula: `DATE(${iy},${im},1)` });
  for (let i = 0; i < 24; i++) { const ym = sumaMes(D.inicio, i); if (D.reales[ym] !== undefined) put('Registros', 'H' + (17 + i), +D.reales[ym]); }
  if (D.previstoManual !== null && D.previstoManual !== undefined && D.previstoManual !== '') put('Registros', 'B6', +D.previstoManual);
  const [ay, am] = mesActual().split('-').map(Number);
  put('Resumen', 'B3', ay); put('Resumen', 'B4', am);
  wb.calcProperties.fullCalcOnLoad = true;
  const buf = await wb.xlsx.writeBuffer();
  descargar(new Blob([buf], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' }), `control_finanzas_${hoy()}.xlsx`);
  toast('Excel descargado');
}

function valorCelda(c) {
  let v = c.value;
  if (v && typeof v === 'object' && !(v instanceof Date)) {
    if ('result' in v) v = v.result;
    else if (v.richText) v = v.richText.map(t => t.text).join('');
    else if ('text' in v) v = v.text;
    else if (v.error) v = null;
    else if ('formula' in v || 'sharedFormula' in v) v = null;
  }
  return v;
}
const fechaDe = v => {
  if (v instanceof Date) return `${v.getUTCFullYear()}-${pad(v.getUTCMonth() + 1)}-${pad(v.getUTCDate())}`;
  if (typeof v === 'number') { const d = new Date(Math.round((v - 25569) * 86400000)); return fechaDe(d); }
  if (typeof v === 'string') { const m = v.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})/); if (m) return `${m[3]}-${pad(m[2])}-${pad(m[1])}`; if (/^\d{4}-\d{2}-\d{2}/.test(v)) return v.slice(0, 10); }
  return '';
};
const txt = v => v === null || v === undefined ? '' : String(v).trim();

async function importarXlsx() {
  const f = await elegirArchivo('.xlsx'); if (!f) return;
  try {
    toast('Leyendo Excel…');
    const ExcelJS = await excelLib();
    const wb = new ExcelJS.Workbook();
    await wb.xlsx.load(await f.arrayBuffer());
    const ws = n => { const w = wb.getWorksheet(n); if (!w) throw new Error(`Falta la hoja "${n}"`); return w; };
    const rango = (w, r1, r2, cols) => { const out = []; for (let r = r1; r <= r2; r++) out.push(cols.map(c => valorCelda(w.getCell(c + r)))); return out; };
    const N = datosVacios();
    N.cuentas = rango(ws('Cuentas'), 6, 10, ['A', 'B', 'C']).filter(r => txt(r[0])).map(r => ({ nombre: txt(r[0]), saldo: num(r[1]), fecha: fechaDe(r[2]) }));
    N.fijosGastos = rango(ws('Gastos fijos'), 5, 19, ['A', 'B', 'C', 'D']).filter(r => txt(r[0]) || num(r[3])).map(r => ({ concepto: txt(r[0]), etiqueta: txt(r[1]), cuenta: txt(r[2]), importe: num(r[3]) }));
    N.fijosIngresos = rango(ws('Ingresos'), 5, 9, ['A', 'B', 'C']).filter(r => txt(r[0]) || num(r[2])).map(r => ({ concepto: txt(r[0]), cuenta: txt(r[1]), importe: num(r[2]) }));
    N.extras = rango(ws('Ingresos'), 15, 114, ['A', 'B', 'C', 'D']).filter(r => num(r[3]) || txt(r[1])).map(r => ({ fecha: fechaDe(r[0]), concepto: txt(r[1]), cuenta: txt(r[2]), importe: num(r[3]) }));
    N.gastos = rango(ws('Gastos'), 5, 1004, ['A', 'B', 'C', 'D', 'E', 'F']).filter(r => num(r[4]) || txt(r[1])).map(r => ({ fecha: fechaDe(r[0]), concepto: txt(r[1]), etiqueta: txt(r[2]), cuenta: txt(r[3]), importe: num(r[4]), notas: txt(r[5]) }));
    const et = rango(ws('Etiquetas'), 4, 23, ['A']).map(r => txt(r[0])).filter(Boolean); if (et.length) N.etiquetas = et;
    const reg = wb.getWorksheet('Registros');
    if (reg) {
      const a17 = fechaDe(valorCelda(reg.getCell('A17')));
      if (a17) N.inicio = a17.slice(0, 7);
      else { const fm = String((reg.getCell('A17').value || {}).formula || '').match(/DATE\((\d{4}),\s*(\d{1,2})/i); N.inicio = fm ? `${fm[1]}-${pad(fm[2])}` : '2026-12'; }
      for (let i = 0; i < 24; i++) { const v = valorCelda(reg.getCell('H' + (17 + i))); if (v !== null && v !== undefined && v !== '') N.reales[sumaMes(N.inicio, i)] = num(v); }
      const b6 = reg.getCell('B6').value; if (typeof b6 === 'number') N.previstoManual = b6;
    }
    const ok = await dialogo('Cargar Excel', `<p>Se han encontrado:</p><ul><li>${N.cuentas.length} cuentas</li><li>${N.fijosGastos.length} gastos fijos y ${N.fijosIngresos.length} ingresos fijos</li><li>${N.gastos.length} gastos y ${N.extras.length} ingresos extra</li><li>${N.etiquetas.length} etiquetas</li></ul><p><strong>Esto sustituye los datos actuales de la app.</strong></p><input type="hidden" name="x">`, { ok: 'Sustituir' });
    if (!ok) return;
    D = N; await guardar(); tab = 'inicio'; render(); toast('Excel cargado');
  } catch (e) {
    toast(/password|encrypt|zip|central directory/i.test(String(e)) ? 'No se puede leer: ¿el Excel tiene contraseña? Quítasela en una copia.' : 'No se pudo leer el Excel: ' + e.message);
  }
}
async function descargarCopia() {
  const env = await cifrar(D, KEY, SALT);
  env.fecha = new Date().toISOString();
  descargar(new Blob([JSON.stringify(env)], { type: 'application/octet-stream' }), `finanzas_copia_${hoy()}.finanzas`);
  toast('Copia cifrada descargada');
}
async function cargarCopia() {
  const f = await elegirArchivo('.finanzas,.json,application/octet-stream'); if (!f) return;
  let env; try { env = JSON.parse(await f.text()); if (env.app !== 'mis-finanzas') throw 0; } catch { return toast('Ese archivo no es una copia de la app.'); }
  const r = await dialogo('Cargar copia cifrada', `<p class="small muted">Escribe la contraseña con la que se hizo esa copia (normalmente la misma).</p><label>Contraseña de la copia<input name="pw" type="password" required autocomplete="off"></label>`, { ok: 'Abrir' });
  if (!r) return;
  let N; try { N = await descifrar(env, await derivar(r.pw, unb64(env.salt), env.iter || ITER)); } catch { return toast('Contraseña incorrecta para esa copia.'); }
  const ok = await dialogo('¿Sustituir datos?', `<p>La copia es del <strong>${N.updatedAt ? new Date(N.updatedAt).toLocaleString('es-ES') : '—'}</strong> y tiene ${N.gastos.length} gastos y ${N.cuentas.length} cuentas.</p><p>Los datos de este aparato (modificados el ${D.updatedAt ? new Date(D.updatedAt).toLocaleString('es-ES') : '—'}) se sustituirán.</p><input type="hidden" name="x">`, { ok: 'Sustituir' });
  if (!ok) return;
  D = Object.assign(datosVacios(), N); await guardar(); render(); toast('Copia cargada');
}

/* ---------- eventos ---------- */
function enlazar() {
  document.querySelectorAll('#main [data-act]').forEach(el => {
    const a = el.dataset.act, i = el.dataset.i !== undefined ? +el.dataset.i : undefined;
    if (el.tagName === 'SELECT' || el.tagName === 'INPUT') {
      el.addEventListener(a === 'buscar' ? 'input' : 'change', async () => {
        if (a === 'filtro-mes') { movMes = el.value; render(); }
        if (a === 'buscar') { movBuscar = el.value; const pos = el.selectionStart; render(); const n = $('#main [data-act=buscar]'); n.focus(); n.setSelectionRange(pos, pos); }
        if (a === 'inicio' && el.value) { D.inicio = el.value; await guardar(); render(); }
        if (a === 'autolock') { localStorage.setItem(PREF_KEY, JSON.stringify({ ...prefs(), autolock: +el.value })); reiniciarAutobloqueo(); toast('Guardado'); }
      });
      return;
    }
    el.addEventListener('click', () => {
      ({
        'mes-prev': () => { mesVista = sumaMes(mesVista, -1); render(); },
        'mes-next': () => { mesVista = sumaMes(mesVista, 1); render(); },
        'mes-hoy': () => { mesVista = mesActual(); render(); },
        'tipo': () => { movTipo = el.dataset.v; movMes = 'todos'; render(); },
        'nuevo-gasto': () => dlgGasto(), 'editar-gasto': () => dlgGasto(i),
        'nuevo-extra': () => dlgExtra(), 'editar-extra': () => dlgExtra(i),
        'nuevo-fg': () => dlgFG(), 'editar-fg': () => dlgFG(i),
        'nuevo-fi': () => dlgFI(), 'editar-fi': () => dlgFI(i),
        'nueva-cuenta': () => dlgCuenta(), 'editar-cuenta': () => dlgCuenta(i), 'saldo': () => dlgSaldo(i),
        'nueva-etiqueta': () => dlgEtiqueta(), 'editar-etiqueta': () => dlgEtiqueta(i),
        'real': () => dlgReal(el.dataset.ym), 'previsto': () => dlgPrevisto(),
        'exportar-xlsx': () => exportarXlsx().catch(e => toast('Error al exportar: ' + e.message)),
        'importar-xlsx': () => importarXlsx(),
        'descargar-copia': () => descargarCopia(), 'cargar-copia': () => cargarCopia(),
        'cambiar-pw': () => dlgCambiarPw(),
        'ir-cuentas': () => { tab = 'cuentas'; render(); },
        'borrar-todo': () => { if (confirm('¿Borrar TODOS los datos de la app en este aparato? No se puede deshacer. (Tu Excel y tus copias no se tocan.)') && confirm('¿Seguro?')) { localStorage.removeItem(STORE_KEY); mostrarBloqueo(); } },
      }[a] || (() => {}))();
    });
  });
}
$('#fab').onclick = () => (tab === 'movs' && movTipo === 'extras') ? dlgExtra() : dlgGasto();

/* ---------- arranque ---------- */
if (!window.crypto || !crypto.subtle) {
  document.body.innerHTML = '<p style="padding:2rem">Este navegador no permite cifrar los datos aquí. Abre la app desde su dirección https o con Chrome/Edge.</p>';
} else {
  mostrarBloqueo();
  if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});
}
