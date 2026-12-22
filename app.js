/* Ledger móvel: abre o ficheiro cifrado exportado pelo Ledger (Listas → Telemóvel) e mostra o orçamento que resta.
 *
 * Só leitura e sem rede: o ficheiro é escolhido no seletor de ficheiros do Android (ex.: Google Drive) e decifrado
 * aqui com a Web Crypto. Formato .lgm (ver app/mobile_sync.py):
 *   'LGM1' | sal (16) | iterações (4, big-endian) | nonce (12) | AES-256-GCM(JSON) + etiqueta (16); cabeçalho = AAD.
 * No telemóvel fica guardado apenas o ficheiro cifrado e, se pedir para lembrar, uma chave não exportável. */
'use strict';
(() => {
  const ICONS = {
    folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    shield: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>',
    eye: '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
    eyeoff: '<path d="M3 3l18 18M10.6 5.1A10.7 10.7 0 0 1 12 5c6.5 0 10 7 10 7a17.6 17.6 0 0 1-3.2 4.2M6.6 6.6C3.9 8.3 2 12 2 12s3.5 7 10 7c1.9 0 3.6-.6 5-1.4M9.9 9.9a3 3 0 0 0 4.2 4.2"/>',
    reload: '<path d="M21 12a9 9 0 1 1-2.6-6.4"/><path d="M21 3v6h-6"/>',
    wallet: '<rect x="3" y="6" width="18" height="14" rx="3"/><path d="M3 10h18M16 15h2"/>',
    calendar: '<rect x="3" y="5" width="18" height="16" rx="3"/><path d="M3 10h18M8 3v4M16 3v4"/>',
    target: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    right: '<path d="M9 18l6-6-6-6"/>',
    receipt: '<path d="M6 3h12v18l-3-2-3 2-3-2-3 2z"/><path d="M9 8h6M9 12h6"/>',
    arrow: '<path d="M7 17L17 7M8 7h9v9"/>',
    close: '<path d="M6 6l12 12M18 6L6 18"/>',
    palette: '<path d="M12 3a9 9 0 1 0 0 18c1.1 0 1.6-.8 1.3-1.7-.4-1 .3-2.3 1.6-2.3H17a4 4 0 0 0 4-4c0-5.5-4-10-9-10z"/><circle cx="7.5" cy="11" r="1.2"/><circle cx="10.5" cy="7" r="1.2"/><circle cx="15.5" cy="7.5" r="1.2"/>',
  };
  const MONTHS = ['janeiro', 'fevereiro', 'março', 'abril', 'maio', 'junho', 'julho', 'agosto', 'setembro',
    'outubro', 'novembro', 'dezembro'];
  const MON = ['jan', 'fev', 'mar', 'abr', 'mai', 'jun', 'jul', 'ago', 'set', 'out', 'nov', 'dez'];
  const $ = (id) => document.getElementById(id);
  const eur0 = new Intl.NumberFormat('pt-PT', { style: 'currency', currency: 'EUR', maximumFractionDigits: 0 });
  const eur2 = new Intl.NumberFormat('pt-PT', { style: 'currency', currency: 'EUR', minimumFractionDigits: 2 });

  const APP_VERSION = 'v9';   // igual a VERSION em sw.js
  let data = null;          // conteúdo decifrado (só em memória)
  let sessionKey = null;    // { key, salt } usada nesta sessão
  let pending = null;       // ficheiro escolhido à espera da frase-passe
  let priv = false;
  try { priv = localStorage.getItem('ledger-private') === '1'; } catch (e) { /* sem armazenamento */ }

  // ---------------------------------------------------------------- IndexedDB (ficheiro cifrado + chave opcional)
  const DB = 'ledger-movel', ST = 'kv';
  function idb() {
    return new Promise((res, rej) => {
      const r = indexedDB.open(DB, 1);
      r.onupgradeneeded = () => r.result.createObjectStore(ST);
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
    });
  }
  async function kv(mode, fn) {
    const db = await idb();
    return new Promise((res, rej) => {
      const tx = db.transaction(ST, mode);
      const rq = fn(tx.objectStore(ST));
      tx.oncomplete = () => { db.close(); res(rq && rq.result); };
      tx.onerror = () => { db.close(); rej(tx.error); };
    });
  }
  const kvGet = (k) => kv('readonly', (s) => s.get(k)).catch(() => undefined);
  const kvSet = (k, v) => kv('readwrite', (s) => s.put(v, k));
  const kvDel = (k) => kv('readwrite', (s) => s.delete(k));

  // ---------------------------------------------------------------- cifra
  const b64 = (u) => btoa(String.fromCharCode(...u));
  function parseFile(buf) {
    const u = new Uint8Array(buf);
    if (u.length < 52 || String.fromCharCode(...u.slice(0, 4)) !== 'LGM1') {
      throw new Error('Este ficheiro não é do Ledger móvel. Escolha Ledger-movel.lgm.');
    }
    const it = ((u[20] << 24) | (u[21] << 16) | (u[22] << 8) | u[23]) >>> 0;
    if (it < 100000 || it > 10000000) throw new Error('Ficheiro com parâmetros de cifra inválidos.');
    return { header: u.slice(0, 36), salt: u.slice(4, 20), saltB64: b64(u.slice(4, 20)), it, nonce: u.slice(24, 36), body: u.slice(36) };
  }
  async function deriveKey(pass, f) {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: f.salt, iterations: f.it, hash: 'SHA-256' }, base,
      { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  }
  async function decrypt(f, key) {
    let pt;
    try {
      pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: f.nonce, additionalData: f.header, tagLength: 128 }, key, f.body);
    } catch (e) {
      throw new Error('Frase-passe errada ou ficheiro danificado.');
    }
    const d = JSON.parse(new TextDecoder().decode(pt));
    if (!d || d.app !== 'Ledger' || d.v !== 1) throw new Error('Versão do ficheiro não suportada. Atualize a app.');
    return d;
  }

  // ---------------------------------------------------------------- ícones (marcação SVG filtrada)
  const SVGNS = 'http://www.w3.org/2000/svg';
  const TAGS = new Set(['path', 'circle', 'rect', 'line', 'polyline', 'polygon', 'ellipse', 'g']);
  const ATTRS = new Set(['d', 'cx', 'cy', 'r', 'rx', 'ry', 'x', 'y', 'x1', 'y1', 'x2', 'y2', 'width', 'height', 'points', 'transform', 'fill', 'stroke-width']);
  const iconCache = {};
  function icon(name) {
    const markup = ICONS[name] || (data && data.icons && data.icons[name]) || ICONS.receipt;
    if (!iconCache[markup]) {
      const doc = new DOMParser().parseFromString(`<svg xmlns="${SVGNS}">${markup}</svg>`, 'image/svg+xml');
      const out = document.createElementNS(SVGNS, 'svg');
      const copy = (src, dst) => {
        for (const el of src.children) {
          if (!TAGS.has(el.localName)) continue;
          const n = document.createElementNS(SVGNS, el.localName);
          for (const a of el.attributes) if (ATTRS.has(a.name)) n.setAttribute(a.name, a.value);
          copy(el, n);
          dst.appendChild(n);
        }
      };
      copy(doc.documentElement, out);
      out.setAttribute('viewBox', '0 0 24 24');
      out.setAttribute('class', 'ic');
      out.setAttribute('aria-hidden', 'true');
      iconCache[markup] = out;
    }
    return iconCache[markup].cloneNode(true);
  }
  function paintIcons(root = document) {
    root.querySelectorAll('[data-i]').forEach((el) => { el.replaceChildren(icon(el.dataset.i)); });
  }

  // ---------------------------------------------------------------- pequenos construtores
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function tile(iconName, colorIdx, cls = 'tile') {
    const t = el('span', `${cls} gc`);
    t.style.setProperty('--c', `var(--c${((colorIdx % 8) + 8) % 8})`);
    t.appendChild(icon(iconName));
    return t;
  }
  // barra em riscas; o traço coral é o ritmo esperado para hoje
  function bar(frac, colorIdx, paceFrac) {
    const b = el('div', 'track');
    const i = el('i');
    i.style.width = `${Math.max(0, Math.min(1, frac)) * 100}%`;
    if (frac > 1) i.classList.add('over');
    else if (colorIdx != null) i.style.setProperty('--c', `var(--c${((colorIdx % 8) + 8) % 8})`);
    b.appendChild(i);
    if (paceFrac != null) {
      const p = el('b');
      p.style.left = `calc(${Math.min(1, paceFrac) * 100}% - 1.5px)`;
      b.appendChild(p);
    }
    return b;
  }
  const money = (v, dec) => (priv ? '••• €' : (dec ? eur2 : eur0).format(v));
  // valor grande com os cêntimos esbatidos (como no Ledger em Blocos)
  function setBig(node, v) {
    node.replaceChildren();
    if (priv) { node.textContent = '••• €'; return; }
    const parts = eur2.formatToParts(v);
    const i = parts.findIndex((x) => x.type === 'decimal');
    const txt = (a) => a.map((x) => x.value).join('');
    if (i < 0) { node.textContent = txt(parts); return; }
    const j = parts.findIndex((x, k) => k > i && x.type !== 'fraction');
    node.append(txt(parts.slice(0, i)), el('span', 'cents', txt(parts.slice(i, j < 0 ? parts.length : j))));
    if (j >= 0) node.append(txt(parts.slice(j)));
  }
  function ticks(node, n, isOn, nowIdx) {
    node.replaceChildren();
    for (let k = 0; k < n; k++) {
      const t = el('i');
      if (k === nowIdx) t.className = 'now';
      else if (isOn(k)) t.className = 'on';
      node.appendChild(t);
    }
  }
  const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

  function ago(iso) {
    const t = new Date(iso);
    const min = Math.round((Date.now() - t.getTime()) / 60000);
    if (min < 1) return 'agora mesmo';
    if (min < 60) return `há ${min} min`;
    const h = Math.round(min / 60);
    if (h < 24) return `há ${h} h`;
    const d = Math.round(h / 24);
    return `há ${d} dia${d > 1 ? 's' : ''}`;
  }

  // ---------------------------------------------------------------- ecrãs
  function show(id) {
    $('lock').hidden = id !== 'lock';
    $('dash').hidden = id !== 'dash';
    window.scrollTo(0, 0);
  }
  function lockMsg(text, info = false) {
    const m = $('lockmsg');
    m.hidden = !text;
    m.textContent = text || '';
    m.classList.toggle('info', info);
  }
  async function showLock(hasFile) {
    hideSheet();   // nada do painel de detalhes fica visível depois de bloquear
    data = null;
    $('groups').replaceChildren();
    $('recent').replaceChildren();
    for (const id of ['stack', 'annual-stack', 'annual-months', 'goals', 'sim-body']) $(id).replaceChildren();
    sim = null;
    $('sim-title').textContent = 'Simular';
    $('annual-title').textContent = 'O ano';
    for (const id of ['month', 'updated', 'left', 'spent', 'budget', 'perday', 'pace', 'year-pm', 'year-sub', 'strip-text', 'foot']) {
      $(id).textContent = '—';
    }
    show('lock');
    $('unlock').hidden = !hasFile;
    $('forget').hidden = !hasFile && !(await kvGet('blob'));
    $('fileinfo').hidden = !hasFile;
    $('fileinfo').textContent = hasFile ? (pending ? 'Ficheiro escolhido. Introduza a frase-passe.' : 'Ficheiro guardado neste telemóvel. Introduza a frase-passe.') : '';
    if (hasFile) $('pass').focus();
  }

  function render() {
    const d = data;
    if (window.LedgerLook) LedgerLook.setFromFile(d.look);   // o aspeto do computador, se não escolheu outro aqui
    const [y, m] = d.month.split('-').map(Number);
    const now = new Date();
    const curKey = now.getFullYear() * 12 + now.getMonth();
    const dataKey = y * 12 + (m - 1);
    const dim = new Date(y, m, 0).getDate();
    const day = dataKey === curKey ? now.getDate() : dataKey < curKey ? dim : 0;
    const isCur = dataKey === curKey;

    const hr = now.getHours();
    $('hello').textContent = hr < 6 ? 'Boa noite' : hr < 13 ? 'Bom dia' : hr < 20 ? 'Boa tarde' : 'Boa noite';
    $('month').textContent = `${MONTHS[m - 1]}`;
    $('updated').textContent = ago(d.generated);
    const ageDays = (Date.now() - new Date(d.generated).getTime()) / 864e5;
    const st = $('stale');
    if (!isCur) {
      st.hidden = false;
      st.textContent = `Estes dados são de ${MONTHS[m - 1]}. Abra o Ledger no computador para gerar o mês atual e depois volte a abrir o ficheiro aqui.`;
    } else if (ageDays > 3) {
      st.hidden = false;
      st.textContent = `Última atualização ${ago(d.generated)}. Abra o Ledger no computador e depois toque em ↻ para abrir o ficheiro mais recente.`;
    } else st.hidden = true;

    // ---- gasto do mês e quanto resta
    const left = d.budget - d.spent;
    $('spent').textContent = money(d.spent, true);
    $('budget').textContent = d.budget > 0 ? `/ ${money(d.budget, true)}` : 'sem orçamento';
    ticks($('day-ticks'), dim, (k) => k < day, isCur ? day - 1 : -1);
    const big = $('left');
    big.classList.toggle('bad', d.budget > 0 && left < 0);
    if (d.budget > 0) {
      setBig(big, Math.abs(left));
      $('left-label').textContent = left >= 0 ? 'Disponível este mês' : 'Acima do orçamento';
    } else {
      setBig(big, d.spent);
      $('left-label').textContent = 'Gasto (defina o orçamento no Ledger)';
    }
    $('left-label').title = d.spreadPart > 0 ? `Inclui ${money(d.spreadPart)} de pagamentos repartidos` : '';

    // ---- por dia e ritmo
    $('perday').textContent = isCur && left > 0 ? money(left / (dim - day + 1)) : '—';
    const pace = $('pace');
    pace.className = 'fv';
    if (d.budget > 0 && day > 0) {
      const diff = d.spent - (d.budget * day) / dim;
      if (Math.abs(diff) < d.budget * 0.01) pace.textContent = 'No ritmo';
      else if (diff > 0) { pace.textContent = `${money(diff)} acima`; pace.classList.add('bad'); }
      else { pace.textContent = `${money(-diff)} abaixo`; pace.classList.add('good'); }
    } else pace.textContent = '—';

    // ---- resto do ano (faixa azeitona) e tira coral (parte do ano já passada)
    const yr = d.year;
    ticks($('month-ticks'), 12, (k) => k >= m - 1, -1);
    if (yr && d.budget > 0) {
      setBig($('year-pm'), yr.perMonth);
      $('year-pm').classList.toggle('bad', yr.perMonth < 0);
      $('year-label').textContent = `Até dezembro, por mês · ${yr.monthsLeft} ${yr.monthsLeft === 1 ? 'mês' : 'meses'}`;
      $('year-sub').textContent = yr.pace != null ? `Ao ritmo atual gasta ${money(yr.pace)}/mês` : '';
      $('strip-text').textContent = yr.leftYear >= 0 ? `Resta do ano ${money(yr.leftYear)} de ${money(d.budget * 12)}`
        : `Acima do orçamento do ano em ${money(-yr.leftYear)}`;
      $('strip-fill').style.width = `${Math.max(0, Math.min(1, 1 - yr.leftYear / (d.budget * 12))) * 100}%`;
    } else {
      $('year-pm').textContent = '—';
      $('year-label').textContent = 'Até dezembro, por mês';
      $('year-sub').textContent = '';
      $('strip-text').textContent = 'Sem orçamento definido';
      $('strip-fill').style.width = '0';
    }

    // ---- cartões empilhados: rendimentos, despesas, património (ficheiros antigos não têm alguns campos)
    const stack = $('stack');
    stack.replaceChildren();
    const card = (k, title, sub, value, prefix, sheet, arg, box = stack) => {
      const c = el('div', `sc ${k} tap`);
      c.setAttribute('role', 'button');
      c.tabIndex = 0;
      onTap(c, () => openSheet(sheet, arg));
      c.appendChild(el('p', 't', title));
      const v = el('p', 'v money');
      v.append(priv ? '•••' : eur0.format(value).replace(/\s?€/, ''));
      if (prefix) v.appendChild(el('small', null, prefix));
      c.append(v, el('p', 's', sub));
      const more = el('p', 'more', 'Ver detalhes');
      more.appendChild(icon('right'));
      c.appendChild(more);
      box.appendChild(c);
      return c;
    };
    if (d.income != null) {
      const saved = d.income - d.spent;
      card('k1', 'Recebido este mês', `Poupança ${money(saved)}`, d.income, '€', 'income');
    }
    if (d.avail) {   // recebido − pagamento do cartão de crédito (o extrato do mês anterior)
      const a = d.avail;
      const sub = !a.income ? 'Ainda sem rendimentos este mês' : a.card
        ? `Depois do cartão${a.expected ? ' (previsto)' : ''}: −${money(a.card)}` : 'Sem pagamento do cartão este mês';
      const c = card('k3', 'Rendimento disponível', sub, Math.abs(a.available), '€', 'income');
      if (a.available < 0 && !priv) c.querySelector('.v').prepend('−');
    }
    card('k2', 'Gasto este mês', d.avg != null ? `Média mensal ${money(d.avg)}` : `${d.recent.length} movimentos`, d.spent, '€', 'spent');
    if (d.wealth) {
      const w = d.wealth;
      const ch = w.change == null ? '' : ` · ${w.change >= 0 ? '+' : '−'}${money(Math.abs(w.change))}`;
      card('k3', 'Património', `${monthLabel(w.month)}${ch}`, w.total, '€', 'wealth');
    }

    renderAnnual(d, card);
    renderSim(d);

    // ---- grupos
    const gl = $('groups');
    gl.replaceChildren();
    const groups = d.groups.filter((g) => g.budget > 0 || g.spent !== 0);
    for (const g of groups) {
      const row = el('div', 'row group');
      row.setAttribute('role', 'button');
      row.tabIndex = 0;
      row.appendChild(tile(g.icon, g.color));
      const body = el('div', 'body');
      const l1 = el('div', 'line1');
      l1.appendChild(el('span', 'name', g.name));
      const rest = g.budget - g.spent;
      const amt = el('span', 'amt');
      if (g.budget > 0) {
        amt.textContent = rest >= 0 ? money(rest) : `−${money(-rest)}`;
        amt.classList.add(rest >= 0 ? (rest < g.budget * 0.1 ? 'warn' : 'good') : 'bad');
      } else amt.textContent = money(g.spent);
      l1.appendChild(amt);
      body.appendChild(l1);
      if (g.budget > 0) body.appendChild(bar(g.spent / g.budget, g.color, isCur ? day / dim : null));
      body.appendChild(el('div', 'sub', g.budget > 0
        ? `${rest >= 0 ? 'Restam' : 'Excedido'} · gastos ${money(g.spent)} de ${money(g.budget)}`
        : 'Sem orçamento para este grupo'));
      row.appendChild(body);
      const chev = el('span', 'chev');
      chev.appendChild(icon('right'));
      row.appendChild(chev);
      const cats = el('div', 'cats');
      if (!g.cats.length) cats.appendChild(el('div', 'cat', 'Sem despesas este mês.'));
      for (const c of g.cats) {
        const cr = el('div', 'cat');
        cr.appendChild(tile(c.icon, g.color));
        cr.appendChild(el('span', 'n', c.name));
        cr.appendChild(el('span', 'amt', money(c.spent, true)));
        cats.appendChild(cr);
      }
      const toggle = () => row.classList.toggle('open');
      row.addEventListener('click', toggle);
      row.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } });
      gl.append(row, cats);
    }
    if (!groups.length) gl.appendChild(el('div', 'empty', 'Ainda não há orçamento nem despesas neste mês.'));

    // ---- movimentos do mês
    const rl = $('recent');
    rl.replaceChildren();
    let curDay = null;
    for (const r of d.recent) {
      if (r.d !== curDay) {
        curDay = r.d;
        const tot = d.recent.filter((x) => x.d === curDay).reduce((a, x) => a + x.a, 0);
        const h = el('div', 'day');
        h.append(el('span', null, r.d ? `${Number(r.d.slice(8, 10))} ${MON[Number(r.d.slice(5, 7)) - 1]}` : '—'),
          el('span', 'money', money(tot, true)));
        rl.appendChild(h);
      }
      const row = el('div', 'row tap');
      row.setAttribute('role', 'button');
      row.tabIndex = 0;
      onTap(row, () => openSheet('move', r));
      row.appendChild(tile(r.i, r.g));
      const body = el('div', 'body');
      body.appendChild(el('div', 'name', r.c));
      const sub = el('div', 'sub', [r.s ? 'Pagamento repartido' : '', r.m || ''].filter(Boolean).join(' · '));
      if (r.s) sub.appendChild(el('span', 'badge', `${r.s[0]}/${r.s[1]}`));
      body.appendChild(sub);
      row.appendChild(body);
      row.appendChild(el('span', `amt${r.a < 0 ? ' good' : ''}`, money(r.a, true)));
      rl.appendChild(row);
    }
    if (!d.recent.length) rl.appendChild(el('div', 'empty', 'Sem movimentos neste mês.'));

    $('foot').textContent = `Só leitura · dados cifrados · notas não incluídas${d.avg != null ? ` · média mensal em ${y}: ${money(d.avg)}` : ''}`;
    paintIcons($('dash'));
    $('btn-private').classList.toggle('on', priv);
    $('btn-private').querySelector('[data-i]').replaceChildren(icon(priv ? 'eyeoff' : 'eye'));
    show('dash');
    setTab(curPage);
    if (sheetKind) fillSheet(sheetKind, sheetArg);   // painel aberto acompanha a privacidade / novo ficheiro
  }

  // ---------------------------------------------------------------- o ano, metas e projetos
  const signed = (v) => `${v >= 0 ? '+' : '−'}${money(Math.abs(v))}`;
  const dateLabel = (iso) => `${Number(iso.slice(8, 10))} ${MON[Number(iso.slice(5, 7)) - 1]} ${iso.slice(0, 4)}`;
  function goalText(g) {
    if (g.have == null) return 'Escolha outro saldo para esta meta no Ledger';
    if (g.done) return g.k === 'meta' ? 'Meta atingida' : 'Dinheiro todo posto de parte';
    const left = `Faltam ${money(Math.max(0, g.want - g.have))}`;
    if (g.late) return `${left} · a data já passou`;
    return g.per ? `${left} · ${money(g.per)}/mês até ${dateLabel(g.date)}` : `${left} · sem data`;
  }
  function renderAnnual(d, card) {
    const a = d.annual;
    const box = $('annual-stack');
    for (const id of ['annual-stack', 'annual-months', 'goals']) $(id).replaceChildren();
    $('annual-more').hidden = !a;
    $('annual-title').textContent = a ? String(a.y) : 'O ano';
    // ficheiros feitos por uma versão anterior do Ledger não trazem o ano
    $('annual-sub').textContent = a ? 'Totais desde janeiro. Toque num cartão para ver os detalhes.'
      : 'Este ficheiro ainda não traz os totais do ano. Abra o Ledger atualizado no computador e depois toque em ↻ para abrir o ficheiro novo.';
    if (!a) return;
    const per = (v) => (a.n ? `Média ${money(v / a.n)}/mês` : '');
    const rate = a.saved >= 0 && a.income > 0 && !priv ? `${Math.round((a.saved / a.income) * 100)} % do que recebeu` : 'Recebido menos gasto';
    card('k1', a.saved >= 0 ? `Poupou em ${a.y}` : `Gastou a mais em ${a.y}`, rate, Math.abs(a.saved), '€', 'annual', 'saved', box);
    card('k2', `Recebido em ${a.y}`, per(a.income), a.income, '€', 'annual', 'income', box);
    card('k3', `Gasto em ${a.y}`, per(a.spent), a.spent, '€', 'annual', 'spent', box);
    if (a.months.some((x) => x.v !== 0)) card('k1', `Investido em ${a.y}`, per(a.invested), a.invested, '€', 'annual', 'invested', box);

    const ml = $('annual-months');
    const rows = a.months.filter((x) => x.i !== 0 || x.e !== 0).reverse();
    const max = Math.max(1, ...rows.map((x) => Math.max(x.i, x.e)));
    for (const x of rows) {
      const r = el('div', 'row');
      const b = el('div', 'body');
      b.append(el('div', 'name', cap(MONTHS[Number(x.m.slice(5, 7)) - 1])), bar(x.e / max, 4, null),
        el('div', 'sub', `recebido ${money(x.i)}${x.c ? ` · cartão −${money(x.c)}` : ''} · gasto ${money(x.e)}`));
      r.append(b, el('span', `amt ${x.i >= x.e ? 'good' : 'bad'}`, signed(x.i - x.e)));
      ml.appendChild(r);
    }
    if (!rows.length) ml.appendChild(el('div', 'empty', 'Ainda não há movimentos este ano.'));

    const gl = $('goals');
    (d.goals || []).forEach((g, k) => {
      const r = el('div', 'row tap');
      r.setAttribute('role', 'button');
      r.tabIndex = 0;
      onTap(r, () => openSheet('goal', g));
      const b = el('div', 'body');
      b.append(el('div', 'name', g.n), bar(g.have == null ? 0 : Math.min(1, g.have / g.want), k, null),
        el('div', `sub${g.late ? ' bad' : ''}`, goalText(g)));
      r.append(tile(g.i, k), b, el('span', `amt${g.done ? ' good' : ''}`,
        g.have == null ? '—' : `${Math.floor(Math.max(0, Math.min(1, g.have / g.want)) * 100)} %`));
      gl.appendChild(r);
    });
    if (!(d.goals || []).length) gl.appendChild(el('div', 'empty', 'Ainda não há metas nem projetos com custo. Crie-os no Ledger, em Orçamento.'));
  }

  // ---------------------------------------------------------------- simulador (só no telemóvel; nada é gravado)
  let sim = null;      // rascunho do simulador: volta ao início quando abre outro ficheiro ou carrega em Repor
  let simSrc = null;   // o ficheiro de onde veio o rascunho
  const num = (s) => {
    const v = Number(String(s).replace(/\s|€/g, '').replace(',', '.'));
    return Number.isFinite(v) && v >= 0 ? v : 0;
  };
  const monthsTo = (iso) => {   // meses que faltam até à data (o mês atual conta; pelo menos 1)
    const t = new Date();
    return Math.max(1, (Number(iso.slice(0, 4)) - t.getFullYear()) * 12 + Number(iso.slice(5, 7)) - 1 - t.getMonth());
  };
  const perMonth = (goal, have, iso) => {
    const left = Math.max(0, goal - have);
    return left ? Math.ceil(left / monthsTo(iso) - 1e-9) : 0;
  };
  function spreadCut(need, groups) {   // igual ao Ledger: em proporção do orçamento, em euros certos
    need = Math.max(0, Math.ceil(need - 1e-6));
    groups = groups.filter((g) => g.v >= 1).map((g) => ({ k: g.k, v: Math.floor(g.v) }));
    const total = groups.reduce((s, g) => s + g.v, 0);
    const take = Math.min(need, total);
    const cuts = {};
    let acc = 0;
    let done = 0;
    for (const g of groups) {
      acc += g.v;
      const upto = Math.floor((take * acc) / total);
      cuts[g.k] = upto - done;
      done = upto;
    }
    return [cuts, need - take];
  }
  function numInput(value, onChange, label) {
    const i = el('input', 'num');
    i.type = 'text';
    i.inputMode = 'decimal';
    i.autocomplete = 'off';
    i.value = String(Math.round(value));
    i.setAttribute('aria-label', label);
    i.addEventListener('input', () => onChange(num(i.value)));
    i.addEventListener('focus', () => i.select());
    return i;
  }
  function renderSim(d) {
    const body = $('sim-body');
    body.replaceChildren();
    if (!d.sim) {
      $('sim-title').textContent = 'Simular';
      $('sim-sub').textContent = 'Este ficheiro ainda não traz o simulador. Abra o Ledger atualizado no computador e depois toque em ↻ para abrir o ficheiro novo.';
      return;
    }
    $('sim-title').textContent = `Simular ${d.sim.ny}`;
    $('sim-sub').textContent = 'Experimente valores. Nada fica gravado: para mudar o orçamento, use o Ledger no computador.';
    if (priv) {
      body.appendChild(el('div', 'empty', 'Os valores estão escondidos. Toque no olho, em cima, para simular.'));
      return;
    }
    if (!sim || simSrc !== d) {
      simSrc = d;
      sim = JSON.parse(JSON.stringify(d.sim));
      for (const g of sim.groups) g.base = g.b;
    }
    const s = sim;
    const outs = [];   // funções que refazem os textos quando um número muda (sem refazer os campos)
    const update = () => outs.forEach((f) => f());

    body.appendChild(el('p', 'sub-h', 'Rendimento por mês'));
    const ri = el('div', 'sim-in');
    ri.append(numInput(s.inc, (v) => { s.inc = v; update(); }, 'Rendimento mensal'), el('span', '', `€ · média real ${money(s.incAvg)}`));
    body.appendChild(ri);

    // poupanças
    body.appendChild(el('p', 'sub-h', 'Poupanças por mês'));
    const sl = el('div', 'list');
    body.appendChild(sl);
    s.items.forEach((it, k) => {
      const r = el('div', 'row');
      const b = el('div', 'body');
      const line = el('div', 'sub');
      const inp = el('div', 'sim-in');
      const per = numInput(it.a, (v) => { it.a = v; update(); }, `${it.n}: por mês`);
      inp.append(per, el('span', '', '€/mês'));
      if (it.left == null) {   // as metas e os projetos já sabem quanto têm
        inp.append(el('span', '', 'já tem'), numInput(it.have || 0, (v) => {
          it.have = v;
          if (it.goal) { it.a = perMonth(it.goal, v, it.date); per.value = String(it.a); }
          update();
        }, `${it.n}: já tem`), el('span', '', '€'));
      }
      outs.push(() => {
        const left = it.left != null ? it.left : it.goal ? Math.max(0, it.goal - (it.have || 0)) : null;
        const until = it.left != null ? it.until : it.goal ? it.date : null;
        let t;
        let bad = false;
        if (left != null && !left) t = 'Já tem o valor todo';
        else if (left != null) {
          const need = until ? perMonth(left, 0, until) : 0;
          t = `${it.goal && it.left == null ? `Objetivo ${money(it.goal)} · ` : ''}faltam ${money(left)}`;
          if (until) t += ` até ${dateLabel(until)} (${money(need)}/mês)`;
          bad = !!until && it.a < need;
        } else {
          const end = (it.have || 0) + it.a * monthsTo(`${s.ny}-12-01`);
          t = end ? `Em dez ${s.ny} terá ${money(end)}` : '';
        }
        line.textContent = t;
        line.className = `sub${bad ? ' bad' : ''}`;
      });
      b.append(el('div', 'name', it.n), inp, line);
      const x = el('button', 'xbtn', '×');
      x.type = 'button';
      x.setAttribute('aria-label', `Tirar ${it.n}`);
      x.addEventListener('click', () => { s.items.splice(k, 1); renderSim(d); });
      r.append(tile('target', k), b, x);
      sl.appendChild(r);
    });
    if (!s.items.length) sl.appendChild(el('div', 'empty', 'Ainda sem poupanças. Acrescente uma em baixo.'));

    // nova poupança: com valor por mês, ou com objetivo e data (o valor por mês é calculado)
    const add = el('div', 'sim-add');
    const nm = el('input', 'txt');
    nm.placeholder = 'Nova poupança (ex.: férias)';
    nm.setAttribute('aria-label', 'Nome da nova poupança');
    const f = (lbl, inputEl) => { const l = el('label', '', lbl); l.appendChild(inputEl); return l; };
    const mk = (ph) => { const i = el('input', 'num'); i.type = 'text'; i.inputMode = 'decimal'; i.placeholder = ph; return i; };
    const ga = mk('opcional');
    const gh = mk('0');
    const gd = el('input', 'num');
    gd.type = 'month';
    const gp = mk('0');
    const two1 = el('div', 'two');
    two1.append(f('Valor a atingir (€)', ga), f('Até quando', gd));
    const two2 = el('div', 'two');
    two2.append(f('Já tem (€)', gh), f('Por mês (€)', gp));
    const hint = el('div', 'sub');
    const calc = () => {
      const goal = num(ga.value);
      if (goal && gd.value) {
        const v = perMonth(goal, num(gh.value), `${gd.value}-01`);
        gp.value = String(v);
        hint.textContent = `Pôr de parte ${money(v)} por mês durante ${monthsTo(`${gd.value}-01`)} meses`;
      } else hint.textContent = goal ? 'Escolha até quando, para calcular o valor por mês.' : '';
    };
    for (const i of [ga, gh, gd]) i.addEventListener('input', calc);
    const ab = el('button', 'btn', 'Acrescentar à simulação');
    ab.type = 'button';
    ab.addEventListener('click', () => {
      const n = nm.value.trim();
      if (!n) return toast('Escreva o nome da poupança');
      if (s.items.some((x) => x.n.toLowerCase() === n.toLowerCase())) return toast(`"${n}" já está na lista`);
      const goal = num(ga.value);
      if (goal && !gd.value) return toast('Escolha até quando quer juntar o dinheiro');
      const date = goal ? `${gd.value}-${String(new Date(Number(gd.value.slice(0, 4)), Number(gd.value.slice(5, 7)), 0).getDate()).padStart(2, '0')}` : null;
      if (date && date < new Date().toISOString().slice(0, 10)) return toast('Essa data já passou');
      s.items.push({ n, a: goal ? perMonth(goal, num(gh.value), date) : num(gp.value), have: num(gh.value), goal: goal || null, date, left: null, until: null });
      renderSim(d);
    });
    add.append(nm, two1, two2, hint, ab);
    body.appendChild(add);

    // orçamento por grupo, com Fixo (não entra nos cortes)
    body.appendChild(el('p', 'sub-h', 'Orçamento por mês'));
    const gl = el('div', 'list');
    body.appendChild(gl);
    const gOut = [];
    for (const g of s.groups) {
      const r = el('div', 'row');
      const b = el('div', 'body');
      const inp = el('div', 'sim-in');
      const cut = el('div', 'sub');
      const fx = el('label', 'fx');
      const cb = el('input');
      cb.type = 'checkbox';
      cb.checked = g.fx;
      cb.addEventListener('change', () => { g.fx = cb.checked; update(); });
      fx.append(cb, el('span', '', 'Fixo'));
      inp.append(numInput(g.b, (v) => { g.b = v; update(); }, `${g.n}: orçamento`), el('span', '', '€'), fx);
      gOut.push([g, cut]);
      b.append(el('div', 'name', g.n), inp, cut);
      r.append(tile(g.i, g.c), b);
      gl.appendChild(r);
    }

    // resultado
    const res = el('div', 'sim-res');
    const big = el('div', 'big');
    const sub = el('div', 'sub');
    const yr = el('p', 'small');
    const pace = el('p', 'note');
    res.append(big, sub, yr, pace);
    body.appendChild(res);
    const btns = el('div', 'sim-btns');
    const cutB = el('button', 'btn primary', 'Aplicar cortes');
    cutB.type = 'button';
    const reset = el('button', 'btn', 'Repor');
    reset.type = 'button';
    btns.append(cutB, reset);
    body.appendChild(btns);
    body.appendChild(el('p', 'note', 'O corte é repartido pelos grupos que não estão marcados como Fixo, em proporção do orçamento. Ao abrir outro ficheiro, o simulador volta ao início.'));
    let cuts = {};
    outs.push(() => {
      const bud = s.groups.reduce((t, g) => t + g.b, 0);
      const want = s.items.reduce((t, x) => t + x.a, 0);
      const per = s.inc - bud;
      const free = per - want;
      const [c, rest] = spreadCut(-free, s.groups.filter((g) => !g.fx).map((g) => ({ k: g.n, v: g.b })));
      cuts = c;
      for (const [g, lb] of gOut) {
        const k = cuts[g.n] || 0;
        lb.textContent = k ? `Cortar ${money(k)} · fica ${money(g.b - k)}` : `Média ${money(g.avg)}`;
        lb.className = `sub${k ? ' bad' : ''}`;
      }
      big.textContent = free < 0 ? `Falta cortar ${money(-free)}/mês` : want ? `Cabe, sobram ${money(free)}/mês` : `Ficam ${money(free)}/mês por destinar`;
      big.className = `big ${free < 0 ? 'bad' : 'good'}`;
      sub.textContent = `Rendimento ${money(s.inc)} − orçamento ${money(bud)} − poupanças ${money(want)}`
        + (rest ? `. Mesmo cortando tudo o que não é fixo, faltam ${money(rest)}/mês.` : '');
      yr.textContent = `Em ${s.ny} poupa ${money(per * 12)} (${s.inc ? Math.round((per / s.inc) * 100) : 0} % do rendimento)`;
      const diff = per * 12 - (s.incAvg - s.expAvg) * 12;
      pace.textContent = `${signed(diff)} face ao ritmo atual (${signed((s.incAvg - s.expAvg) * 12)} num ano)`;
      cutB.hidden = !Object.values(cuts).some(Boolean);
    });
    cutB.addEventListener('click', () => {
      for (const g of s.groups) g.b -= cuts[g.n] || 0;
      renderSim(d);
      toast('Cortes aplicados na simulação');
    });
    reset.addEventListener('click', () => { sim = null; renderSim(d); toast('Simulador reposto'); });
    update();
  }

  // ---------------------------------------------------------------- páginas (deslizar) e separadores
  let curPage = 0;
  const pages = () => [...document.querySelectorAll('#pager .page')];
  function buildTabs() {
    const nav = $('tabs');
    nav.replaceChildren();
    pages().forEach((pg, i) => {
      const b = el('button', null, pg.dataset.title);
      b.type = 'button';
      b.addEventListener('click', () => goPage(i));
      nav.appendChild(b);
    });
    let t = null;
    $('pager').addEventListener('scroll', () => {
      clearTimeout(t);
      t = setTimeout(() => {
        const pg = $('pager');
        setTab(Math.round(pg.scrollLeft / pg.clientWidth));
      }, 60);
    }, { passive: true });
  }
  function setTab(i) {
    curPage = Math.max(0, Math.min(pages().length - 1, i));
    [...$('tabs').children].forEach((b, k) => {
      b.classList.toggle('on', k === curPage);
      b.setAttribute('aria-current', k === curPage ? 'page' : 'false');
    });
  }
  function goPage(i) {
    const pg = $('pager');
    pg.scrollTo({ left: i * pg.clientWidth, behavior: 'smooth' });
    setTab(i);
  }

  // ---------------------------------------------------------------- toque
  function onTap(node, fn) {
    node.addEventListener('click', fn);
    node.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); } });
  }
  const monthLabel = (ym) => { const [yy, mm] = ym.split('-').map(Number); return `${cap(MONTHS[mm - 1])} ${yy}`; };
  const dayLabel = (iso) => (iso ? `${Number(iso.slice(8, 10))} ${MON[Number(iso.slice(5, 7)) - 1]}` : '—');

  // ---------------------------------------------------------------- painel de detalhes
  let sheetKind = null, sheetArg = null;
  function kvRow(k, v, cls) {
    const r = el('div', 'kv');
    r.append(el('span', null, k), el('span', cls || null, v));
    return r;
  }
  // barras dos últimos meses; line = valor de referência (ex.: orçamento) a tracejado
  function chart(items, line) {
    const box = el('div', 'chart');
    const max = Math.max(1, ...items.map((x) => Math.abs(x.v)), line || 0);
    items.forEach((x, k) => {
      const c = el('div', `col${k === items.length - 1 ? ' cur' : ''}${x.v < 0 ? ' neg' : ''}`);
      const b = el('div', 'b');
      b.style.height = `${(Math.abs(x.v) / max) * 100 * 0.84}%`;
      b.title = `${x.t}: ${money(x.v)}`;
      c.append(b, el('span', 'l', x.l));
      box.appendChild(c);
    });
    if (line) {
      const l = el('div', 'line');
      l.style.bottom = `calc(${(line / max) * 84}% + 16px)`;
      box.appendChild(l);
    }
    return box;
  }
  const lastMonths = (key) => (data.months || []).map((x) => ({
    v: x[key], t: monthLabel(x.m), l: MON[Number(x.m.slice(5, 7)) - 1].charAt(0).toUpperCase() }));

  function fillSheet(kind, arg) {
    const d = data;
    const body = $('sheet-body');
    body.replaceChildren();
    const big = (v, bad) => { const b = el('p', `big money${bad ? ' bad' : ''}`); setBig(b, v); return b; };
    const h = (t) => body.appendChild(el('p', 'sub-h', t));
    let title = '';
    if (kind === 'income') {
      title = 'Recebido este mês';
      body.append(big(d.income), el('p', 'cap', monthLabel(d.month)));
      const saved = d.income - d.spent;
      if (d.avail) {
        const a = d.avail;
        body.append(kvRow(a.expected ? 'Pagamento do cartão (previsto)' : 'Pagamento do cartão', a.card ? `−${money(a.card)}` : '—'),
          kvRow('Rendimento disponível', money(a.available), a.available >= 0 ? 'good' : 'bad'));
      }
      body.append(kvRow('Gasto do orçamento', money(d.spent)),
        kvRow('Poupança', money(saved), saved >= 0 ? 'good' : 'bad'),
        kvRow('Taxa de poupança', d.income > 0 ? `${Math.round((saved / d.income) * 100)} %` : '—'));
      const rows = d.incomeRows || [];
      if (rows.length) {
        const by = {};
        for (const r of rows) by[r.s] = (by[r.s] || 0) + r.a;
        h('Por fonte');
        for (const [n, v] of Object.entries(by).sort((a, b) => b[1] - a[1])) body.appendChild(kvRow(n, money(v, true)));
        h('Entradas');
        for (const r of rows) {
          const row = el('div', 'row');
          row.appendChild(tile(r.i, 2));
          const b = el('div', 'body');
          b.append(el('div', 'name', r.s), el('div', 'sub', dayLabel(r.d)));
          row.append(b, el('span', 'amt good', `+${money(r.a, true)}`));
          body.appendChild(row);
        }
      }
      if (d.months) {
        h('Últimos 12 meses');
        body.appendChild(chart(lastMonths('i')));
      }
    } else if (kind === 'spent') {
      title = 'Gasto este mês';
      body.append(big(d.spent), el('p', 'cap', d.budget > 0 ? `de ${money(d.budget)} de orçamento` : 'sem orçamento definido'));
      if (d.budget > 0) body.appendChild(kvRow(d.budget >= d.spent ? 'Disponível' : 'Acima do orçamento',
        money(Math.abs(d.budget - d.spent)), d.budget >= d.spent ? 'good' : 'bad'));
      if (d.avg != null) body.appendChild(kvRow('Média dos outros meses do ano', money(d.avg)));
      if (d.spreadPart > 0) body.appendChild(kvRow('Inclui pagamentos repartidos', money(d.spreadPart)));
      h('Por grupo');
      for (const g of d.groups.filter((x) => x.spent !== 0).sort((a, b) => b.spent - a.spent)) {
        const row = el('div', 'row');
        row.appendChild(tile(g.icon, g.color));
        const b = el('div', 'body');
        b.appendChild(el('div', 'name', g.name));
        if (g.budget > 0) b.appendChild(bar(g.spent / g.budget, g.color, null));
        b.appendChild(el('div', 'sub', g.budget > 0 ? `de ${money(g.budget)}` : 'sem orçamento'));
        row.append(b, el('span', 'amt', money(g.spent)));
        body.appendChild(row);
      }
      if (d.months) {
        h('Últimos 12 meses');
        body.appendChild(chart(lastMonths('e'), d.budget > 0 ? d.budget : null));
        if (d.budget > 0) body.appendChild(el('p', 'legend', 'Tracejado: orçamento mensal · coral: este mês'));
      }
    } else if (kind === 'wealth') {
      const w = d.wealth;
      title = 'Património';
      body.append(big(w.total), el('p', 'cap', `Saldos de ${monthLabel(w.month)}`));
      if (w.change != null) body.appendChild(kvRow('Face ao mês anterior', `${w.change >= 0 ? '+' : '−'}${money(Math.abs(w.change))}`,
        w.change >= 0 ? 'good' : 'bad'));
      for (const g of w.groups || []) {
        h(`${g.name} · ${money(g.total)}`);
        for (const it of g.items || []) body.appendChild(kvRow(it.name, money(it.total)));
      }
      if (w.history && w.history.length > 1) {
        h('Evolução');
        body.appendChild(chart(w.history.map((x) => ({ v: x.t, t: monthLabel(x.m), l: MON[Number(x.m.slice(5, 7)) - 1].charAt(0).toUpperCase() }))));
      }
      body.appendChild(el('p', 'note', 'Valores do último mês atualizado no Ledger (Património). Sem cotações ao vivo.'));
    } else if (kind === 'annual') {
      const a = d.annual;
      const key = { saved: null, income: 'i', spent: 'e', invested: 'v' }[arg];
      const names = { saved: a.saved >= 0 ? 'Poupou' : 'Gastou a mais', income: 'Recebido', spent: 'Gasto', invested: 'Investido' };
      title = `${names[arg]} em ${a.y}`;
      body.append(big(arg === 'saved' ? Math.abs(a.saved) : a[arg], arg === 'saved' && a.saved < 0), el('p', 'cap', 'De janeiro até hoje'));
      if (arg === 'saved') {
        body.append(kvRow('Recebido', money(a.income)), kvRow('Gasto', money(a.spent)),
          kvRow('Taxa de poupança', a.income > 0 ? `${Math.round((a.saved / a.income) * 100)} %` : '—', a.saved >= 0 ? 'good' : 'bad'));
      } else if (a.n) body.appendChild(kvRow('Média por mês', money(a[arg] / a.n)));
      if (a.prev) body.appendChild(kvRow(`Mesmo período de ${a.y - 1}`, money(a.prev[arg])));
      if (arg === 'spent' && a.projects) body.append(kvRow('Do orçamento', money(a.budgetSpent)), kvRow('Projetos', money(a.projects)));
      h('Por mês');
      body.appendChild(chart(a.months.map((x) => ({ v: key ? x[key] : x.i - x.e, t: monthLabel(x.m),
        l: MON[Number(x.m.slice(5, 7)) - 1].charAt(0).toUpperCase() }))));
      if (arg === 'income' && a.sources.length) {
        h('Por fonte');
        for (const s of a.sources) body.appendChild(kvRow(s.n, money(s.v)));
      }
      if (arg === 'spent' && a.groups.length) {
        h('Por grupo');
        for (const g of a.groups) {
          const row = el('div', 'row');
          const b = el('div', 'body');
          b.append(el('div', 'name', g.n), bar(a.spent > 0 ? g.v / a.spent : 0, g.c, null));
          row.append(tile(g.i, g.c), b, el('span', 'amt', money(g.v)));
          body.appendChild(row);
        }
      }
      if (arg === 'saved' || arg === 'spent') body.appendChild(el('p', 'note', 'O gasto inclui os projetos. Os pagamentos anuais contam repartidos pelos meses. O que investiu não é gasto.'));
    } else if (kind === 'goal') {
      const g = arg;
      title = g.n;
      body.append(big(g.want), el('p', 'cap', g.k === 'meta' ? 'Quanto quer atingir' : 'Quanto custa o projeto'));
      if (g.have != null) {
        body.append(kvRow(g.k === 'meta' ? 'Já tem' : 'Posto de parte', money(g.have)),
          kvRow('Falta', money(Math.max(0, g.want - g.have)), g.done ? 'good' : null));
      }
      body.append(kvRow('Até quando', g.date ? dateLabel(g.date) : 'sem data', g.late ? 'bad' : null));
      if (g.per) body.appendChild(kvRow('Por mês', money(g.per)));
      if (g.spent) body.appendChild(kvRow('Já gasto no projeto', money(g.spent)));
      body.appendChild(el('p', 'note', g.have == null ? `${goalText(g)}.` : 'O valor por mês não conta com valorização nem juros.'));
    } else if (kind === 'year') {
      const yr = d.year;
      title = 'Resto do ano';
      if (yr && d.budget > 0) {
        body.append(big(yr.perMonth, yr.perMonth < 0), el('p', 'cap', 'Pode gastar por mês até dezembro'));
        body.append(kvRow('Meses que faltam (com este)', String(yr.monthsLeft)),
          kvRow(yr.leftYear >= 0 ? 'Resta do orçamento do ano' : 'Acima do orçamento do ano', money(Math.abs(yr.leftYear)), yr.leftYear >= 0 ? null : 'bad'),
          kvRow('Orçamento do ano', money(d.budget * 12)),
          kvRow('Ao ritmo atual', yr.pace != null ? `${money(yr.pace)}/mês` : '—', yr.pace != null && yr.pace > yr.perMonth ? 'bad' : 'good'));
        body.appendChild(el('p', 'note', '(12 × orçamento mensal − tudo o que já está gasto ou comprometido no ano) ÷ meses que faltam. '
          + 'O ritmo é a média mensal de cada categoria nos meses já registados.'));
      } else body.appendChild(el('p', 'note', 'Defina o orçamento por grupo no Ledger para ver este cálculo.'));
    } else if (kind === 'look') {
      title = 'Aparência';
      lookOptions(body);
    } else if (kind === 'move') {
      const r = arg;
      title = r.c;
      body.append(big(r.a, false), el('p', 'cap', dayLabel(r.d)));
      body.append(kvRow('Categoria', r.c), kvRow('Grupo', r.gn || '—'));
      if (r.m) body.appendChild(kvRow('Pago com', r.m));
      if (r.s) body.appendChild(kvRow('Pagamento repartido', `parcela ${r.s[0]} de ${r.s[1]}`));
      body.appendChild(el('p', 'note', 'As notas das despesas não vêm para o telemóvel.'));
    }
    $('sheet-title').textContent = title;
  }

  // aspeto: estrutura, paleta e tema (ficam neste telemóvel; sem escolha, como no computador)
  function lookOptions(body) {
    const L = window.LedgerLook;
    const c = L.current();
    const group = (title, list, key, swatch) => {
      body.appendChild(el('p', 'sub-h', title));
      const box = el('div', 'opts');
      for (const [k, name, a, b] of list) {
        const o = el('button', `opt${c[key] === k ? ' on' : ''}`);
        o.type = 'button';
        if (swatch) {
          const sw = el('span', 'sw');
          for (const col of [a, b]) { const i = el('i'); i.style.background = col; sw.appendChild(i); }
          o.appendChild(sw);
        }
        o.append(name);
        o.addEventListener('click', () => { L.set({ [key]: k }); fillSheet('look'); });
        box.appendChild(o);
      }
      body.appendChild(box);
    };
    group('Estrutura', L.LAYOUTS, 'layout');
    group('Paleta', L.PALETTES, 'palette', true);
    group('Tema', L.MODES, 'mode');
    body.appendChild(el('p', 'look-note', c.own ? 'Escolhido neste telemóvel.'
      : L.hasFile() ? 'Igual ao Ledger do computador.' : 'O de origem da app.'));
    if (c.own) {
      const b = el('button', 'btn');
      b.type = 'button';
      b.style.marginTop = '12px';
      b.textContent = 'Usar o do computador';
      b.addEventListener('click', () => { L.useComputer(); fillSheet('look'); });
      body.appendChild(b);
    }
  }

  function openSheet(kind, arg) {
    if (!data || (kind === 'wealth' && !data.wealth)) return;
    const first = !sheetKind;
    sheetKind = kind;
    sheetArg = arg || null;
    fillSheet(kind, arg);
    const wrap = $('sheet');
    wrap.hidden = false;
    $('sheet-body').scrollTop = 0;
    requestAnimationFrame(() => requestAnimationFrame(() => wrap.classList.add('open')));
    if (first) history.pushState({ sheet: 1 }, '');   // o botão Voltar do Android fecha o painel
    $('sheet-close').focus({ preventScroll: true });
  }
  function hideSheet() {
    if (!sheetKind) return;
    sheetKind = null;
    const wrap = $('sheet');
    wrap.classList.remove('open');
    $('sheet-panel').style.transform = '';
    setTimeout(() => { if (!sheetKind) { wrap.hidden = true; $('sheet-body').replaceChildren(); } }, 260);
  }
  function closeSheet() {
    if (!sheetKind) return;
    if (history.state && history.state.sheet) history.back(); else hideSheet();
  }
  // arrastar para baixo pela pega/cabeçalho fecha
  function sheetDrag() {
    const panel = $('sheet-panel');
    let y0 = null, dy = 0;
    const start = (e) => { y0 = e.clientY; dy = 0; panel.classList.add('drag'); e.currentTarget.setPointerCapture(e.pointerId); };
    const move = (e) => { if (y0 == null) return; dy = Math.max(0, e.clientY - y0); panel.style.transform = `translateY(${dy}px)`; };
    const end = () => {
      if (y0 == null) return;
      y0 = null;
      panel.classList.remove('drag');
      if (dy > 90) closeSheet(); else panel.style.transform = '';
    };
    for (const h of [$('sheet-grab'), document.querySelector('.sheet-head h2')]) {
      h.addEventListener('pointerdown', start);
      h.addEventListener('pointermove', move);
      h.addEventListener('pointerup', end);
      h.addEventListener('pointercancel', end);
    }
  }

  // ---------------------------------------------------------------- avisos e atualização da app
  let toastTimer = null;
  function toast(text, action) {
    const t = $('toast');
    $('toast-text').textContent = text;
    t.querySelector('button')?.remove();
    if (action) {
      const b = el('button', null, action.label);
      b.type = 'button';
      b.addEventListener('click', action.fn);
      t.appendChild(b);
    }
    t.hidden = false;
    clearTimeout(toastTimer);
    if (!action) toastTimer = setTimeout(() => { t.hidden = true; }, 4500);
  }
  // A app abre sempre da cópia guardada. Isto pede ao browser para ver se há uma versão nova no site
  // (só o código; os dados nunca saem do telemóvel).
  async function checkUpdate() {
    const reg = 'serviceWorker' in navigator ? await navigator.serviceWorker.getRegistration() : null;
    if (!reg) { toast('A app não está guardada neste browser: abra-a a partir do site com rede.'); return; }
    toast('A procurar atualização…');
    try {
      await reg.update();
    } catch (e) {
      toast(`Sem ligação ou site indisponível. Continua a usar a versão guardada (${APP_VERSION}).`);
      return;
    }
    if (reg.installing || reg.waiting) toast('Versão nova encontrada. A instalar…');
    else toast(`Já tem a versão mais recente (${APP_VERSION}).`);
  }

  // ---------------------------------------------------------------- fluxo
  async function openWith(buf, f, key) {
    data = await decrypt(f, key);
    await kvSet('blob', buf);
    pending = null;
    render();
  }

  async function onFile(file) {
    lockMsg('');
    let buf, f;
    try {
      buf = await file.arrayBuffer();
      f = parseFile(buf);
    } catch (e) {
      if (!data) { await showLock(false); lockMsg(e.message); } else alert(e.message);
      return;
    }
    const saved = sessionKey || (await kvGet('key'));
    if (saved && saved.salt === f.saltB64) {
      // O sal só muda quando a frase-passe muda: com o mesmo sal, uma falha quer dizer ficheiro danificado.
      try { return await openWith(buf, f, saved.key); } catch (e) {
        const msg = 'O ficheiro está danificado ou incompleto (o Drive ainda pode estar a sincronizar). Tente de novo daqui a pouco.';
        if (data) alert(msg); else { await showLock(!!(await kvGet('blob'))); lockMsg(msg); }
        return;
      }
    }
    pending = buf;
    await showLock(true);
    if (saved) lockMsg('A frase-passe mudou no computador. Introduza a nova.', true);
  }

  async function onUnlock(ev) {
    ev.preventDefault();
    const pass = $('pass').value;
    const remember = $('remember').checked;
    const btn = ev.submitter || $('unlock').querySelector('button');
    btn.disabled = true;
    lockMsg('A decifrar…', true);
    try {
      const buf = pending || (await kvGet('blob'));
      if (!buf) throw new Error('Escolha primeiro o ficheiro.');
      const f = parseFile(buf);
      const key = await deriveKey(pass, f);
      await openWith(buf, f, key);
      sessionKey = { key, salt: f.saltB64 };
      if (remember) await kvSet('key', sessionKey); else await kvDel('key');
      lockMsg('');
    } catch (e) {
      lockMsg(e.message);
    } finally {
      $('pass').value = '';
      btn.disabled = false;
    }
  }

  async function lock() {
    sessionKey = null;
    pending = null;
    await kvDel('key');
    await showLock(!!(await kvGet('blob')));
    lockMsg('Bloqueado. A chave foi esquecida neste telemóvel.', true);
  }

  async function forget() {
    if (!confirm('Apagar o ficheiro e a chave guardados neste telemóvel? O ficheiro no Drive não é alterado.')) return;
    sessionKey = null;
    pending = null;
    await kvDel('key');
    await kvDel('blob');
    await showLock(false);
    lockMsg('Dados apagados deste telemóvel.', true);
  }

  async function init() {
    paintIcons();
    $('pick').addEventListener('click', () => $('file').click());
    $('btn-refresh').addEventListener('click', () => $('file').click());
    buildTabs();
    sheetDrag();
    onTap($('tap-year'), () => openSheet('year'));
    $('tap-spent').addEventListener('click', () => openSheet('spent'));
    $('sheet-bg').addEventListener('click', closeSheet);
    $('sheet-close').addEventListener('click', closeSheet);
    window.addEventListener('popstate', hideSheet);
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeSheet(); });
    $('file').addEventListener('change', (e) => {
      const file = e.target.files && e.target.files[0];
      e.target.value = '';
      if (file) onFile(file);
    });
    $('unlock').addEventListener('submit', onUnlock);
    $('btn-lock').addEventListener('click', lock);
    $('forget').addEventListener('click', forget);
    $('btn-look').addEventListener('click', () => openSheet('look'));
    $('btn-private').addEventListener('click', () => {
      priv = !priv;
      try { localStorage.setItem('ledger-private', priv ? '1' : '0'); } catch (e) { /* sem armazenamento */ }
      if (data) render();
    });
    document.querySelectorAll('.upd').forEach((b) => b.addEventListener('click', checkUpdate));
    if ('serviceWorker' in navigator) {
      const hadWorker = !!navigator.serviceWorker.controller;   // na primeira instalação não há aviso
      navigator.serviceWorker.addEventListener('controllerchange', () => {
        if (hadWorker) toast('Versão nova instalada.', { label: 'Recarregar', fn: () => location.reload() });
      });
      navigator.serviceWorker.register('sw.js').catch(() => {});
    }

    const buf = await kvGet('blob');
    const saved = await kvGet('key');
    if (buf && saved) {
      try {
        const f = parseFile(buf);
        if (saved.salt === f.saltB64) {
          sessionKey = saved;
          data = await decrypt(f, saved.key);
          return render();
        }
      } catch (e) { /* cai para o ecrã de desbloqueio */ }
    }
    await showLock(!!buf);
  }

  init();
})();
