/* Aspeto da app: estrutura (Blocos, Contraste, Nítido), paleta e tema (automático, claro, escuro).
 * Corre no <head>, antes de a página aparecer, para não piscar com as cores antigas. A escolha feita aqui fica
 * neste telemóvel (localStorage); sem escolha, usa a do Ledger do computador que vem no ficheiro. */
'use strict';
(() => {
  const LAYOUTS = [['blocks', 'Blocos'], ['contraste', 'Contraste'], ['nitido', 'Nítido']];
  // nome e duas cores de amostra (base e destaque) de cada paleta, como no Ledger de secretária
  const PALETTES = [['salvia', 'Sálvia', '#5f6a55', '#df6b4a'], ['tinta', 'Tinta e jade', '#161b45', '#4f46d8'],
    ['grafite', 'Grafite e coral', '#232220', '#e85d3c'], ['floresta', 'Floresta e ouro', '#123a2c', '#1f6b4f'],
    ['ameixa', 'Ameixa e pêssego', '#2d1838', '#7a3b8f']];
  const MODES = [['auto', 'Automático'], ['light', 'Claro'], ['dark', 'Escuro']];
  const KEY = 'ledger-look';
  const ok = (list, v) => list.some((x) => x[0] === v);
  const dark = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  let fromFile = null;   // { layout, palette } do computador

  function saved() {
    try { return JSON.parse(localStorage.getItem(KEY) || 'null'); } catch (e) { return null; }
  }
  function current() {
    const s = saved() || {};
    const f = fromFile || {};
    const layout = ok(LAYOUTS, s.layout) ? s.layout : ok(LAYOUTS, f.layout) ? f.layout : 'blocks';
    const palette = ok(PALETTES, s.palette) ? s.palette : ok(PALETTES, f.palette) ? f.palette : 'salvia';
    const mode = ok(MODES, s.mode) ? s.mode : 'auto';
    return { layout, palette, mode, own: !!(s.layout || s.palette) };
  }
  function apply() {
    const c = current();
    const r = document.documentElement;
    r.dataset.look = c.layout;
    r.dataset.pal = c.palette;
    r.dataset.mode = c.mode === 'auto' ? (dark && dark.matches ? 'dark' : 'light') : c.mode;
    // cor da barra do sistema = fundo da app
    const bg = getComputedStyle(r).getPropertyValue('--bg').trim();
    if (bg) document.querySelectorAll('meta[name="theme-color"]').forEach((m) => m.setAttribute('content', bg));
    return c;
  }
  function set(part) {
    const s = { ...(saved() || {}), ...part };
    try { localStorage.setItem(KEY, JSON.stringify(s)); } catch (e) { /* sem armazenamento */ }
    return apply();
  }
  function useComputer() {   // esquece a estrutura e a paleta escolhidas aqui (o tema fica)
    const s = saved() || {};
    try { localStorage.setItem(KEY, JSON.stringify({ mode: s.mode })); } catch (e) { /* sem armazenamento */ }
    return apply();
  }
  function setFromFile(look) {
    fromFile = look && typeof look === 'object' ? { layout: look.layout, palette: look.palette } : null;
    return apply();
  }
  if (dark && dark.addEventListener) dark.addEventListener('change', apply);
  window.LedgerLook = { LAYOUTS, PALETTES, MODES, current, apply, set, useComputer, setFromFile,
    hasFile: () => !!fromFile };
  apply();
  // as folhas de estilo podem acabar de carregar depois: acerta a cor da barra do sistema
  window.addEventListener('DOMContentLoaded', apply);
})();
