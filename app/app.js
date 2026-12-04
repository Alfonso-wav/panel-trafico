"use strict";
// Panel de tráfico: pide /api/resumen cada 10 s y lo dibuja con SVG a mano (sin librerías ni nada de fuera).
// Todo lo que viene del registro (rutas, navegadores, referers) es texto de terceros: siempre por textContent / esc().

const $ = (s) => document.querySelector(s);
// Dos pestañas: "tráfico" (por defecto) y "servidor" (almacenamiento y rendimiento). /almacen y /servidor abren la segunda.
let vista = /^\/(almacen|servidor)$/.test(location.pathname) || location.hash === "#servidor" ? "servidor" : "trafico";
const SOLO_ALMACEN = false; // el mapa y el refresco de tráfico corren siempre; la vista solo oculta paneles
const NS = "http://www.w3.org/2000/svg";
const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
// Colores por sitio: los sitios vienen del servidor (por host o por PANEL_SITIOS); cada uno guarda el suyo mientras dure la página
const PALETA = ["--s1", "--s2", "--s3", "--s4", "--s5", "--s6"];
const coloresSitio = { ip: "--tenue", otros: "--sec", "(sin host)": "--tenue" };
const COLOR = new Proxy(coloresSitio, { get: (o, s) => o[s] || (o[s] = PALETA[Object.keys(o).filter((k) => PALETA.includes(o[k])).length % PALETA.length]) });
let cfg = { nombre: "panel", honeypot: false, metricas: true, zona: null };
const tz = () => (cfg.zona ? { timeZone: cfg.zona } : {});
const estado = { rango: "24h", sitio: "", tipos: new Set(["humano"]), ip: null, orden: "ultima" };
try { Object.assign(estado, JSON.parse(localStorage.getItem("trafico") || "{}"), { tipos: new Set(JSON.parse(localStorage.getItem("trafico-tipos") || '["humano"]')) }); } catch (e) { /* sin almacenamiento */ }
let datos = null;

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const n = (x) => (x ?? 0).toLocaleString("es-ES");
const bytes = (b) => { const u = ["B", "kB", "MB", "GB", "TB"]; let i = 0; while (b >= 1024 && i < 4) { b /= 1024; i++; } return `${b.toFixed(b < 10 && i ? 1 : 0)} ${u[i]}`; };
const ms = (s) => `${(s * 1000).toFixed(s < 0.01 ? 1 : 0)} ms`;
const pct = (x) => `${(x * 100).toFixed(0)} %`;
const dur = (s) => s < 60 ? `${s} s` : s < 3600 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} min`;
const fecha = (t, conDia) => new Date(t * 1000).toLocaleString("es-ES", { ...tz(), ...(conDia ? { day: "2-digit", month: "2-digit" } : {}), hour: "2-digit", minute: "2-digit", ...(conDia ? {} : { second: "2-digit" }) });
const hace = (t) => { const s = Math.max(0, Math.round(Date.now() / 1000 - t)); return s < 60 ? `hace ${s} s` : s < 3600 ? `hace ${Math.floor(s / 60)} min` : s < 86400 ? `hace ${Math.floor(s / 3600)} h` : `hace ${Math.floor(s / 86400)} d`; };
const bandera = (iso) => iso && iso.length === 2 ? String.fromCodePoint(...[...iso.toUpperCase()].map((c) => 127397 + c.charCodeAt(0))) : "··";
const etiquetaEstado = (s) => s >= 500 ? "error" : s >= 400 ? "fallo" : s >= 300 ? "redir" : "ok";

function el(tag, attrs = {}, padre) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (padre) padre.appendChild(e);
  return e;
}

// ---------- tooltip ----------
const tip = $("#tip");
function mostrarTip(html, ev) {
  tip.innerHTML = html; tip.style.display = "block";
  const r = tip.getBoundingClientRect();
  let x = ev.clientX + 14, y = ev.clientY + 14;
  if (x + r.width > innerWidth - 8) x = ev.clientX - r.width - 14;
  if (y + r.height > innerHeight - 8) y = ev.clientY - r.height - 14;
  tip.style.left = `${x}px`; tip.style.top = `${y}px`;
}
const ocultarTip = () => { tip.style.display = "none"; };

// ---------- ejes ----------
function escalaY(max) {
  if (max <= 0) return { max: 1, marcas: [0, 1] };
  const bruto = max / 4, mag = 10 ** Math.floor(Math.log10(bruto));
  const paso = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((p) => p >= bruto);
  const top = Math.ceil(max / paso) * paso;
  const marcas = []; for (let v = 0; v <= top + 1e-9; v += paso) marcas.push(+v.toFixed(6));
  return { max: top, marcas };
}
function marcoX(svg, serie, x, alto, paso) {
  const cada = Math.max(1, Math.ceil(serie.length / 7));
  serie.forEach((p, i) => {
    if (i % cada) return;
    const t = el("text", { x: x(i), y: alto + 16, "text-anchor": "middle" }, svg);
    t.textContent = new Date(p.t * 1000).toLocaleString("es-ES", paso >= 86400 ? { ...tz(), day: "2-digit", month: "2-digit" } : paso >= 3 * 3600 ? { ...tz(), day: "2-digit", hour: "2-digit" } : { ...tz(), hour: "2-digit", minute: "2-digit" });
  });
}
function rejillaY(svg, esc_, y, ancho, fmt = n) {
  for (const v of esc_.marcas) {
    el("line", { x1: 0, x2: ancho, y1: y(v), y2: y(v), class: v ? "rej" : "eje" }, svg);
    const t = el("text", { x: -6, y: y(v) + 4, "text-anchor": "end" }, svg); t.textContent = fmt(v);
  }
}
function lienzo(cont, alto) {
  cont.textContent = "";
  const ancho = Math.max(280, cont.clientWidth), m = { l: 46, r: 12, t: 8, b: 24 };
  const svg = el("svg", { viewBox: `0 0 ${ancho} ${alto}`, role: "img" }, cont);
  const g = el("g", { transform: `translate(${m.l},${m.t})` }, svg);
  return { svg, g, w: ancho - m.l - m.r, h: alto - m.t - m.b, m };
}
const vacio = (cont, txt = "sin datos en este rango") => { cont.innerHTML = `<div class="vacio">${txt}</div>`; };

// ---------- barras apiladas: peticiones por sitio ----------
function barrasApiladas(cont, serie, sitios, paso) {
  const total = serie.reduce((a, p) => a + sitios.reduce((b, s) => b + p.pet[s], 0), 0);
  if (!total) return vacio(cont);
  const { svg, g, w, h } = lienzo(cont, 230);
  const max = Math.max(...serie.map((p) => sitios.reduce((a, s) => a + p.pet[s], 0)));
  const ey = escalaY(max), y = (v) => h - (v / ey.max) * h;
  const bw = w / serie.length, x = (i) => i * bw + bw / 2;
  rejillaY(g, ey, y, w); marcoX(g, serie, x, h, paso);
  const grosor = Math.max(1, Math.min(18, bw - 2));
  serie.forEach((p, i) => {
    let base = 0;
    const visibles = sitios.filter((s) => p.pet[s] > 0);
    visibles.forEach((s, k) => {
      const v = p.pet[s], y0 = y(base), y1 = y(base + v), arriba = k === visibles.length - 1;
      const alto = Math.max(0, y0 - y1 - (k ? 2 : 0)); // 2 px de separación entre segmentos
      const r = Math.min(4, grosor / 2, alto);
      const x0 = x(i) - grosor / 2, yy = y1;
      const d = arriba
        ? `M${x0},${yy + alto} V${yy + r} Q${x0},${yy} ${x0 + r},${yy} H${x0 + grosor - r} Q${x0 + grosor},${yy} ${x0 + grosor},${yy + r} V${yy + alto} Z`
        : `M${x0},${yy} H${x0 + grosor} V${yy + alto} H${x0} Z`;
      el("path", { d, fill: css(COLOR[s]) }, g);
      base += v;
    });
    const zona = el("rect", { x: i * bw, y: 0, width: bw, height: h, fill: "transparent" }, g);
    zona.addEventListener("mousemove", (ev) => mostrarTip(`<b>${esc(fecha(p.t, true))}</b><br>` + sitios.map((s) => `<i style="background:${css(COLOR[s])}"></i>${esc(s)} <span style="float:right;margin-left:14px">${n(p.pet[s])}</span>`).join("<br>") + `<br><span class="d">total ${n(sitios.reduce((a, s) => a + p.pet[s], 0))}</span>`, ev));
    zona.addEventListener("mouseleave", ocultarTip);
  });
}

// ---------- líneas con cruceta ----------
function lineas(cont, serie, series, paso, fmt = n) {
  const max = Math.max(0, ...series.flatMap((s) => serie.map(s.valor)));
  if (!max) return vacio(cont);
  const { g, w, h } = lienzo(cont, 200);
  const ey = escalaY(max), y = (v) => h - (v / ey.max) * h;
  const x = (i) => serie.length < 2 ? w / 2 : (i / (serie.length - 1)) * w;
  rejillaY(g, ey, y, w, fmt); marcoX(g, serie, x, h, paso);
  const u = serie.length - 1, etiquetas = [];
  for (const s of series) {
    const pts = serie.map((p, i) => `${x(i).toFixed(1)},${y(s.valor(p)).toFixed(1)}`).join(" ");
    el("polyline", { points: pts, fill: "none", stroke: css(s.color), "stroke-width": 2, "stroke-linejoin": "round", "stroke-dasharray": s.discontinua ? "5 4" : "" }, g);
    etiquetas.push({ s, y: y(s.valor(serie[u])) - 6 });
  }
  // etiqueta directa al final de cada línea, separadas al menos 13 px
  etiquetas.sort((a, b) => a.y - b.y);
  etiquetas.forEach((e, i) => { if (i && e.y - etiquetas[i - 1].y < 13) e.y = etiquetas[i - 1].y + 13; });
  for (const e of etiquetas) { const t = el("text", { x: w - 4, y: Math.max(10, e.y), "text-anchor": "end" }, g); t.textContent = e.s.nombre; }
  const cruz = el("line", { x1: 0, x2: 0, y1: 0, y2: h, class: "cruz", visibility: "hidden" }, g);
  const puntos = series.map((s) => el("circle", { r: 4, fill: css(s.color), stroke: css("--panel"), "stroke-width": 2, visibility: "hidden" }, g));
  const zona = el("rect", { x: 0, y: 0, width: w, height: h, fill: "transparent" }, g);
  zona.addEventListener("mousemove", (ev) => {
    const r = zona.getBoundingClientRect(), i = Math.max(0, Math.min(serie.length - 1, Math.round(((ev.clientX - r.left) / r.width) * (serie.length - 1))));
    const p = serie[i];
    cruz.setAttribute("x1", x(i)); cruz.setAttribute("x2", x(i)); cruz.setAttribute("visibility", "visible");
    series.forEach((s, k) => { puntos[k].setAttribute("cx", x(i)); puntos[k].setAttribute("cy", y(s.valor(p))); puntos[k].setAttribute("visibility", "visible"); });
    mostrarTip(`<b>${esc(fecha(p.t, true))}</b><br>` + series.map((s) => `<i style="background:${css(s.color)}"></i>${esc(s.nombre)} <span style="float:right;margin-left:14px">${fmt(s.valor(p))}</span>`).join("<br>"), ev);
  });
  zona.addEventListener("mouseleave", () => { ocultarTip(); cruz.setAttribute("visibility", "hidden"); puntos.forEach((c) => c.setAttribute("visibility", "hidden")); });
}

// ---------- mapa de calor día × hora ----------
function calor(cont, m) {
  const max = Math.max(0, ...m.flat());
  if (!max) return vacio(cont, "sin páginas vistas en este rango");
  cont.textContent = "";
  const ancho = Math.max(300, cont.clientWidth), izq = 34, cel = (ancho - izq) / 24, alto = cel * 7 + 22;
  const svg = el("svg", { viewBox: `0 0 ${ancho} ${alto}`, role: "img" }, cont);
  const dias = ["lun", "mar", "mié", "jue", "vie", "sáb", "dom"];
  const verde = [0x2f, 0xa8, 0x4f], panel = [0x0b, 0x10, 0x0b];
  dias.forEach((d, i) => {
    const t = el("text", { x: 0, y: i * cel + cel / 2 + 4 }, svg); t.textContent = d;
    for (let hh = 0; hh < 24; hh++) {
      const v = m[i][hh], f = v ? 0.18 + 0.82 * (v / max) : 0;
      const c = verde.map((x, k) => Math.round(panel[k] + (x - panel[k]) * f));
      const r = el("rect", { x: izq + hh * cel + 1, y: i * cel + 1, width: cel - 2, height: cel - 2, rx: 2, fill: v ? `rgb(${c})` : "#111811" }, svg);
      r.addEventListener("mousemove", (ev) => mostrarTip(`<b>${d} ${String(hh).padStart(2, "0")}:00–${String(hh).padStart(2, "0")}:59</b><br>${n(v)} páginas vistas`, ev));
      r.addEventListener("mouseleave", ocultarTip);
    }
  });
  for (let hh = 0; hh < 24; hh += 3) { const t = el("text", { x: izq + hh * cel + cel / 2, y: 7 * cel + 16, "text-anchor": "middle" }, svg); t.textContent = String(hh).padStart(2, "0"); }
}

// ---------- tablas ----------
function tabla(t, cols, filas, alClic) {
  t.innerHTML = `<thead><tr>${cols.map((c) => `<th class="${c.n ? "n" : ""}" data-k="${c.k}">${esc(c.t)}</th>`).join("")}</tr></thead>`;
  const tb = document.createElement("tbody");
  for (const f of filas) {
    const tr = document.createElement("tr");
    for (const c of cols) {
      const td = document.createElement("td");
      if (c.n) td.className = "n";
      const v = c.f ? c.f(f) : f[c.k];
      if (c.html) td.innerHTML = v; else td.textContent = v;
      td.title = c.titulo ? c.titulo(f) : td.textContent;
      tr.appendChild(td);
    }
    if (alClic) { tr.addEventListener("click", () => alClic(f, tr)); if (estado.ip === f.ip) tr.classList.add("sel"); }
    tb.appendChild(tr);
  }
  t.appendChild(tb);
}

function tops(d) {
  const nombres = { paginas: "páginas vistas", rutas: "rutas (todas las peticiones)", paises: "países (visitantes)", ciudades: "ciudades (visitantes)", orgs: "operador / red (visitantes)", referers: "de dónde vienen", navegadores: "navegadores", sistemas: "sistemas", dispositivos: "dispositivos", estados: "códigos de respuesta", metodos: "métodos", protocolos: "protocolos", escaneos: "intentos de escaneo", trampas: "cebos del honeypot pisados", uas: "user agents" };
  const cont = $("#tops"); cont.textContent = "";
  if (!cfg.honeypot) delete nombres.trampas;
  for (const [k, titulo] of Object.entries(nombres)) {
    const filas = d.top[k] || [];
    const sec = document.createElement("section"); sec.className = "panel top";
    sec.innerHTML = `<h2>┌─ ${esc(titulo)}</h2>`;
    if (!filas.length) { sec.insertAdjacentHTML("beforeend", `<div class="vacio">—</div>`); cont.appendChild(sec); continue; }
    const max = filas[0][1], total = filas.reduce((a, f) => a + f[1], 0);
    const t = document.createElement("div"); t.className = "lista";
    t.insertAdjacentHTML("beforeend", `<div class="fila cab"><span class="k">${k === "estados" ? "código" : ""}</span><span class="bar"></span><span class="v">n</span><span class="p">%</span></div>`);
    for (const f of filas) {
      const fila = document.createElement("div"); fila.className = "fila";
      const kk = document.createElement("span"); kk.className = "k";
      kk.textContent = k === "estados" ? `${f[0]} ${etiquetaEstado(+f[0])}` : f[0] === "?" ? "(desconocido)" : f[0];
      if (k === "estados") kk.classList.add(`st${String(f[0])[0]}`);
      kk.title = f[0];
      const bar = document.createElement("span"); bar.className = "bar";
      const bb = document.createElement("i"); bb.style.width = `${Math.max(2, (f[1] / max) * 100)}%`; bar.appendChild(bb);
      const v = document.createElement("span"); v.className = "v"; v.textContent = n(f[1]);
      const pp = document.createElement("span"); pp.className = "p"; pp.textContent = ((f[1] / total) * 100).toFixed(0);
      fila.append(kk, bar, v, pp); t.appendChild(fila);
    }
    sec.appendChild(t); cont.appendChild(sec);
  }
}

// ---------- dibujo ----------
function leyenda(sel, items) {
  $(sel).innerHTML = items.map((it) => `<span><i class="${it.linea ? "linea" : ""}" style="background:${css(it.color)}"></i>${esc(it.t)}</span>`).join("");
}

function dibujar(d) {
  const k = d.kpis;
  const kp = [
    ["visitantes", n(k.visitantes), `${n(k.ips)} ips distintas`], ["activos ahora", n(k.activos5m), "últimos 5 min"],
    ["páginas vistas", n(k.paginas), `${(k.paginas / Math.max(1, k.visitantes)).toFixed(1)} por visitante`],
    ["sesiones", n(k.sesiones), `rebote ${pct(k.rebote)}`], ["peticiones", n(k.peticiones), `${n(k.errores)} con error`],
    ["transferido", bytes(k.bytes), ""], ["respuesta p50", ms(k.p50), `p95 ${ms(k.p95)}`],
  ];
  if (cfg.honeypot) kp.push(["lista negra", n(d.lista_negra.length), `${n(k.trampas)} trampas · ${n(k.bloqueadas)} bloqueadas`]);
  else kp.push(["escaneos", n(d.top.escaneos.reduce((a, f) => a + f[1], 0)), "peticiones que buscan fallos"]);
  $("#kpis").innerHTML = kp.map(([a, b, c]) => `<div class="kpi"><div class="k">${esc(a)}</div><div class="v">${esc(b)}</div><div class="s">${esc(c)}</div></div>`).join("");
  const pasoTxt = d.paso >= 86400 ? `${d.paso / 86400} d` : d.paso >= 3600 ? `${d.paso / 3600} h` : `${d.paso / 60} min`;
  $("#paso").textContent = `· cada ${pasoTxt}`;
  const sitios = estado.sitio ? [estado.sitio] : d.sitios;
  leyenda("#leyenda-pet", sitios.map((s) => ({ t: s, color: COLOR[s] })));
  barrasApiladas($("#g-peticiones"), d.serie, sitios, d.paso);
  const sv = [{ nombre: "visitantes", color: "--s1", valor: (p) => p.vis }, { nombre: "páginas", color: "--s2", valor: (p) => p.pag, discontinua: true }];
  leyenda("#leyenda-vis", sv.map((s) => ({ t: s.nombre, color: s.color, linea: 1 })));
  lineas($("#g-visitantes"), d.serie, sv, d.paso);
  const sl = [{ nombre: "p50", color: "--s1", valor: (p) => p.p50 * 1000 }, { nombre: "p95", color: "--s3", valor: (p) => p.p95 * 1000, discontinua: true }];
  leyenda("#leyenda-lat", sl.map((s) => ({ t: s.nombre, color: s.color, linea: 1 })));
  lineas($("#g-latencia"), d.serie, sl, d.paso, (v) => v.toFixed(v < 10 ? 1 : 0));
  calor($("#g-calor"), d.calor);
  mapa.datos(d);

  $("#tail").innerHTML = d.recientes.length ? d.recientes.map((r) =>
    `<div title="${esc(r.ua)}"><span class="d">${esc(fecha(r.ts))}</span> <span class="ip" data-ip="${esc(r.ip)}">${esc(r.ip)}</span> ${bandera(r.iso)} <span class="st${String(r.status)[0]}">${r.status} ${etiquetaEstado(r.status)}</span> ${esc(r.metodo)} <span class="d">${esc(r.host)}</span>${esc(r.uri)} <span class="d">${bytes(r.bytes)} ${ms(r.dur)}</span>${r.tipo !== "humano" ? ` <span class="tag ${esc(r.tipo)}">${esc(r.tipo)}</span>` : ""}${r.trampa ? ` <span class="tag trampa">trampa</span>` : ""}${r.bloqueado ? ` <span class="tag bloqueado">bloqueado</span>` : ""}</div>`).join("") : `<div class="vacio">nada todavía</div>`;
  $("#tail").querySelectorAll(".ip").forEach((s) => s.addEventListener("click", () => abrirIp(s.dataset.ip)));

  const vis = [...d.visitantes].sort((a, b) => estado.orden === "ultima" ? b.ultima - a.ultima : (b[estado.orden] ?? 0) - (a[estado.orden] ?? 0));
  tabla($("#t-visitantes"), [
    { t: "ip", k: "ip" }, { t: "lugar", k: "lugar", f: (v) => `${bandera(v.iso)} ${[v.ciudad, v.region, v.pais].filter(Boolean).join(", ") || "?"}` },
    { t: "red", k: "org", html: 1, f: (v) => (v.nube ? `<span class="tag nube" title="centro de datos o nube: casi nunca es una persona">nube</span> ` : "") + esc(v.org ? `AS${v.asn} ${v.org}` : "?") },
    { t: "equipo", k: "equipo", f: (v) => `${v.dispositivo} · ${v.sistema} · ${v.navegador}`, titulo: (v) => v.ua },
    { t: "tipo", k: "tipo", html: 1, f: (v) => v.tipo === "humano" ? "humano" : `<span class="tag ${esc(v.tipo)}">${esc(v.tipo)}</span>` },
    { t: "sesiones", k: "sesiones", n: 1, f: (v) => n(v.sesiones) }, { t: "páginas", k: "paginas", n: 1, f: (v) => n(v.paginas) },
    { t: "peticiones", k: "peticiones", n: 1, f: (v) => n(v.peticiones) }, { t: "tiempo", k: "segundos", n: 1, f: (v) => dur(v.segundos) },
    { t: "datos", k: "bytes", n: 1, f: (v) => bytes(v.bytes) }, { t: "entrada", k: "entrada" },
    { t: "primera", k: "primera", f: (v) => fecha(v.primera, true) }, { t: "última", k: "ultima", f: (v) => hace(v.ultima) },
  ], vis, (v) => abrirIp(v.ip));
  $("#t-visitantes").querySelectorAll("th").forEach((th) => {
    if (["sesiones", "paginas", "peticiones", "segundos", "bytes", "ultima"].includes(th.dataset.k)) {
      if (th.dataset.k === estado.orden) th.textContent += " ▼";
      th.addEventListener("click", () => { estado.orden = th.dataset.k; dibujar(datos); });
    }
  });
  $("#negra-info").textContent = `· ${n(d.lista_negra.length)} ips · caducan a los ${n(d.bloqueo_dias)} días de su última trampa`;
  if (d.lista_negra.length) {
    tabla($("#t-negra"), [
      { t: "ip", k: "ip" }, { t: "lugar", k: "lugar", f: (v) => `${bandera(v.iso)} ${[v.ciudad, v.pais].filter(Boolean).join(", ") || "?"}` },
      { t: "red", k: "org", html: 1, f: (v) => (v.nube ? `<span class="tag nube">nube</span> ` : "") + esc(v.org ? `AS${v.asn} ${v.org}` : "?") },
      { t: "cebos", k: "cebos", f: (v) => (v.cebos || []).map(([u, c]) => c > 1 ? `${u} ×${c}` : u).join("  ") || (v.manual ? "(a mano)" : "?") },
      { t: "trampas", k: "trampas", n: 1, f: (v) => n(v.trampas) }, { t: "bloqueadas", k: "bloqueadas", n: 1, f: (v) => n(v.bloqueadas) },
      { t: "cazada", k: "cazada", f: (v) => v.cazada ? fecha(v.cazada, true) : "?" },
      { t: "último intento", k: "ultimo_bloqueo", f: (v) => v.ultimo_bloqueo ? hace(v.ultimo_bloqueo) : "—" },
      { t: "caduca", k: "caduca", f: (v) => v.caduca ? fecha(v.caduca, true) : "nunca" },
      { t: "user agent", k: "ua" },
    ], d.lista_negra, (v) => abrirIp(v.ip));
  } else $("#t-negra").innerHTML = `<tbody><tr><td class="vacio">nadie todavía · la trampa está puesta</td></tr></tbody>`;
  tops(d);
}

async function abrirIp(ip) {
  estado.ip = ip;
  const r = await fetch(`/api/ip?ip=${encodeURIComponent(ip)}`);
  const d = await r.json();
  $("#detalle").classList.remove("oculto");
  $("#det-ip").textContent = ip;
  $("#det-geo").textContent = `${bandera(d.iso)} ${[d.ciudad, d.region, d.pais].filter(Boolean).join(", ") || "lugar desconocido"} · ${d.org ? `AS${d.asn} ${d.org}` : "red desconocida"}${d.lat != null ? ` · ${d.lat.toFixed(2)}, ${d.lon.toFixed(2)}` : ""} · ${n(d.total)} peticiones en total (se muestran las 500 últimas)`;
  tabla($("#t-detalle"), [
    { t: "hora", k: "ts", f: (p) => fecha(p.ts, true) + ":" + String(new Date(p.ts * 1000).getSeconds()).padStart(2, "0") },
    { t: "estado", k: "status", html: 1, f: (p) => `<span class="st${String(p.status)[0]}">${p.status} ${etiquetaEstado(p.status)}</span>` },
    { t: "método", k: "metodo" }, { t: "host", k: "host" }, { t: "ruta", k: "uri" },
    { t: "datos", k: "bytes", n: 1, f: (p) => bytes(p.bytes) }, { t: "tiempo", k: "dur", n: 1, f: (p) => ms(p.dur) },
    { t: "proto", k: "proto" }, { t: "referer", k: "ref" }, { t: "user agent", k: "ua" },
  ], d.peticiones);
  $("#detalle").scrollIntoView({ behavior: "smooth", block: "start" });
  if (datos) document.querySelectorAll("#t-visitantes tbody tr").forEach((tr) => tr.classList.toggle("sel", tr.firstChild.textContent === ip));
}
$("#det-cerrar").addEventListener("click", () => { estado.ip = null; $("#detalle").classList.add("oculto"); });

// ---------- mapamundi en vivo: tierra de puntos (mundo.js), visitantes fijos y un ping por petición ----------
const mapa = (() => {
  const M = window.MUNDO, cont = $("#mapa"), lienzoM = $("#c-mapa"), ctx = lienzoM.getContext("2d");
  const quieto = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const COLOR_TIPO = { humano: "--ok", bot: "--aviso", escaneo: "--error" };
  let W = 0, H = 0, dpr = 1, base = null, lugares = [], servidor = null, activos = [], desde = null, ritmo = [];
  const proj = (lat, lon) => [((lon + 180) / 360) * W, ((M.latN - lat) / (M.latN - M.latS)) * H];
  const rgba = (hex, a) => { const h = hex.replace("#", ""); return `rgba(${parseInt(h.slice(0, 2), 16)},${parseInt(h.slice(2, 4), 16)},${parseInt(h.slice(4, 6), 16)},${a})`; };

  function medir() {
    dpr = devicePixelRatio || 1;
    W = Math.max(280, cont.clientWidth); H = Math.round(W * M.filas / M.cols);
    lienzoM.width = W * dpr; lienzoM.height = H * dpr; lienzoM.style.height = `${H}px`;
    // capa fija: rejilla tenue y un punto por celda de tierra
    base = document.createElement("canvas"); base.width = W * dpr; base.height = H * dpr;
    const b = base.getContext("2d"); b.scale(dpr, dpr);
    const celda = W / M.cols, r = Math.max(0.6, celda * 0.3);
    b.strokeStyle = css("--rejilla"); b.lineWidth = 1;
    for (let lon = -150; lon < 180; lon += 30) { const [x] = proj(0, lon); b.beginPath(); b.moveTo(x, 0); b.lineTo(x, H); b.stroke(); }
    for (let lat = -30; lat <= 60; lat += 30) { const [, y] = proj(lat, 0); b.beginPath(); b.moveTo(0, y); b.lineTo(W, y); b.stroke(); }
    b.fillStyle = "#1f3a24";
    M.tramos.forEach((t, f) => {
      const y = (f + 0.5) * (H / M.filas);
      for (let i = 0; i < t.length; i += 2) for (let c = t[i]; c < t[i] + t[i + 1]; c++) { b.beginPath(); b.arc((c + 0.5) * celda, y, r, 0, 7); b.fill(); }
    });
  }

  function arco(c, x0, y0, x1, y1, k) { // curva hacia arriba entre el visitante y el servidor; k = tramo recorrido (0..1)
    const mx = (x0 + x1) / 2, my = Math.min(y0, y1) - Math.hypot(x1 - x0, y1 - y0) * 0.28;
    c.beginPath(); c.moveTo(x0, y0);
    const pasos = 24;
    for (let i = 1; i <= pasos * k; i++) { const t = i / pasos, u = 1 - t; c.lineTo(u * u * x0 + 2 * u * t * mx + t * t * x1, u * u * y0 + 2 * u * t * my + t * t * y1); }
    c.stroke();
  }

  function cuadro(ahora) {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    ctx.drawImage(base, 0, 0, W, H);
    const maxPet = Math.max(1, ...lugares.map((l) => l.peticiones));
    for (const l of lugares) { // visitantes del rango: punto fijo con halo, tamaño por peticiones
      const [x, y] = proj(l.lat, l.lon), r = 1.6 + 4.5 * Math.sqrt(l.peticiones / maxPet), c = css(COLOR_TIPO[l.tipo] || "--sec");
      ctx.fillStyle = rgba(c, 0.16); ctx.beginPath(); ctx.arc(x, y, r * 2.4, 0, 7); ctx.fill();
      ctx.fillStyle = rgba(c, 0.85); ctx.beginPath(); ctx.arc(x, y, r, 0, 7); ctx.fill();
    }
    ctx.globalCompositeOperation = "lighter";
    activos = activos.filter((p) => ahora - p.t0 < p.vida);
    const [sx, sy] = servidor ? proj(servidor.lat, servidor.lon) : [0, 0];
    for (const p of activos) {
      const e = ahora - p.t0;
      if (e < 0) continue;
      const k = e / p.vida, [x, y] = proj(p.lat, p.lon), c = css(COLOR_TIPO[p.tipo] || "--sec");
      if (servidor && p.pagina && !quieto) { // la petición viaja hasta la máquina
        ctx.strokeStyle = rgba(c, 0.55 * (1 - k)); ctx.lineWidth = 1.2; arco(ctx, x, y, sx, sy, Math.min(1, k * 2.2));
      }
      const rmax = p.pagina ? 26 : 13;
      if (!quieto) { ctx.strokeStyle = rgba(c, 0.9 * (1 - k)); ctx.lineWidth = 1.5; ctx.beginPath(); ctx.arc(x, y, 2 + rmax * Math.sqrt(k), 0, 7); ctx.stroke(); }
      ctx.fillStyle = rgba(c, 1 - k); ctx.beginPath(); ctx.arc(x, y, p.pagina ? 3 : 2, 0, 7); ctx.fill();
    }
    ctx.globalCompositeOperation = "source-over";
    if (servidor) { // la propia máquina, latiendo
      const lat_ = 0.5 + 0.5 * Math.sin(ahora / 400);
      ctx.strokeStyle = rgba(css("--prompt"), 0.35 + 0.4 * lat_); ctx.lineWidth = 1;
      ctx.strokeRect(sx - 5, sy - 5, 10, 10);
      ctx.fillStyle = css("--prompt"); ctx.fillRect(sx - 2, sy - 2, 4, 4);
      ctx.font = `11px ${css("--mono")}`; ctx.fillStyle = css("--sec"); ctx.fillText(servidor.nombre || cfg.nombre, sx + 9, sy - 6);
    }
    requestAnimationFrame(cuadro);
  }

  function feed(p) {
    const f = $("#mapa-feed"), d = document.createElement("div");
    d.className = p.tipo;
    d.textContent = `${fecha(p.ts)} ${bandera(p.iso)} ${p.ciudad || "?"} · ${p.status} ${p.uri}`;
    f.prepend(d);
    while (f.childElementCount > 6) f.lastChild.remove();
  }

  async function sondear() {
    if (document.hidden) return;
    const pedido = desde ?? Date.now() / 1000 - 90; // al abrir, repite el último minuto y medio a cámara rápida
    const q = new URLSearchParams({ desde: pedido, sitio: estado.sitio, tipos: [...estado.tipos].join(",") });
    try {
      const r = await fetch(`/api/pings?${q}`);
      if (!r.ok) return;
      const d = await r.json(), ahora = performance.now();
      // en tiempo real con el retraso del sondeo; la primera vez, comprimido en 4 s
      const escala = desde == null ? 4000 / Math.max(1, d.ahora - pedido) : 1000;
      desde = d.ultimo;
      d.pings.forEach((p) => {
        const t0 = ahora + Math.min(4000, (p.ts - pedido) * escala);
        activos.push({ ...p, t0, vida: p.pagina ? 2400 : 1500 });
        setTimeout(() => feed(p), Math.max(0, t0 - ahora));
      });
      if (activos.length > 400) activos = activos.slice(-400);
      ritmo = ritmo.concat(d.pings.map((p) => p.ts)).filter((t) => t > d.ahora - 60);
      $("#mapa-ritmo").textContent = `· ${n(ritmo.length)} pings/min`;
    } catch (e) { console.error(e); }
  }

  function tipAt(ev) {
    const r = lienzoM.getBoundingClientRect(), mx = ev.clientX - r.left, my = ev.clientY - r.top;
    let mejor = null, dist = 10;
    for (const l of lugares) { const [x, y] = proj(l.lat, l.lon), dd = Math.hypot(x - mx, y - my); if (dd < dist) { dist = dd; mejor = l; } }
    if (!mejor) return ocultarTip();
    const tipos = Object.entries(mejor.tipos).map(([t, v]) => `${esc(t)} ${n(v)}`).join(" · ");
    mostrarTip(`<b>${bandera(mejor.iso)} ${esc([mejor.ciudad, mejor.pais].filter(Boolean).join(", ") || "?")}</b><br>${n(mejor.visitantes)} visitantes · ${n(mejor.paginas)} páginas · ${n(mejor.peticiones)} peticiones<br><span class="d">${tipos} · última ${esc(hace(mejor.ultima))}</span>`, ev);
  }
  lienzoM.addEventListener("mousemove", tipAt);
  lienzoM.addEventListener("mouseleave", ocultarTip);

  leyenda("#leyenda-mapa", [{ t: "humano", color: "--ok" }, { t: "bot", color: "--aviso" }, { t: "escaneo", color: "--error" }]);
  if (!SOLO_ALMACEN) { medir(); requestAnimationFrame(cuadro); setInterval(sondear, 2000); sondear(); }
  return {
    datos(d) { lugares = d.lugares || []; servidor = d.servidor || null; },
    medir,
    reiniciar() { desde = null; activos = []; ritmo = []; $("#mapa-feed").textContent = ""; },
  };
})();

// ---------- filtros y refresco ----------
function guardar() {
  try { localStorage.setItem("trafico", JSON.stringify({ rango: estado.rango, sitio: estado.sitio })); localStorage.setItem("trafico-tipos", JSON.stringify([...estado.tipos])); } catch (e) { /* sin almacenamiento */ }
}
function pintarFiltros() {
  document.querySelectorAll("[data-rango]").forEach((b) => b.classList.toggle("on", b.dataset.rango === estado.rango));
  document.querySelectorAll("[data-sitio]").forEach((b) => b.classList.toggle("on", b.dataset.sitio === estado.sitio));
  document.querySelectorAll("[data-tipo]").forEach((b) => b.classList.toggle("on", estado.tipos.has(b.dataset.tipo)));
  $("#args").textContent = `--rango ${estado.rango}${estado.sitio ? ` --sitio ${estado.sitio}` : ""} --incluir ${[...estado.tipos].join(",")}`;
}
document.querySelectorAll("[data-rango]").forEach((b) => b.addEventListener("click", () => { estado.rango = b.dataset.rango; cargar(true); }));
$("#filtro-sitio").addEventListener("click", (ev) => { const b = ev.target.closest("[data-sitio]"); if (b) { estado.sitio = b.dataset.sitio; cargar(true); } });
function botonesSitio(lista) {
  const g = $("#filtro-sitio"), quiero = ["", ...new Set([...lista, ...(estado.sitio ? [estado.sitio] : [])])];
  const hay = [...g.querySelectorAll("[data-sitio]")].map((b) => b.dataset.sitio);
  if (hay.join("\n") === quiero.join("\n")) return;
  g.querySelectorAll("[data-sitio]").forEach((b) => b.remove());
  for (const s of quiero) { const b = document.createElement("button"); b.dataset.sitio = s; b.textContent = s === "" ? "*" : s === "ip" ? "ip pelada" : s; g.appendChild(b); }
  pintarFiltros();
}
function aplicarConfig(c) {
  cfg = { ...cfg, ...c };
  $("#nombre").textContent = cfg.nombre;
  $("#version").textContent = cfg.version ? `v${cfg.version}` : "";
  $("#zona-calor").textContent = `(${cfg.zona || Intl.DateTimeFormat().resolvedOptions().timeZone})`;
  $("#sec-negra").classList.toggle("oculto", !cfg.honeypot);
  $("#tab-servidor").hidden = !cfg.metricas;
  document.title = `${cfg.nombre} · ${vista === "servidor" ? "servidor" : "tráfico"}`;
}
document.querySelectorAll("[data-tipo]").forEach((b) => b.addEventListener("click", () => {
  const t = b.dataset.tipo;
  if (estado.tipos.has(t) && estado.tipos.size > 1) estado.tipos.delete(t); else estado.tipos.add(t);
  cargar(true);
}));

async function cargar(cambio) {
  if (cambio) mapa.reiniciar();
  pintarFiltros(); guardar();
  const q = new URLSearchParams({ rango: estado.rango, sitio: estado.sitio, tipos: [...estado.tipos].join(",") });
  try {
    const r = await fetch(`/api/resumen?${q}`);
    if (!r.ok) throw new Error(await r.text());
    datos = await r.json();
    aplicarConfig(datos);
    botonesSitio(datos.sitios_todos || []);
    dibujar(datos);
    $("#vivo").className = "punto on";
  } catch (e) {
    $("#vivo").className = "punto mal";
    console.error(e);
  }
}
setInterval(() => { $("#reloj").textContent = new Date().toLocaleTimeString("es-ES", tz()); }, 1000);
if (!SOLO_ALMACEN) setInterval(() => { if (!document.hidden) cargar(); }, 10000);
let redim; addEventListener("resize", () => { clearTimeout(redim); redim = setTimeout(() => { mapa.medir(); if (datos) dibujar(datos); if (ultAlmacen && vista === "servidor") dibujarAlmacen(ultAlmacen); }, 150); });
function ponerVista(v, historial) {
  vista = v;
  document.documentElement.classList.toggle("vista-servidor", v === "servidor");
  document.querySelectorAll("[data-vista]").forEach((b) => { const on = b.dataset.vista === v; b.classList.toggle("on", on); b.setAttribute("aria-selected", on); });
  $("#cmd").textContent = v === "servidor" ? "watch -n 30 servidor" : "watch -n 10 trafico";
  $("#args").textContent = v === "servidor" ? "--metricas disco,cpu,memoria,red" : $("#args").textContent;
  document.title = `${cfg.nombre} · ${v === "servidor" ? "servidor" : "tráfico"}`;
  if (historial) { try { history.replaceState(null, "", v === "servidor" ? "#servidor" : location.pathname.replace(/\/(almacen|servidor)$/, "/")); } catch (e) { /* sin historial */ } }
  requestAnimationFrame(() => { if (v === "servidor") { if (ultAlmacen) dibujarAlmacen(ultAlmacen); } else { mapa.medir(); if (datos) dibujar(datos); pintarFiltros(); } });
}
document.querySelectorAll("[data-vista]").forEach((b) => b.addEventListener("click", () => ponerVista(b.dataset.vista, true)));
cargar();
ponerVista(vista, false);

// ---------- almacenamiento y rendimiento del servidor ----------
let ultAlmacen = null;
function dibujarAlmacen(a) {
  ultAlmacen = a;
  if (vista !== "servidor") return; // oculto: no se puede medir; se redibuja al abrir la pestaña
  const d = a.disco, usoPct = d.usado / d.total, inoPct = d.inodos_total ? 1 - d.inodos_libres / d.inodos_total : 0;
  const S = a.serie, ult = S[S.length - 1], pio = a.presion.io && a.presion.io.some.avg60 > 10;
  const m = a.memoria, me = a.memoria_extra || {}, memUso = m.total ? 1 - m.disponible / m.total : 0;
  const color = usoPct > 0.9 ? "--error" : usoPct > 0.8 ? "--aviso" : "--ok";
  const kpi = (k, v, s) => `<div class="kpi" title="${esc(k)}: ${esc(v)} · ${esc(s)}"><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div><div class="s">${esc(s)}</div></div>`;
  const llenar = a.dias_hasta_llenar == null ? (a.ritmo_dia == null ? "midiendo…" : "sin crecimiento") : `lleno en ${a.dias_hasta_llenar < 365 ? a.dias_hasta_llenar.toFixed(0) + " d" : "> 1 año"}`;
  const media = (f) => { const v = S.map(f).filter((x) => x != null); return v.length ? v.reduce((x, y) => x + y, 0) / v.length : null; };
  const pico = (f) => Math.max(0, ...S.map(f).filter((x) => x != null));
  const mbs = (x) => `${(x / 1048576).toFixed(2)} MB/s`;
  const p = (c) => a.presion && a.presion[c] ? `${a.presion[c].some.avg60.toFixed(1)} %` : "—";
  $("#alm-info").textContent = `${a.dispositivo || "disco"} · ${a.muestras} muestras desde ${fecha(a.desde, true)}`;
  $("#alm-kpis").innerHTML = [
    kpi("usado", pct(usoPct), `${bytes(d.usado)} de ${bytes(d.total)}`),
    kpi("libre", bytes(d.libre), llenar),
    kpi("crecimiento", a.ritmo_dia == null ? "—" : `${a.ritmo_dia >= 0 ? "+" : "−"}${bytes(Math.abs(a.ritmo_dia))}/d`, "espacio usado"),
    kpi("inodos", pct(inoPct), `${n(d.inodos_total - d.inodos_libres)} ficheros`),
    kpi("disco ocupado", ult ? pct(ult.ocupado) : "—", ult ? `lat. ${ult.lat_lect_ms.toFixed(1)}/${ult.lat_escr_ms.toFixed(1)} ms (l/e)` : ""),
    kpi("lectura", ult ? mbs(ult.lect_bps) : "—", ult ? `${ult.lect_iops.toFixed(1)} iops · pico ${mbs(pico((q) => q.lect_bps))}` : ""),
    kpi("escritura", ult ? mbs(ult.escr_bps) : "—", ult ? `${ult.escr_iops.toFixed(1)} iops · pico ${mbs(pico((q) => q.escr_bps))}` : ""),
    kpi("cpu", ult && ult.cpu != null ? pct(ult.cpu) : "—", `media ${media((q) => q.cpu) == null ? "—" : pct(media((q) => q.cpu))} · ${a.cpus} cpus`),
    kpi("carga", a.carga[0].toFixed(2), `5 min ${a.carga[1].toFixed(2)} · 15 min ${a.carga[2].toFixed(2)}`),
    kpi("espera e/s", p("io"), pio ? "presión alta" : "presión (60 s)"),
    kpi("memoria", pct(memUso), `${bytes(m.total - m.disponible)} de ${bytes(m.total)}`),
    kpi("caché", bytes(m.cache), `sucia ${bytes(m.sucia)} · buffers ${bytes(me.buffers || 0)}`),
    kpi("swap", bytes(m.swap_total - m.swap_libre), m.swap_total ? `de ${bytes(m.swap_total)}` : "sin swap"),
    kpi("red ↓", ult ? mbs(ult.rx_bps) : "—", a.red_total ? `total ${bytes(a.red_total.rx)}` : ""),
    kpi("red ↑", ult ? mbs(ult.tx_bps) : "—", a.red_total ? `total ${bytes(a.red_total.tx)}` : ""),
    kpi("encendido", a.uptime == null ? "—" : dur(Math.round(a.uptime)), a.procesos ? `procesos ${a.procesos}` : ""),
  ].join("");
  $("#alm-barra").innerHTML = `<div style="width:${(usoPct * 100).toFixed(1)}%;background:${css(color)}"></div>`;
  leyenda("#leyenda-io", [{ t: "lectura", color: "--s2", linea: true }, { t: "escritura", color: "--s3", linea: true }]);
  lineas($("#g-io"), S, [{ nombre: "lectura", color: "--s2", valor: (q) => q.lect_bps / 1048576 }, { nombre: "escritura", color: "--s3", valor: (q) => q.escr_bps / 1048576 }], 60, (v) => `${v.toFixed(2)} MB/s`);
  leyenda("#leyenda-iops", [{ t: "lecturas/s", color: "--s2", linea: true }, { t: "escrituras/s", color: "--s3", linea: true }]);
  lineas($("#g-iops"), S, [{ nombre: "lect.", color: "--s2", valor: (q) => q.lect_iops }, { nombre: "escr.", color: "--s3", valor: (q) => q.escr_iops }], 60, (v) => `${v.toFixed(1)} iops`);
  leyenda("#leyenda-cpu", [{ t: "cpu (%)", color: "--s1", linea: true }, { t: "carga 1 min (×10)", color: "--aviso", linea: true }]);
  lineas($("#g-cpu"), S, [{ nombre: "cpu", color: "--s1", valor: (q) => (q.cpu || 0) * 100 }, { nombre: "carga", color: "--aviso", valor: (q) => q.carga * 10 }], 60, (v) => v.toFixed(1));
  leyenda("#leyenda-mem", [{ t: "memoria en uso (%)", color: "--s2", linea: true }]);
  lineas($("#g-mem"), S, [{ nombre: "memoria", color: "--s2", valor: (q) => q.mem * 100 }], 60, (v) => `${v.toFixed(1)} %`);
  leyenda("#leyenda-red", [{ t: "bajada", color: "--s1", linea: true }, { t: "subida", color: "--s3", linea: true }]);
  lineas($("#g-red"), S, [{ nombre: "bajada", color: "--s1", valor: (q) => q.rx_bps / 1024 }, { nombre: "subida", color: "--s3", valor: (q) => q.tx_bps / 1024 }], 60, (v) => `${v.toFixed(1)} kB/s`);
  leyenda("#leyenda-uso", [{ t: "disco ocupado (%)", color: "--aviso", linea: true }, { t: "lat. lectura (ms)", color: "--s2", linea: true }, { t: "lat. escritura (ms)", color: "--s3", linea: true }]);
  lineas($("#g-uso"), S, [{ nombre: "ocupado", color: "--aviso", valor: (q) => q.ocupado * 100 }, { nombre: "lat. l", color: "--s2", valor: (q) => q.lat_lect_ms }, { nombre: "lat. e", color: "--s3", valor: (q) => q.lat_escr_ms }], 60, (v) => v.toFixed(1));
  tabla($("#t-carpetas"), [{ k: "nombre", t: "carpeta del panel" }, { k: "bytes", t: "tamaño", n: true, f: (f) => bytes(f.bytes) }], a.carpetas);
}
async function cargarAlmacen() {
  if (!cfg.metricas) return;
  try {
    const r = await fetch("/api/almacenamiento");
    if (!r.ok) throw new Error(await r.text());
    dibujarAlmacen(await r.json());
  } catch (e) { console.error(e); }
}
setInterval(() => { if (!document.hidden) cargarAlmacen(); }, 30000);
cargarAlmacen();
