/**
 * Sentinel AI — Notification Base (Shared Content Script Module)
 * Provides Shadow DOM container, base CSS, and rendering utilities.
 * Must be loaded BEFORE individual notification scripts.
 */
(function () {
  "use strict";
  const CONTAINER_ID = "sentinel-notif-root";
  const SLIDE_MS = 420;
  const MAX_CARDS = 6;

  const BASE_CSS = `
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
:host{all:initial;position:fixed;bottom:20px;right:20px;z-index:2147483647;font-family:'Inter',sans-serif;pointer-events:none}
.sn-stack{display:flex;flex-direction:column;gap:10px;align-items:flex-end;max-height:calc(100vh - 40px);overflow-y:auto;scrollbar-width:none;padding:4px;pointer-events:none}
.sn-stack::-webkit-scrollbar{display:none}
.sn-card{pointer-events:auto;width:340px;background:rgba(13,17,28,.92);backdrop-filter:blur(24px) saturate(1.4);-webkit-backdrop-filter:blur(24px) saturate(1.4);border:1px solid rgba(255,255,255,.07);border-radius:14px;padding:16px;display:flex;gap:14px;position:relative;overflow:hidden;transform:translateX(120%);opacity:0;transition:transform ${SLIDE_MS}ms cubic-bezier(.22,1,.36,1),opacity ${SLIDE_MS}ms ease,box-shadow .3s ease;cursor:default;box-shadow:0 8px 32px rgba(0,0,0,.45)}
.sn-card.visible{transform:translateX(0);opacity:1}
.sn-card.removing{transform:translateX(120%);opacity:0;max-height:0;padding:0;margin:0;transition:transform ${SLIDE_MS}ms cubic-bezier(.55,0,1,.45),opacity .3s,max-height .3s ease ${SLIDE_MS*.6}ms,padding .3s ease ${SLIDE_MS*.6}ms}
.sn-card:hover{border-color:rgba(255,255,255,.14)}
.sn-card.sev-critical{border-color:rgba(255,107,107,.3);box-shadow:0 8px 32px rgba(0,0,0,.45),0 0 20px rgba(255,80,80,.08)}
.sn-card.sev-critical::before,.sn-card.sev-urgent::before{content:'';position:absolute;inset:-1px;border-radius:15px;padding:1px;background:linear-gradient(135deg,rgba(255,80,80,.3),transparent 60%);-webkit-mask:linear-gradient(#fff 0 0) content-box,linear-gradient(#fff 0 0);mask:linear-gradient(#fff 0 0) content-box,linear-gradient(#fff 0 0);-webkit-mask-composite:xor;mask-composite:exclude;pointer-events:none}
.sn-card.sev-urgent{border-color:rgba(255,90,90,.35);box-shadow:0 8px 32px rgba(0,0,0,.45),0 0 25px rgba(255,60,60,.1)}
.sn-card.sev-safe{border-color:rgba(78,205,196,.2)}
.sn-card.sev-scheduled{border-color:rgba(100,120,160,.18)}
.sn-card.sev-info{border-color:rgba(100,140,200,.15)}
@keyframes sn-pulse{0%,100%{box-shadow:0 8px 32px rgba(0,0,0,.45),0 0 20px rgba(255,80,80,.08)}50%{box-shadow:0 8px 32px rgba(0,0,0,.45),0 0 35px rgba(255,80,80,.18)}}
.sn-card.pulse{animation:sn-pulse 2.5s ease-in-out infinite}
.sn-icon{flex-shrink:0;width:42px;height:42px;border-radius:50%;display:flex;align-items:center;justify-content:center;margin-top:2px}
.sn-icon svg{width:20px;height:20px}
.sev-critical .sn-icon{background:rgba(255,80,80,.12);color:#ff6b6b}
.sev-urgent .sn-icon{background:rgba(255,90,60,.12);color:#ff6b5a}
.sev-safe .sn-icon{background:rgba(78,205,196,.12);color:#4ecdc4}
.sev-scheduled .sn-icon{background:rgba(100,160,255,.1);color:#6ba3ff}
.sev-info .sn-icon{background:rgba(100,160,255,.1);color:#6ba3ff}
.sn-body{flex:1;min-width:0}
.sn-header{display:flex;align-items:center;gap:8px;margin-bottom:6px}
.sn-title{font-size:14px;font-weight:700;color:#e8ecf4;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;flex:1;letter-spacing:-.2px}
.sn-badge{font-size:8.5px;font-weight:800;letter-spacing:1.8px;text-transform:uppercase;padding:3px 8px;border-radius:3px;white-space:nowrap;flex-shrink:0}
.bdg-critical{color:#ff8a80;background:rgba(255,80,80,.12)}
.bdg-urgent{color:#ff7b6b;background:rgba(255,90,60,.12)}
.bdg-safe{color:#4ecdc4;background:rgba(78,205,196,.1)}
.bdg-scheduled{color:#8892a2;background:rgba(136,146,162,.1)}
.bdg-info{color:#8892a2;background:rgba(136,146,162,.1)}
.sn-close{flex-shrink:0;width:22px;height:22px;border:none;background:0 0;color:#5a6170;font-size:16px;cursor:pointer;display:flex;align-items:center;justify-content:center;border-radius:4px;transition:color .2s,background .2s;padding:0}
.sn-close:hover{color:#c8cdd8;background:rgba(255,255,255,.06)}
.sn-msg{font-size:12.5px;color:#8892a2;line-height:1.55;margin-bottom:10px}
.sn-msg .hl{color:#ff8a80;font-weight:600}
.sn-msg .fn{color:#e0e4ec;font-style:italic;font-weight:600}
.sn-actions{display:flex;gap:8px;flex-wrap:wrap}
.sn-btn{font-family:'Inter',sans-serif;font-size:10.5px;font-weight:700;letter-spacing:1.2px;text-transform:uppercase;padding:7px 16px;border-radius:6px;border:1px solid transparent;cursor:pointer;transition:all .2s;white-space:nowrap;line-height:1}
.sn-btn-danger{background:rgba(255,90,80,.85);color:#fff;border-color:rgba(255,90,80,.9)}
.sn-btn-danger:hover{background:rgba(255,100,90,1);box-shadow:0 2px 12px rgba(255,80,80,.3);transform:translateY(-1px)}
.sn-btn-primary{background:rgba(78,180,196,.8);color:#fff;border-color:rgba(78,180,196,.85)}
.sn-btn-primary:hover{background:rgba(78,200,210,1);box-shadow:0 2px 12px rgba(78,205,196,.3);transform:translateY(-1px)}
.sn-btn-secondary{background:rgba(255,255,255,.05);color:#a0a8b8;border-color:rgba(255,255,255,.1)}
.sn-btn-secondary:hover{background:rgba(255,255,255,.1);color:#d0d4dc;transform:translateY(-1px)}
.sn-btn:active{transform:translateY(0)!important}
.sn-btn:disabled{opacity:.4;cursor:not-allowed;transform:none!important}
.sn-countdown{position:absolute;bottom:0;left:0;height:2.5px;background:linear-gradient(90deg,#ff6b6b,#ff4444);border-radius:0 0 14px 14px}
@media(max-width:420px){:host{right:8px;bottom:8px;left:8px}.sn-card{width:100%}}
`;

  const ICONS = {
    shieldAlert: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L3 7v5c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z"/><path d="M12 8v4"/><circle cx="12" cy="16" r=".8" fill="currentColor"/></svg>',
    calendar: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="18" rx="2"/><path d="M16 2v4M8 2v4M3 10h18"/></svg>',
    checkCircle: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M9 12l2 2 4-4"/></svg>',
    gear: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 01-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 01-4 0v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 01-2.83-2.83l.06-.06A1.65 1.65 0 004.68 15a1.65 1.65 0 00-1.51-1H3a2 2 0 010-4h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 012.83-2.83l.06.06A1.65 1.65 0 009 4.68a1.65 1.65 0 001-1.51V3a2 2 0 014 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 012.83 2.83l-.06.06A1.65 1.65 0 0019.4 9a1.65 1.65 0 001.51 1H21a2 2 0 010 4h-.09a1.65 1.65 0 00-1.51 1z"/></svg>',
    shieldX: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L3 7v5c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z"/><path d="M9.5 9.5l5 5M14.5 9.5l-5 5"/></svg>',
    alertTriangle: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><path d="M12 9v4"/><circle cx="12" cy="17" r=".8" fill="currentColor"/></svg>',
  };

  function esc(s) { const d = document.createElement("div"); d.textContent = String(s || ""); return d.innerHTML; }

  function ensureRoot() {
    if (window._snRoot) return window._snRoot;
    let host = document.getElementById(CONTAINER_ID);
    if (!host) { host = document.createElement("div"); host.id = CONTAINER_ID; (document.body || document.documentElement).appendChild(host); }
    const sr = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style"); style.textContent = BASE_CSS; sr.appendChild(style);
    const stack = document.createElement("div"); stack.className = "sn-stack"; sr.appendChild(stack);
    window._snRoot = { shadowRoot: sr, stack };
    window._snActive = window._snActive || new Map();
    return window._snRoot;
  }

  window.SentinelNotifBase = {
    ICONS: ICONS,
    esc: esc,

    show(cfg) {
      const { stack } = ensureRoot();
      const active = window._snActive;
      if (active.has(cfg.id)) return;
      if (active.size >= MAX_CARDS) { const oldest = active.keys().next().value; this.dismiss(oldest); }

      const card = document.createElement("div");
      card.className = `sn-card sev-${cfg.severity || "info"}${cfg.pulse ? " pulse" : ""}`;
      card.dataset.id = cfg.id;

      let msgHtml = esc(cfg.message);
      if (cfg.filename) msgHtml = msgHtml.replace(esc(cfg.filename), `<span class="fn">${esc(cfg.filename)}</span>`);
      if (cfg.highlights) cfg.highlights.forEach(h => { msgHtml = msgHtml.replace(new RegExp(esc(h), "gi"), `<span class="hl">${esc(h)}</span>`); });

      const btns = (cfg.buttons || []).map(b =>
        `<button class="sn-btn sn-btn-${b.style||"secondary"}" data-action="${b.id}"${b.disabled?" disabled":""}>${esc(b.label)}</button>`
      ).join("");

      card.innerHTML = `
        <div class="sn-icon">${ICONS[cfg.icon] || ICONS.shieldAlert}</div>
        <div class="sn-body">
          <div class="sn-header">
            <span class="sn-title">${esc(cfg.title)}</span>
            <span class="sn-badge bdg-${cfg.severity||"info"}">${esc(cfg.badgeText||cfg.severity||"INFO").toUpperCase()}</span>
            <button class="sn-close" aria-label="Close">\u00d7</button>
          </div>
          <p class="sn-msg">${msgHtml}</p>
          ${btns ? `<div class="sn-actions">${btns}</div>` : ""}
        </div>
        ${cfg.countdownMs ? '<div class="sn-countdown" style="width:100%"></div>' : ""}`;

      stack.appendChild(card);
      const state = { el: card, cfg, timers: [] };
      active.set(cfg.id, state);

      requestAnimationFrame(() => requestAnimationFrame(() => card.classList.add("visible")));

      // Close button
      card.querySelector(".sn-close").addEventListener("click", () => { this.dismiss(cfg.id); this._send(cfg, "dismiss"); });

      // Action buttons
      card.querySelectorAll(".sn-btn[data-action]").forEach(btn => {
        btn.addEventListener("click", () => { this._send(cfg, btn.dataset.action); this.dismiss(cfg.id); });
      });

      // Countdown
      if (cfg.countdownMs > 0) {
        const bar = card.querySelector(".sn-countdown");
        const start = Date.now(), total = cfg.countdownMs;
        const iv = setInterval(() => {
          const pct = Math.max(0, 1 - (Date.now() - start) / total);
          if (bar) bar.style.width = `${pct * 100}%`;
          if (pct <= 0) { clearInterval(iv); this._send(cfg, cfg.autoAction || "auto-block"); this.dismiss(cfg.id); }
        }, 50);
        state.timers.push(iv);
      } else if (cfg.autoCloseMs > 0) {
        state.timers.push(setTimeout(() => this.dismiss(cfg.id), cfg.autoCloseMs));
      }

      // Hover pause
      card.addEventListener("mouseenter", () => state.timers.forEach(t => { clearTimeout(t); clearInterval(t); }));
      card.addEventListener("mouseleave", () => {
        if (cfg.autoCloseMs && !cfg.countdownMs) state.timers = [setTimeout(() => this.dismiss(cfg.id), cfg.autoCloseMs)];
      });
    },

    dismiss(id) {
      const active = window._snActive;
      const s = active.get(id);
      if (!s) return;
      s.timers.forEach(t => { clearTimeout(t); clearInterval(t); });
      s.el.classList.remove("visible"); s.el.classList.add("removing");
      active.delete(id);
      setTimeout(() => s.el.remove(), SLIDE_MS + 350);
    },

    _send(cfg, action) {
      try {
        chrome.runtime.sendMessage({
          type: "SENTINEL_NOTIFICATION_ACTION", notificationId: cfg.id, action,
          kind: cfg.kind, url: cfg.url || null, tabId: cfg.tabId || null,
          filename: cfg.filename || null, riskScore: cfg.riskScore || 0, downloadId: cfg.downloadId || null,
        });
      } catch {}
    },
  };
})();
