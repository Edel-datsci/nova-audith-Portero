/* NOVA-AUTH governance panel (40A, read-only).
 * Pure API client: no authority paths, no external resources, fully offline. */
"use strict";

const I18N = {
  es: {
    login_title: "Sesión requerida",
    login_help: "Abre el enlace de acceso que la aplicación mostró al arrancar (incluye un código de un solo uso). Si caducó, reinicia la aplicación para generar uno nuevo.",
    login_note: "El panel solo funciona en esta máquina (127.0.0.1) y nunca envía datos fuera.",
    nav_home: "Resumen", nav_decisions: "Decisiones", nav_warrants: "Warrants", nav_audit: "Auditoría",
    home_title: "Tu automatización, bajo control",
    home_window: "Últimos {d} días",
    home_protection: "Lo que NOVA-AUTH interceptó",
    home_protection_note: "Acciones automatizadas que no se ejecutaron porque su evidencia no justificaba su impacto.",
    home_risks: "Señales de riesgo",
    no_risks: "Sin señales de riesgo activas.",
    protection_line: "{n} acciones bloqueadas o desviadas a experimento, con un valor declarado de {v}.",
    card_allow: "Permitidas", card_deny: "Bloqueadas", card_probe: "A experimento",
    card_degrade: "Degradadas", card_human: "Aprobación humana", card_would: "Avisos (modo observar)",
    dec_title: "Decisiones", dec_all: "Todas", dec_count: "{n} decisiones",
    war_title: "Warrants", war_expiring: "Caducan pronto", war_denied: "Acciones más denegadas",
    aud_title: "Auditoría",
    aud_help: "Genera un paquete ZIP verificable (con manifest de hashes y cadena de integridad) para compartir con tu asesor o auditor.",
    aud_export: "Exportar paquete de auditoría",
    aud_done: "Paquete generado", aud_events: "eventos", aud_path: "Ruta", aud_hash: "Hash del manifest",
    empty: "Sin datos todavía. Cuando tus agentes intenten acciones, aparecerán aquí.",
    local_only: "Solo local · offline",
    reason_intro: "Por qué:",
    r_no_warrant: "No existía ningún warrant que respaldara esta acción.",
    r_expired_warrant: "El warrant que la respaldaba estaba caducado.",
    r_revoked_warrant: "El warrant había sido revocado.",
    r_invalid_signature: "La firma del warrant no era válida (posible falsificación).",
    r_warrant_tier_lower_than_required: "La evidencia era más débil de lo que esta acción exige.",
    r_a4_requires_l3_minimum: "Una acción automatizada de alto impacto exige evidencia experimental (L3+).",
    r_action_parameters_exceed_caps: "Los parámetros superaban los límites autorizados (presupuesto/descuento/población).",
    r_action_scope_not_subset_of_warrant_scope: "La acción intentaba salirse del ámbito autorizado.",
    r_action_type_not_in_warrant_scope: "El warrant no cubría este tipo de acción.",
    r_action_class_not_allowed_by_warrant: "El warrant no permitía esta clase de acción.",
    r_unknown_action_type: "Tipo de acción desconocido: denegada por defecto.",
    r_unknown_action_class: "Clase de acción malformada: denegada por defecto.",
    r_outside_mvp_action_type_default_deny: "Acción fuera del dominio configurado: denegada por defecto.",
    r_write_without_pep_default_deny: "Intento de mutación sin pasar por el punto de control (PEP).",
    r_synthetic_evidence_not_allowed_in_prod: "Evidencia sintética/demo no puede autorizar acciones reales.",
    r_cap_splitting_detected: "Detectado troceo de presupuesto para evadir límites.",
    r_a2_l1_requires_human_approval: "Esta acción requiere tu aprobación explícita.",
    r_a5_requires_independent_human_approval: "Acción crítica: requiere revisión humana independiente.",
    r_degrade_a3_to_recommendation: "Se degradó a recomendación: nada se ejecutó automáticamente.",
    r_tier_sufficient: "La evidencia cubría el nivel exigido.",
    r_scope_contained: "Dentro del ámbito autorizado.",
    r_caps_respected: "Dentro de los límites autorizados.",
    nav_settings: "Ajustes",
    set_title: "Ajustes",
    set_modes: "Modo de aplicación por dominio",
    set_modes_help: "Observar: registra sin bloquear. Avisar: ejecuta avisando. Bloquear: aplica las reglas de verdad. Cada cambio queda firmado en el ledger.",
    set_backup: "Copia de seguridad de claves",
    set_backup_help: "Crea una copia cifrada de tus claves de firma protegida con una contraseña (mínimo 12 caracteres). Guárdala fuera de este equipo.",
    set_backup_ph: "Contraseña de la copia",
    set_backup_btn: "Crear copia cifrada",
    set_backup_done: "Copia creada en {p}",
    set_backup_unavailable: "Disponible solo en el modo escritorio con keystore seguro.",
    mode_observe: "Observar", mode_warn: "Avisar", mode_deny: "Bloquear",
    mode_change_reason: "Motivo del cambio (quedará en el ledger):",
    mode_changed: "Modo cambiado a {m} (versión {v}).",
    mode_version: "versión {v}",
    revoke_btn: "Revocar",
    revoke_reason: "Motivo de la revocación (quedará en el ledger):",
    revoke_done: "Warrant revocado.",
    vr_title: "Informe de valor",
    vr_help: "Guarda un resumen semanal verificable de lo que el sistema interceptó.",
    vr_btn: "Guardar informe semanal",
    vr_done: "Informe guardado en {p}",
    wz_welcome: "Bienvenido",
    wz_lang: "Elige tu idioma:",
    wz_mode_title: "¿Cómo quieres empezar?",
    wz_mode_help: "Recomendado: empieza observando. Verás todo lo que tus automatizaciones intentan sin bloquear nada; cuando confíes en las reglas, sube a bloquear.",
    wz_observe: "Observar", wz_observe_d: "Registra sin bloquear (recomendado)",
    wz_warn: "Avisar", wz_warn_d: "Ejecuta, pero avisa de lo que habría bloqueado",
    wz_deny: "Bloquear", wz_deny_d: "Aplica las reglas desde el primer día",
    wz_done_title: "Listo",
    wz_summary: "Empezarás en modo {m}. Puedes cambiarlo cuando quieras en Ajustes.",
    wz_data_dir: "Tus datos viven en: {d}",
    wz_backup_hint: "Consejo: crea la copia de seguridad cifrada de tus claves en Ajustes.",
    wz_finish: "Entrar al panel"
  },
  en: {
    login_title: "Session required",
    login_help: "Open the access link the application printed at startup (it includes a single-use code). If it expired, restart the application to generate a new one.",
    login_note: "The panel only works on this machine (127.0.0.1) and never sends data anywhere.",
    nav_home: "Overview", nav_decisions: "Decisions", nav_warrants: "Warrants", nav_audit: "Audit",
    home_title: "Your automation, under control",
    home_window: "Last {d} days",
    home_protection: "What NOVA-AUTH intercepted",
    home_protection_note: "Automated actions that did not execute because their evidence did not justify their impact.",
    home_risks: "Risk signals",
    no_risks: "No active risk signals.",
    protection_line: "{n} actions blocked or routed to a probe, with a declared value of {v}.",
    card_allow: "Allowed", card_deny: "Blocked", card_probe: "To probe",
    card_degrade: "Degraded", card_human: "Human approval", card_would: "Warnings (observe mode)",
    dec_title: "Decisions", dec_all: "All", dec_count: "{n} decisions",
    war_title: "Warrants", war_expiring: "Expiring soon", war_denied: "Most denied actions",
    aud_title: "Audit",
    aud_help: "Generate a verifiable ZIP package (hash manifest + integrity chain) to share with your advisor or auditor.",
    aud_export: "Export audit package",
    aud_done: "Package generated", aud_events: "events", aud_path: "Path", aud_hash: "Manifest hash",
    empty: "No data yet. When your agents attempt actions, they will appear here.",
    local_only: "Local only · offline",
    reason_intro: "Why:",
    r_no_warrant: "No warrant existed to back this action.",
    r_expired_warrant: "The backing warrant had expired.",
    r_revoked_warrant: "The warrant had been revoked.",
    r_invalid_signature: "The warrant signature was invalid (possible forgery).",
    r_warrant_tier_lower_than_required: "The evidence was weaker than this action requires.",
    r_a4_requires_l3_minimum: "High-impact automated actions require experimental evidence (L3+).",
    r_action_parameters_exceed_caps: "Parameters exceeded the authorized caps (budget/discount/population).",
    r_action_scope_not_subset_of_warrant_scope: "The action tried to step outside its authorized scope.",
    r_action_type_not_in_warrant_scope: "The warrant did not cover this action type.",
    r_action_class_not_allowed_by_warrant: "The warrant did not allow this action class.",
    r_unknown_action_type: "Unknown action type: denied by default.",
    r_unknown_action_class: "Malformed action class: denied by default.",
    r_outside_mvp_action_type_default_deny: "Action outside the configured domain: denied by default.",
    r_write_without_pep_default_deny: "Mutation attempted without passing the enforcement point (PEP).",
    r_synthetic_evidence_not_allowed_in_prod: "Synthetic/demo evidence cannot authorize real actions.",
    r_cap_splitting_detected: "Budget splitting detected to evade caps.",
    r_a2_l1_requires_human_approval: "This action requires your explicit approval.",
    r_a5_requires_independent_human_approval: "Critical action: independent human review required.",
    r_degrade_a3_to_recommendation: "Degraded to a recommendation: nothing executed automatically.",
    r_tier_sufficient: "Evidence met the required level.",
    r_scope_contained: "Within the authorized scope.",
    r_caps_respected: "Within the authorized caps.",
    nav_settings: "Settings",
    set_title: "Settings",
    set_modes: "Enforcement mode per domain",
    set_modes_help: "Observe: record without blocking. Warn: execute but flag. Deny: enforce for real. Every change is signed into the ledger.",
    set_backup: "Key backup",
    set_backup_help: "Create an encrypted copy of your signing keys protected by a password (minimum 12 characters). Store it off this machine.",
    set_backup_ph: "Backup password",
    set_backup_btn: "Create encrypted backup",
    set_backup_done: "Backup created at {p}",
    set_backup_unavailable: "Available only in desktop mode with the secure keystore.",
    mode_observe: "Observe", mode_warn: "Warn", mode_deny: "Deny",
    mode_change_reason: "Reason for the change (recorded in the ledger):",
    mode_changed: "Mode changed to {m} (version {v}).",
    mode_version: "version {v}",
    revoke_btn: "Revoke",
    revoke_reason: "Reason for the revocation (recorded in the ledger):",
    revoke_done: "Warrant revoked.",
    vr_title: "Value report",
    vr_help: "Save a verifiable weekly summary of what the system intercepted.",
    vr_btn: "Save weekly report",
    vr_done: "Report saved at {p}",
    wz_welcome: "Welcome",
    wz_lang: "Choose your language:",
    wz_mode_title: "How do you want to start?",
    wz_mode_help: "Recommended: start observing. You will see everything your automations attempt without blocking anything; once you trust the rules, switch to deny.",
    wz_observe: "Observe", wz_observe_d: "Record without blocking (recommended)",
    wz_warn: "Warn", wz_warn_d: "Execute, but flag what would have been blocked",
    wz_deny: "Deny", wz_deny_d: "Enforce from day one",
    wz_done_title: "Done",
    wz_summary: "You will start in {m} mode. Change it anytime in Settings.",
    wz_data_dir: "Your data lives at: {d}",
    wz_backup_hint: "Tip: create the encrypted key backup in Settings.",
    wz_finish: "Enter the panel"
  }
};

let lang = localStorage.getItem("nova_panel_lang") || "es";

function t(key, vars) {
  let text = (I18N[lang] && I18N[lang][key]) || I18N.es[key] || key;
  if (vars) for (const [k, v] of Object.entries(vars)) text = text.replace(`{${k}}`, v);
  return text;
}

function applyI18n() {
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    el.textContent = t(el.getAttribute("data-i18n"));
  });
  document.querySelectorAll("[data-i18n-ph]").forEach((el) => {
    el.placeholder = t(el.getAttribute("data-i18n-ph"));
  });
  document.getElementById("lang-toggle").textContent = lang === "es" ? "EN" : "ES";
  document.documentElement.lang = lang;
}

async function api(path, options) {
  const response = await fetch(path, Object.assign({ credentials: "same-origin" }, options || {}));
  if (response.status === 401 || response.status === 403) throw new Error("unauthorized");
  if (!response.ok) throw new Error(`http_${response.status}`);
  return response.json();
}

function showLogin() {
  document.getElementById("app").classList.add("hidden");
  document.getElementById("login").classList.remove("hidden");
  applyI18n();
}

function showApp() {
  document.getElementById("login").classList.add("hidden");
  document.getElementById("app").classList.remove("hidden");
  applyI18n();
}

/* ---- bootstrap: exchange #t=token for a session cookie ---- */
async function bootstrap() {
  const match = location.hash.match(/[#&]t=([A-Za-z0-9_-]+)/);
  if (match) {
    history.replaceState(null, "", location.pathname + "#/home");
    try {
      await api("/panel/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: match[1] })
      });
    } catch (err) { /* fall through to the session probe below */ }
  }
  try {
    await loadSummary();
    showApp();
    route();
    maybeShowWizard();
  } catch (err) {
    showLogin();
  }
}

/* ---- onboarding wizard (40B) ---- */
const wizardState = { mode: "observe", dataDir: "" };

async function maybeShowWizard() {
  try {
    const status = await api("/panel/api/onboarding");
    if (status.completed) return;
    wizardState.dataDir = status.data_dir || "";
    document.getElementById("wizard").classList.remove("hidden");
  } catch (err) { /* read-only failure: keep panel usable */ }
}

function wizardStep(step) {
  ["wizard-step-1", "wizard-step-2", "wizard-step-3"].forEach((id, index) => {
    document.getElementById(id).classList.toggle("hidden", index !== step - 1);
  });
}

async function wizardChooseMode(mode) {
  wizardState.mode = mode;
  try {
    await api("/panel/api/onboarding", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ language: lang, mode })
    });
    document.getElementById("wizard-summary").textContent =
      t("wz_summary", { m: t("mode_" + mode) });
    document.getElementById("wizard-data-dir").textContent =
      t("wz_data_dir", { d: wizardState.dataDir });
    wizardStep(3);
  } catch (err) {
    document.getElementById("wizard").classList.add("hidden");
  }
}

/* ---- views ---- */
function fmtValue(value) {
  if (value === null || value === undefined) return "—";
  return new Intl.NumberFormat(lang === "es" ? "es-ES" : "en-US").format(value);
}

async function loadSummary() {
  const data = await api("/panel/api/summary?window_days=7");
  document.getElementById("home-window").textContent = t("home_window", { d: data.window_days });
  const d = data.decisions;
  const cards = [
    ["allow", d.ALLOW, "card_allow"],
    ["deny", d.DENY, "card_deny"],
    ["probe", d.PROBE, "card_probe"],
    ["degrade", d.DEGRADE, "card_degrade"],
    ["human", d.HUMAN_APPROVAL, "card_human"],
    ["", data.would_deny_recorded, "card_would"]
  ];
  document.getElementById("summary-cards").innerHTML = cards
    .map(([cls, num, label]) =>
      `<div class="card ${cls}"><div class="num">${num}</div><div class="label">${t(label)}</div></div>`)
    .join("");
  const intercepted = d.DENY + d.PROBE;
  document.getElementById("protection-line").textContent =
    t("protection_line", { n: intercepted, v: fmtValue(data.blocked_or_probed_value) });
  const flags = data.risk_flags || [];
  document.getElementById("risk-flags").innerHTML = flags.length
    ? flags.map((f) => `<li>⚠ ${f}</li>`).join("")
    : `<li class="ok">✓ ${t("no_risks")}</li>`;
}

function humanReasons(reasons) {
  const known = reasons.map((r) => I18N[lang]["r_" + r] ? `<p class="reason-human">• ${t("r_" + r)}</p>` : "").join("");
  const codes = reasons.map((r) => `<code>${r}</code>`).join("");
  return `${known}<div>${codes}</div>`;
}

async function loadDecisions() {
  const filter = document.getElementById("decision-filter").value;
  const query = filter ? `&decision=${filter}` : "";
  const data = await api(`/panel/api/decisions?limit=100${query}`);
  document.getElementById("decisions-count").textContent = t("dec_count", { n: data.total });
  const list = document.getElementById("decisions-list");
  if (!data.items.length) { list.innerHTML = `<div class="empty">${t("empty")}</div>`; return; }
  list.innerHTML = data.items.map((item) => `
    <div class="row" tabindex="0">
      <div class="row-head">
        <time>${new Date(item.occurred_at).toLocaleString(lang === "es" ? "es-ES" : "en-US")}</time>
        <span class="atype">${item.action_type || "?"}</span>
        <span class="muted">${item.action_class || ""}</span>
        <span class="badge ${item.decision}">${item.decision}</span>
      </div>
      <div class="reasons"><p class="muted">${t("reason_intro")}</p>${humanReasons(item.reasons)}</div>
    </div>`).join("");
  list.querySelectorAll(".row").forEach((row) => {
    row.addEventListener("click", () => row.classList.toggle("open"));
  });
}

async function loadWarrants() {
  const data = await api("/panel/api/warrants");
  const expiring = document.getElementById("warrants-expiring");
  expiring.innerHTML = data.expiring_soon.length
    ? data.expiring_soon.map((w) => `
        <div class="row"><div class="row-head">
          <span class="atype">${w.warrant_id}</span>
          <span class="muted">${w.tier || ""}</span>
          <time>${w.valid_until ? new Date(w.valid_until).toLocaleDateString() : ""}</time>
          <button class="danger" type="button" data-revoke="${w.warrant_id}">${t("revoke_btn")}</button>
        </div></div>`).join("")
    : `<div class="empty">${t("empty")}</div>`;
  expiring.querySelectorAll("[data-revoke]").forEach((btn) => {
    btn.addEventListener("click", async (event) => {
      event.stopPropagation();
      const reason = prompt(t("revoke_reason"));
      if (!reason || reason.length < 8) return;
      await api(`/panel/api/warrants/${btn.getAttribute("data-revoke")}/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason })
      });
      alert(t("revoke_done"));
      loadWarrants();
    });
  });
  const denied = document.getElementById("top-denied");
  denied.innerHTML = data.top_denied_actions.length
    ? data.top_denied_actions.map((a) => `
        <div class="row"><div class="row-head">
          <span class="atype">${a.action_type || a.action_id || "?"}</span>
          <span class="badge DENY">${a.deny_count ?? a.count ?? ""}</span>
        </div></div>`).join("")
    : `<div class="empty">${t("empty")}</div>`;
}

async function exportAudit() {
  const btn = document.getElementById("export-btn");
  btn.disabled = true;
  try {
    const data = await api("/panel/api/audit-export", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    const block = document.getElementById("export-result");
    block.classList.remove("hidden");
    block.innerHTML = `<h2>✓ ${t("aud_done")}</h2>
      <dl class="kv">
        <dt>${t("aud_path")}</dt><dd>${data.export_path}</dd>
        <dt>${t("aud_hash")}</dt><dd>${data.audit_chain_head || ""}</dd>
        <dt>${t("aud_events")}</dt><dd>${data.event_count}</dd>
      </dl>`;
  } finally {
    btn.disabled = false;
  }
}

/* ---- settings (40B) ---- */
async function loadSettings() {
  const data = await api("/panel/api/modes");
  const list = document.getElementById("modes-list");
  list.innerHTML = data.domains.length
    ? data.domains.map((config) => `
        <div class="row">
          <div class="row-head">
            <span class="atype">${config.domain}</span>
            <span class="badge mode">${t("mode_" + config.mode)}</span>
            <span class="muted">${t("mode_version", { v: config.version })}</span>
          </div>
          <div class="mode-row-controls">
            ${["observe", "warn", "deny"].map((mode) => `
              <button class="ghost" type="button" data-domain="${config.domain}" data-mode="${mode}"
                ${mode === config.mode ? "disabled" : ""}>${t("mode_" + mode)}</button>`).join("")}
          </div>
        </div>`).join("")
    : `<div class="empty">${t("empty")}</div>`;
  list.querySelectorAll("[data-domain]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const reason = prompt(t("mode_change_reason"));
      if (!reason || reason.length < 8) return;
      const body = await api(`/panel/api/modes/${btn.getAttribute("data-domain")}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: btn.getAttribute("data-mode"), reason })
      });
      alert(t("mode_changed", { m: t("mode_" + body.mode), v: body.version }));
      loadSettings();
    });
  });
}

async function createBackup() {
  const password = document.getElementById("backup-password").value;
  const result = document.getElementById("backup-result");
  try {
    const data = await api("/panel/api/keystore/backup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password })
    });
    result.textContent = t("set_backup_done", { p: data.backup_path });
    document.getElementById("backup-password").value = "";
  } catch (err) {
    result.textContent = t("set_backup_unavailable");
  }
}

async function saveValueReport() {
  const data = await api("/panel/api/value-report", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: "{}"
  });
  document.getElementById("value-report-result").textContent =
    t("vr_done", { p: data.report_path });
}

/* ---- router ---- */
const VIEWS = { home: loadSummary, decisions: loadDecisions, warrants: loadWarrants, audit: null, settings: loadSettings };

function route() {
  const name = (location.hash.replace("#/", "") || "home").split("?")[0];
  const view = VIEWS.hasOwnProperty(name) ? name : "home";
  document.querySelectorAll(".view").forEach((el) => el.classList.add("hidden"));
  document.getElementById(`view-${view}`).classList.remove("hidden");
  document.querySelectorAll(".sidebar nav a").forEach((a) => {
    a.classList.toggle("active", a.getAttribute("data-route") === view);
  });
  const loader = VIEWS[view];
  if (loader) loader().catch(() => showLogin());
}

window.addEventListener("hashchange", route);
document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("lang-toggle").addEventListener("click", () => {
    lang = lang === "es" ? "en" : "es";
    localStorage.setItem("nova_panel_lang", lang);
    applyI18n();
    route();
  });
  document.getElementById("decision-filter").addEventListener("change", loadDecisions);
  document.getElementById("export-btn").addEventListener("click", exportAudit);
  document.getElementById("backup-btn").addEventListener("click", createBackup);
  document.getElementById("value-report-btn").addEventListener("click", saveValueReport);
  document.querySelectorAll("[data-wizard-lang]").forEach((btn) => {
    btn.addEventListener("click", () => {
      lang = btn.getAttribute("data-wizard-lang");
      localStorage.setItem("nova_panel_lang", lang);
      applyI18n();
      wizardStep(2);
    });
  });
  document.querySelectorAll("[data-wizard-mode]").forEach((btn) => {
    btn.addEventListener("click", () => wizardChooseMode(btn.getAttribute("data-wizard-mode")));
  });
  document.getElementById("wizard-finish").addEventListener("click", () => {
    document.getElementById("wizard").classList.add("hidden");
    route();
  });
  bootstrap();
});
