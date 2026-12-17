/* SYNTRAF webui : utilitaires partagés par toutes les pages (API, notifications, confirmation, diff, état en direct). */
(function (window, document) {
    "use strict";

    // Édition intégrée (?embed=1, ouverte par une autre page comme la carte en direct) : la page n'affiche que sa
    // fenêtre d'édition, sur fond transparent ; elle prévient la page parente quand cette fenêtre se referme.
    const params = new URLSearchParams(window.location.search);
    const embedded = params.get("embed") === "1" && window.parent !== window;
    if (embedded) document.documentElement.classList.add("st-embed");
    const toParent = msg => window.parent.postMessage(msg, window.location.origin);

    // Icônes des tableaux : bootstrap-table attend Bootstrap Icons (bi-*), non chargé ; Font Awesome 5 l'est.
    if (window.jQuery && window.jQuery.fn.bootstrapTable) {
        window.jQuery.extend(window.jQuery.fn.bootstrapTable.defaults, {
            iconsPrefix: "fa",
            icons: {
                paginationSwitchDown: "fa-caret-square-down", paginationSwitchUp: "fa-caret-square-up",
                refresh: "fa-sync", toggleOff: "fa-toggle-off", toggleOn: "fa-toggle-on", columns: "fa-th-list",
                detailOpen: "fa-plus", detailClose: "fa-minus", fullscreen: "fa-arrows-alt", search: "fa-search",
                clearSearch: "fa-times", export: "fa-download",
            },
        });
    }

    function esc(value) {
        return String(value === undefined || value === null ? "" : value)
            .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
    }

    // Colonnes de tableau (bootstrap-table) : une colonne sans formateur insère sa valeur en HTML brut ; elle est
    // échappée par défaut (une valeur venue d'un fichier édité à la main ou d'un client ne devient jamais du code)
    function escapedColumns(columns) {
        return columns.map(c => (c.formatter || c.checkbox) ? c : Object.assign({}, c, {formatter: v => esc(v)}));
    }

    // Appel de l'API REST. Renvoie {ok, status, data, error} ; error = {message, fields} en cas d'échec.
    async function api(method, url, body) {
        // X-Requested-With : exigé pour toute écriture avec une session (un autre site ne peut pas l'ajouter)
        const opts = {method: method, headers: {"Accept": "application/json", "X-Requested-With": "syntraf"}};
        if (body !== undefined) {
            opts.headers["Content-Type"] = "application/json";
            opts.body = JSON.stringify(body);
        }
        let response;
        try {
            response = await fetch(url, opts);
        } catch (e) {
            return {ok: false, status: 0, data: null, error: {message: "Server unreachable: " + e.message, fields: {}}};
        }
        if (response.status === 401) {  // session expirée : retour à la connexion
            // intégrée : la page parente reprend la main et se reconnecte elle-même (pas de connexion dans le cadre)
            if (embedded) toParent({type: "st-embed-closed", error: "Your session has expired: sign in again.", relogin: true});
            else location.href = "/login?next=" + encodeURIComponent(location.pathname + location.search);
            return {ok: false, status: 401, data: null, error: {message: "Authentication required", fields: {}}};
        }
        const type = response.headers.get("Content-Type") || "";
        const data = type.includes("application/json") ? await response.json() : await response.text();
        if (response.ok) return {ok: true, status: response.status, data: data, error: null};
        const error = (data && data.error) ? data.error : {message: `HTTP ${response.status}`, fields: {}};
        return {ok: false, status: response.status, data: data, error: error};
    }

    function container() {
        let c = document.getElementById("st-toasts");
        if (!c) {
            c = document.createElement("div");
            c.id = "st-toasts";
            c.className = "toast-container position-fixed end-0 p-3 st-toasts";
            document.body.appendChild(c);
        }
        return c;
    }

    // Notification non bloquante. kind : success, danger, warning, info ; action : {label, onClick} facultative.
    function toast(message, kind, action) {
        kind = kind || "success";
        // intégrée : le succès s'affiche sur la page parente, qui reste quand la fenêtre d'édition se referme
        if (embedded && kind === "success" && !action) { toParent({type: "st-embed-toast", message, kind}); return; }
        const el = document.createElement("div");
        el.className = `toast align-items-center text-bg-${kind} border-0`;
        el.setAttribute("role", kind === "danger" ? "alert" : "status");
        el.innerHTML = `<div class="d-flex"><div class="toast-body">${esc(message)}` +
            (action ? `<div class="mt-2"><button type="button" class="btn btn-sm btn-dark st-toast-action">${esc(action.label)}</button></div>` : "") +
            `</div><button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast" aria-label="Close"></button></div>`;
        if (action) el.querySelector(".st-toast-action").addEventListener("click", action.onClick);
        container().appendChild(el);
        const t = new bootstrap.Toast(el, {delay: kind === "danger" ? 10000 : (action ? 15000 : 4000)});
        el.addEventListener("hidden.bs.toast", () => el.remove());
        t.show();
    }

    // Fermeture d'une fenêtre Bootstrap : ignorée par Bootstrap pendant son animation d'ouverture, elle est alors
    // reportée à la fin de l'ouverture.
    // Phase de capture : l'état est à jour avant les écouteurs posés sur la fenêtre elle-même (dont hideModal).
    // "opening" (et non "0") : la garde des boutons de fermeture ci-dessous ne doit agir que pendant l'ouverture. Bootstrap
    // ferme d'abord la fenêtre (ses écouteurs délégués sont aussi en capture, enregistrés avant) : B152
    document.addEventListener("show.bs.modal", e => { e.target.dataset.stShown = "opening"; }, true);
    document.addEventListener("shown.bs.modal", e => { e.target.dataset.stShown = "1"; }, true);
    document.addEventListener("hide.bs.modal", e => { e.target.dataset.stShown = "0"; }, true);

    // Fenêtre ouverte par-dessus une autre (ex. choix des membres depuis la fenêtre d'un mesh group) : Bootstrap 5.3
    // ne gère pas l'empilement. La nouvelle passe au-dessus de la fenêtre ouverte et de son fond ; à sa fermeture, celle
    // du dessous retrouve la classe du corps de page et son piège du focus (coupé par celui de la fenêtre du dessus).
    document.addEventListener("show.bs.modal", e => {
        const below = document.querySelectorAll(".modal.show").length;
        e.target.style.zIndex = below ? 1055 + 20 * below : "";
        if (below) setTimeout(() => {
            const backdrops = document.querySelectorAll(".modal-backdrop");
            backdrops[backdrops.length - 1].style.zIndex = 1050 + 20 * below;
        });
    });
    document.addEventListener("hidden.bs.modal", () => {
        const open = document.querySelectorAll(".modal.show");
        if (!open.length) return;
        document.body.classList.add("modal-open");
        const trap = (bootstrap.Modal.getInstance(open[open.length - 1]) || {})._focustrap;   // Bootstrap 5.3.8 fourni
        if (trap) { trap.deactivate(); trap.activate(); }
    }, true);   // capture : avant les écouteurs de la fenêtre, qui rendent le focus à son bouton d'ouverture

    function hideModal(el) {
        const modal = bootstrap.Modal.getOrCreateInstance(el);
        if (el.dataset.stShown === "1") modal.hide();
        else if (el.dataset.stShown === "opening") el.addEventListener("shown.bs.modal", () => modal.hide(), {once: true});
    }

    // Boutons de fermeture natifs (data-bs-dismiss) cliqués pendant l'ouverture : fermeture différée, elle aussi.
    document.addEventListener("click", e => {
        const button = e.target.closest('[data-bs-dismiss="modal"]');
        const modalEl = button && button.closest(".modal");
        if (modalEl && modalEl.dataset.stShown === "opening") {
            e.preventDefault();
            e.stopImmediatePropagation();
            hideModal(modalEl);
        }
    }, true);

    // Fenêtre de confirmation. body : texte, ou nœud DOM. Renvoie une promesse booléenne.
    function confirm(opts) {
        return new Promise(resolve => {
            const modalEl = document.getElementById("st-confirm");
            document.getElementById("st-confirm-title").textContent = opts.title || "Confirm";
            const bodyEl = document.getElementById("st-confirm-body");
            bodyEl.innerHTML = "";
            if (opts.body instanceof Node) bodyEl.appendChild(opts.body);
            else bodyEl.textContent = opts.body || "";
            const ok = document.getElementById("st-confirm-ok");
            ok.textContent = opts.confirmText || "Confirm";
            ok.className = "btn " + (opts.danger ? "btn-danger" : "btn-primary");
            ok.disabled = !!opts.confirmDisabled;
            document.getElementById("st-confirm-cancel").hidden = !!opts.hideCancel;
            gate(bodyEl, ok);
            if (opts.confirmDisabled) ok.disabled = true;
            const modal = bootstrap.Modal.getOrCreateInstance(modalEl);
            let answered = false;
            const onOk = () => { answered = true; hideModal(modalEl); };
            ok.addEventListener("click", onOk, {once: true});
            modalEl.addEventListener("hidden.bs.modal", () => {
                ok.removeEventListener("click", onOk);
                resolve(answered);
            }, {once: true});
            modal.show();
        });
    }

    // Diff unifié coloré, dans un <pre>.
    function diffNode(diff) {
        if (!diff) {  // hors du <pre> : le traducteur ne touche pas aux blocs de code
            const p = document.createElement("p");
            p.className = "small text-white-50 mb-0";
            p.textContent = "No change to the configuration file.";
            return p;
        }
        const pre = document.createElement("pre");
        pre.className = "st-diff";
        pre.innerHTML = diff.split("\n").map(line => {
            const cls = line.startsWith("@@") ? "hunk"
                : (line.startsWith("+") && !line.startsWith("+++")) ? "add"
                : (line.startsWith("-") && !line.startsWith("---")) ? "del" : "";
            return cls ? `<span class="${cls}">${esc(line)}</span>` : esc(line);
        }).join("\n");
        return pre;
    }

    // Aperçu d'un changement : diff du fichier et clients qui se reconnecteront.
    function previewNode(preview, intro) {
        const wrap = document.createElement("div");
        if (intro) {
            const p = document.createElement("p");
            p.textContent = intro;
            wrap.appendChild(p);
        }
        const clients = preview.affected_clients || [];
        const p = document.createElement("p");
        p.innerHTML = clients.length
            ? `<i class="fas fa-sync-alt me-1"></i>Clients whose measurements will restart: <strong>${clients.map(esc).join(", ")}</strong>`
            : `<i class="fas fa-check me-1"></i>No client measurement is affected.`;
        wrap.appendChild(p);
        const restart = preview.restart_required || [];
        if (restart.length) {
            const w = document.createElement("div");
            w.className = "alert alert-warning py-2";
            w.textContent = `Written to disk, but only applied after a server restart: ${restart.join(", ")}.`;
            wrap.appendChild(w);
        }
        if (preview.impact) wrap.appendChild(impactNode(preview.impact, preview.uid));
        wrap.appendChild(diffNode(preview.diff));
        return wrap;
    }

    // Débit en Kbps → texte avec l'unité qui convient : 1.7 Kbps, 250 Kbps, 1.7 Mbps, 2.5 Gbps.
    function rateText(kbps) {
        const k = Number(kbps) || 0;
        const [value, unit] = k >= 999.5e3 ? [k / 1e6, "Gbps"] : k >= 999.5 ? [k / 1e3, "Mbps"] : [k, "Kbps"];
        return `${value >= 100 ? Math.round(value) : +value.toFixed(1)} ${unit}`;
    }

    // Impact d'un changement sur la capacité ; au-delà du seuil d'alerte, confirmation par saisie du nom.
    // Pas de gabarit imbriqué : l'extracteur des textes à traduire (i18n_extract.py) ne les lit pas.
    function impactNode(impact, name) {
        const box = document.createElement("div");
        const b = impact.busiest;
        const arrow = (x, y) => x === y ? esc(y) : `${esc(x)} → <strong>${esc(y)}</strong>`;
        const added = impact.added_flows ? ` (${impact.added_flows > 0 ? "+" : ""}${impact.added_flows})` : "";
        const busiest = !b ? "" : `<tr><th scope="row">Busiest client, all mesh groups</th>
            <td>${esc(b.uid)} runs ${b.processes} iperf3 processes and sends ${rateText(b.kbps_out)}
                <span class="text-white-50">· limit ${impact.limits.MAX_FLOWS_PER_CLIENT} flows per direction</span></td></tr>`;
        box.innerHTML = `<table class="table table-sm small mb-2"><tbody>
            <tr><th scope="row">Measurement flows</th><td>${arrow(impact.flows_before, impact.flows_after)}${added}
                <span class="text-white-50">· limit ${impact.limits.MAX_TOTAL_FLOWS}</span></td></tr>
            ${busiest}
            <tr><th scope="row">Points written per second</th><td>${arrow(impact.points_per_s_before, impact.points_per_s_after)}</td></tr>
            </tbody></table>`;
        if (impact.alert) {
            const word = name || "CONFIRM";
            const alert = document.createElement("div");
            alert.className = "alert alert-danger py-2";
            alert.innerHTML = `<strong><i class="fas fa-exclamation-triangle me-1"></i>Large change:</strong> ${esc(impact.alert_reason)}.
                <label class="form-label small mt-2 mb-1 d-block" for="st-confirm-word">Type <code>${esc(word)}</code> to confirm</label>
                <input class="form-control form-control-sm" id="st-confirm-word" data-confirm-word="${esc(word)}" autocomplete="off">`;
            box.appendChild(alert);
        }
        return box;
    }

    // Bouton d'application bloqué tant que le mot de confirmation n'est pas saisi (s'il y en a un dans container).
    function gate(container, button) {
        const input = container.querySelector("[data-confirm-word]");
        if (!input) { button.disabled = false; return; }
        const sync = () => { button.disabled = input.value.trim() !== input.dataset.confirmWord; };
        input.addEventListener("input", sync);
        sync();
    }

    // URL d'application : ?confirm=1 quand l'aperçu demandait une confirmation (déjà saisie)
    function applyUrl(url, preview) {
        return preview && preview.impact && preview.impact.alert ? url + (url.includes("?") ? "&" : "?") + "confirm=1" : url;
    }

    // Erreurs par champ : marque les champs (data-field="NOM") invalides avec leur message.
    function showFieldErrors(form, fields) {
        form.querySelectorAll(".is-invalid").forEach(el => el.classList.remove("is-invalid"));
        // messages de l'envoi précédent : certains restent visibles hors .is-invalid (d-block)
        form.querySelectorAll("[data-feedback]").forEach(el => { el.textContent = ""; });
        Object.entries(fields || {}).forEach(([name, message]) => {
            const input = form.querySelector(`[data-field="${name}"]`);
            if (!input) return;
            input.classList.add("is-invalid");
            const fb = form.querySelector(`[data-feedback="${name}"]`);
            if (fb) fb.textContent = message;
        });
        // Un champ refusé dans une section repliée (<details>) : la section s'ouvre, sinon l'erreur reste invisible
        form.querySelectorAll(".is-invalid").forEach(input => {
            for (let d = input.closest("details"); d; d = d.parentElement.closest("details")) d.open = true;
        });
        const first = form.querySelector(".is-invalid");
        if (first) first.focus();
    }

    function setBusy(button, busy) {
        if (!button) return;
        if (busy) {
            button.dataset.label = button.innerHTML;
            button.disabled = true;
            button.innerHTML = `<span class="spinner-border spinner-border-sm me-1" role="status" aria-hidden="true"></span>${esc(button.textContent.trim())}`;
        } else {
            button.disabled = false;
            if (button.dataset.label) button.innerHTML = button.dataset.label;
        }
    }

    // État en direct (Server-Sent Events) : un seul flux par page, partagé par les abonnés.
    const listeners = [];
    let source = null;

    function live(callback) {
        listeners.push(callback);
        if (source || !window.EventSource) return;
        const badge = () => document.getElementById("st-live");
        const set = (cls, text) => {
            const b = badge();
            if (!b) return;
            b.classList.remove("ok", "down");
            if (cls) b.classList.add(cls);
            b.querySelector(".st-live-text").textContent = text;
        };
        source = new EventSource("/api/v1/events");
        source.addEventListener("status", e => {
            const snap = JSON.parse(e.data);
            set("ok", "live · " + time(snap.time).slice(11));
            listeners.forEach(cb => cb(snap));
        });
        source.onerror = () => set("down", "reconnecting…");
        // Fermer le flux en quittant la page : sinon chaque page visitée garde une connexion ouverte et le navigateur
        // atteint sa limite de 6 connexions par serveur.
        window.addEventListener("pagehide", () => { if (source) { source.close(); source = null; } });
    }

    // Redémarrage du serveur (par son superviseur) : confirmation, puis attente de son retour et rechargement.
    async function restartServer() {
        if (!await confirm({title: "Restart the server?", confirmText: "Restart", danger: true,
                            body: "SYNTRAF stops cleanly and starts again with the saved settings (a few seconds). Clients reconnect by themselves and keep their measurements meanwhile."})) return;
        const r = await api("POST", "/api/v1/server/restart");
        if (!r.ok) { toast(r.error.message, "danger"); return; }
        const overlay = document.createElement("div");
        overlay.className = "st-overlay";
        overlay.setAttribute("role", "status");
        overlay.innerHTML = '<div><span class="spinner-border me-2" aria-hidden="true"></span><span class="st-overlay-text">Restarting the server…</span></div>';
        document.body.appendChild(overlay);
        const start = Date.now();
        let wentDown = false;
        const poll = async () => {
            let up = false;
            try { up = (await fetch("/healthz", {cache: "no-store"})).ok; } catch (e) { up = false; }
            if (!up) wentDown = true;
            // revenu : après avoir été vu arrêté, ou au-delà de 15 s (arrêt plus rapide que le premier sondage)
            if (up && (wentDown || Date.now() - start > 15000)) { location.reload(); return; }
            if (Date.now() - start > 120000) {
                overlay.querySelector(".st-overlay-text").textContent = "The server has not come back after 2 minutes: check its service and its log.";
                return;
            }
            setTimeout(poll, 2000);
        };
        setTimeout(poll, 2000);
    }

    // Réglages enregistrés qui attendent un redémarrage : notification avec « Restart now ».
    function restartNotice(keys, prefix) {
        if (embedded) { toParent({type: "st-embed-restart", keys, prefix}); return; }
        toast(`${prefix || "Saved."} Restart the server to apply: ${keys.join(", ")}.`, "warning",
              {label: "Restart now", onClick: restartServer});
    }

    // Horodatage ISO (UTC) affiché en heure locale : AAAA-MM-JJ HH:MM:SS.
    function time(iso) {
        const d = new Date(iso);
        if (isNaN(d)) return iso || "";
        const p = n => String(n).padStart(2, "0");
        return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
    }

    // Icône Wi-Fi à côté du nom d'une sonde (résumé du serveur, lib/st_link.wifi_summary) : orange si le signal est
    // faible ; "" si la sonde ne mesure pas par le Wi-Fi ou si on ne le sait pas (déconnectée, sonde ancienne)
    function wifiIcon(wifi) {
        if (!wifi) return "";
        const names = (wifi.interfaces || []).join(", ");
        const ssid = wifi.ssid || "unknown";
        const signal = wifi.signal_dbm === null || wifi.signal_dbm === undefined ? "unknown" : `${wifi.signal_dbm} dBm`;
        const ap = wifi.bssid || "unknown";
        const tip = wifi.weak ? `Weak Wi-Fi signal on ${names}, SSID ${ssid}, signal ${signal}, access point ${ap}`
            : `Wi-Fi on ${names}, SSID ${ssid}, signal ${signal}, access point ${ap}`;
        return `&nbsp;<i class="fas fa-wifi ${wifi.weak ? "text-warning" : "text-info"}" role="img" title="${esc(tip)}" aria-label="${esc(tip)}"></i>`;
    }

    function badge(status) {
        return `<span class="badge st-status-${esc(status)}">${esc(status)}</span>`;
    }

    // Page de configuration ouverte avec ?edit=<id> : ouvre la fenêtre d'édition de cet élément, une seule fois.
    // Intégrée, la fermeture de cette fenêtre rend la main à la page parente (st-embed-closed).
    let editOpened = false;
    function openRequested(rows, idField, open, modalEl) {
        const wanted = params.get("edit");
        if (!wanted || editOpened) return;
        editOpened = true;
        const row = (rows || []).find(r => String(r[idField]) === wanted);
        if (!row) {
            if (embedded) toParent({type: "st-embed-closed", error: `“${wanted}” not found.`});
            else toast(`“${wanted}” not found.`, "warning");
            return;
        }
        if (embedded) {
            modalEl.addEventListener("shown.bs.modal", () => toParent({type: "st-embed-opened"}), {once: true});
            modalEl.addEventListener("hidden.bs.modal", () => toParent({type: "st-embed-closed"}), {once: true});
        }
        open(row);
    }

    // Page parente : ouvre par-dessus elle la fenêtre d'édition d'une page de configuration (url avec ?edit=<id>) ;
    // onClose() une fois refermée. Fenêtre jamais ouverte (session expirée, élément disparu) : abandon après 20 s.
    function editInPlace(url, onClose) {
        const open = document.querySelector("iframe.st-embed-frame");
        if (open) return open;  // une fenêtre d'édition à la fois (double clic, Modifier puis clic droit)
        const frame = document.createElement("iframe");
        frame.className = "st-embed-frame";
        frame.title = "Edit";
        frame.src = url + (url.includes("?") ? "&" : "?") + "embed=1";
        let opened = false;
        const close = error => {
            window.removeEventListener("message", onMessage);
            clearTimeout(watchdog);
            frame.remove();
            if (error) toast(error, "warning");
            if (onClose) onClose();
        };
        const watchdog = setTimeout(() => { if (!opened) close("The edit window did not open."); }, 20000);
        function onMessage(e) {
            if (e.origin !== window.location.origin || e.source !== frame.contentWindow) return;
            const d = e.data || {};
            if (d.type === "st-embed-opened") opened = true;
            else if (d.type === "st-embed-toast") toast(d.message, d.kind);
            else if (d.type === "st-embed-restart") restartNotice(d.keys || [], d.prefix);
            else if (d.type === "st-embed-closed") {
                close(d.error);
                if (d.relogin) location.href = "/login?next=" + encodeURIComponent(location.pathname + location.search);
            }
        }
        window.addEventListener("message", onMessage);
        document.body.appendChild(frame);
        frame.addEventListener("load", () => frame.focus());
        return frame;
    }

    window.st = {esc, escapedColumns, api, toast, confirm, diffNode, previewNode, showFieldErrors, setBusy, live, badge, wifiIcon, time, hideModal,
                 gate, applyUrl, restartServer, restartNotice, embedded, openRequested, editInPlace};

    // Aides ⓘ (bouton data-st-tip, texte dans title) : infobulle créée au premier survol ou focus, donc après la
    // traduction de la page (Bootstrap retire title à la création : créée plus tôt, elle resterait en anglais)
    ["mouseover", "focusin"].forEach(type => document.addEventListener(type, e => {
        const tip = e.target.closest && e.target.closest("[data-st-tip]");
        if (!tip || bootstrap.Tooltip.getInstance(tip)) return;
        bootstrap.Tooltip.getOrCreateInstance(tip, {placement: "top"}).show();
    }));

    // Indicateur « live » sur toutes les pages, même sans abonné (pas dans une fenêtre d'édition intégrée).
    document.addEventListener("DOMContentLoaded", () => { if (!embedded) live(() => {}); });

    // Accès en lecture seule : badge dans la barre, classe st-read-only sur <body> (masque les .st-admin-only) ;
    // le serveur refuse de toute façon chaque écriture (403)
    document.addEventListener("DOMContentLoaded", async () => {
        const r = await api("GET", "/api/v1/auth/me");
        if (!r.ok || !r.data || !r.data.read_only) return;
        document.body.classList.add("st-read-only");
        const b = document.getElementById("st-read-only");
        if (b) b.hidden = false;
    });
})(window, document);
