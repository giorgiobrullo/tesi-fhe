/* Read-only room demo. Credentials remain in memory and are never logged. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const fragment = new URLSearchParams(location.hash.slice(1));
  let token = fragment.get("token") || "";
  // Remove the credential before loading data or offering copyable invitations.
  history.replaceState(null, "", location.pathname);
  let timer = null;
  let currentInvite = null;
  let lastQRText = "";
  let stopped = false;
  let fetching = false;
  const validToken = /^[A-Za-z0-9_-]{32,256}$/;
  const timeFormatter = new Intl.DateTimeFormat("it-IT", {hour: "2-digit", minute: "2-digit", second: "2-digit"});

  function text(id, value) { $(id).textContent = String(value); }
  function visible(id, show) { $(id).hidden = !show; }
  function connection(message, state) {
    text("connection-text", message);
    $("connection").className = "connection " + state;
  }
  function entry(title, description) {
    visible("session-content", false);
    visible("entry-state", true);
    text("entry-title", title);
    text("entry-description", description);
  }
  function notice(message) {
    text("notice", message || "");
    visible("notice", !!message);
  }
  function dateValue(value) {
    if (typeof value === "number" && Number.isFinite(value)) return new Date(value * (value < 1e12 ? 1000 : 1));
    if (typeof value === "string") return new Date(value);
    return new Date(NaN);
  }
  function appendText(parent, className, value, tag = "span") {
    const item = document.createElement(tag);
    item.className = className;
    item.textContent = String(value);
    parent.appendChild(item);
    return item;
  }
  function shortText(value, fallback, maximum = 120) {
    return typeof value === "string" && value.trim() ? value.trim().slice(0, maximum) : fallback;
  }
  function memberState(member, version, hasGallery) {
    if (!member.approved) return ["In attesa di approvazione", false];
    if (!member.key_ready) return ["Preparazione", false];
    if (member.paused) return ["In pausa", false];
    if (member.synced_version !== version) return ["Aggiornamento galleria", false];
    if (!hasGallery) return ["In attesa della galleria", false];
    return member.ready ? ["Pronto", true] : ["Non disponibile", false];
  }
  // Device silhouettes, chosen from the device name; drawn inline because the page loads no assets.
  const deviceShapes = {
    iphone: [["rect", {x: 6.5, y: 2.5, width: 11, height: 19, rx: 3}], ["rect", {x: 10, y: 4.3, width: 4, height: 1.4, rx: 0.7, fill: "currentColor", stroke: "none"}]],
    android: [["rect", {x: 6.5, y: 2.5, width: 11, height: 19, rx: 2.4}], ["circle", {cx: 12, cy: 5, r: 0.9, fill: "currentColor", stroke: "none"}]],
    tablet: [["rect", {x: 3.5, y: 3, width: 17, height: 18, rx: 2.5}], ["circle", {cx: 12, cy: 5.2, r: 0.7, fill: "currentColor", stroke: "none"}]],
    laptop: [["rect", {x: 4.5, y: 5, width: 15, height: 10.5, rx: 1.5}], ["path", {d: "M2.5 18.5h19"}]],
    phone: [["rect", {x: 6.5, y: 2.5, width: 11, height: 19, rx: 2.4}], ["path", {d: "M10.5 18.5h3"}]],
  };
  function deviceKind(name) {
    if (/\bipad\b|\btablet\b|\bgalaxy tab\b/i.test(name)) return "tablet";
    if (/\biphone\b/i.test(name)) return "iphone";
    if (/\b(pixel|android|galaxy|samsung|oneplus|xiaomi|redmi|huawei|motorola|moto|oppo|vivo|nothing)\b/i.test(name)) return "android";
    if (/\b(mac|macbook|laptop|computer|pc)\b/i.test(name)) return "laptop";
    return "phone";
  }
  function deviceIcon(name) {
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.6");
    svg.setAttribute("stroke-linecap", "round");
    for (const [tag, attributes] of deviceShapes[deviceKind(name)]) {
      const shape = document.createElementNS(svgNS, tag);
      for (const [key, value] of Object.entries(attributes)) shape.setAttribute(key, String(value));
      svg.appendChild(shape);
    }
    return svg;
  }
  function drawMembers(members, version, hasGallery) {
    const list = document.createDocumentFragment();
    for (const member of members) {
      const row = document.createElement("li");
      const name = shortText(member.device_name, "Dispositivo");
      const avatar = appendText(row, "avatar device", "");
      avatar.appendChild(deviceIcon(name));
      avatar.setAttribute("aria-hidden", "true");
      const content = appendText(row, "row-content", "");
      appendText(content, "row-title", name);
      appendText(content, "row-detail", member.role === "host" ? "Host" : "Partecipante");
      const [status, ready] = memberState(member, version, hasGallery);
      appendText(row, "row-status" + (ready ? " ready" : ""), status);
      list.appendChild(row);
    }
    $("members").replaceChildren(list);
    visible("members-empty", members.length === 0);
    text("member-count", members.length === 1 ? "1 dispositivo" : members.length + " dispositivi");
  }
  function drawGallery(gallery) {
    const list = document.createDocumentFragment();
    for (const person of gallery) {
      const row = document.createElement("li");
      const name = shortText(person.name, "Persona registrata");
      const avatar = appendText(row, "avatar", name.slice(0, 1).toLocaleUpperCase("it"));
      avatar.setAttribute("aria-hidden", "true");
      appendText(row, "row-title", name);
      list.appendChild(row);
    }
    $("gallery").replaceChildren(list);
    visible("gallery-empty", gallery.length === 0);
  }
  function drawEvents(events) {
    const list = document.createDocumentFragment();
    for (const event of events.slice(-16).reverse()) {
      const row = document.createElement("li");
      appendText(row, "event-text", shortText(event.message, "Operazione del server", 300));
      const date = dateValue(event.time);
      let detail = Number.isNaN(date.getTime()) ? "" : timeFormatter.format(date);
      if (typeof event.duration_ms === "number" && Number.isFinite(event.duration_ms) && event.duration_ms >= 0) {
        detail += (detail ? " · " : "") + new Intl.NumberFormat("it-IT", {maximumFractionDigits: 0}).format(event.duration_ms) + " ms";
      }
      if (detail) appendText(row, "event-time", detail);
      list.appendChild(row);
    }
    $("events").replaceChildren(list);
    visible("events-empty", events.length === 0);
  }
  function qrSVG(value) {
    const matrix = window.VarcoQR.matrix(value);
    const namespace = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(namespace, "svg");
    const side = matrix.length + 8;
    svg.setAttribute("viewBox", "0 0 " + side + " " + side);
    svg.setAttribute("shape-rendering", "crispEdges");
    svg.setAttribute("aria-hidden", "true");
    const background = document.createElementNS(namespace, "rect");
    background.setAttribute("width", side);
    background.setAttribute("height", side);
    background.setAttribute("fill", "#ffffff");
    svg.appendChild(background);
    let path = "";
    matrix.forEach((row, y) => row.forEach((dark, x) => {
      if (dark) path += "M" + (x + 4) + " " + (y + 4) + "h1v1h-1z";
    }));
    const pixels = document.createElementNS(namespace, "path");
    pixels.setAttribute("d", path);
    pixels.setAttribute("fill", "#000000");
    svg.appendChild(pixels);
    return svg;
  }
  function drawInvite(invite, roomID) {
    currentInvite = null;
    if (!invite || typeof invite.invite !== "string" || !validToken.test(invite.invite) || invite.room_id !== roomID) {
      hideInvite("Crea un invito dall’app dell’host per mostrare il QR qui.");
      return;
    }
    const expiry = dateValue(invite.expires_at);
    if (Number.isNaN(expiry.getTime()) || expiry.getTime() <= Date.now()) {
      hideInvite("L’invito è scaduto. Creane uno nuovo dall’app dell’host.");
      return;
    }
    const url = new URL("/", location.origin);
    url.hash = "varco-invite=" + encodeURIComponent(invite.invite);
    currentInvite = {url: url.href, expiresAt: expiry.getTime()};
    try {
      if (lastQRText !== url.href) {
        $("invite-qr").replaceChildren(qrSVG(url.href));
        lastQRText = url.href;
      }
      visible("invite-active", true);
      visible("invite-empty", false);
      visible("invite-qr", true);
      text("invite-instructions", "Scansiona il QR dall’app Varco. L’host approverà la richiesta.");
      updateInviteExpiry();
    } catch (_) {
      // Copy remains available if a valid but excessively long origin cannot fit.
      $("invite-qr").replaceChildren();
      visible("invite-active", true);
      visible("invite-empty", false);
      visible("invite-qr", false);
      text("invite-instructions", "Il QR non è disponibile. Usa «Copia invito» per condividerlo.");
      updateInviteExpiry();
    }
  }
  function hideInvite(message) {
    currentInvite = null;
    lastQRText = "";
    $("invite-qr").replaceChildren();
    visible("invite-active", false);
    visible("invite-empty", true);
    text("invite-empty", message);
  }
  function updateInviteExpiry() {
    if (!currentInvite) return;
    const remaining = Math.ceil((currentInvite.expiresAt - Date.now()) / 1000);
    if (remaining <= 0) {
      hideInvite("L’invito è scaduto. Creane uno nuovo dall’app dell’host.");
    } else {
      const minutes = Math.floor(remaining / 60);
      const seconds = String(remaining % 60).padStart(2, "0");
      text("invite-expiry", "Scade tra " + minutes + ":" + seconds);
    }
  }
  function render(room) {
    if (!room || typeof room.room_id !== "string" || !Array.isArray(room.members) || !Array.isArray(room.gallery)) throw new Error("Invalid room data");
    visible("entry-state", false);
    visible("session-content", true);
    text("room-name", shortText(room.name, "Sessione Varco", 120));
    document.title = shortText(room.name, "Sessione", 80) + " · Varco";
    const members = room.members.filter(member => member && typeof member === "object");
    const gallery = room.gallery.filter(person => person && typeof person === "object");
    const events = Array.isArray(room.events) ? room.events.filter(event => event && typeof event === "object") : [];
    const evaluating = events.length > 0 && events[events.length - 1].kind === "evaluating";
    const ready = members.filter(member => member.ready && member.approved && member.key_ready && member.synced_version === room.gallery_version).length;
    text("ready-count", room.closed ? 0 : ready);
    text("gallery-count", gallery.length);
    text("gallery-version", Number.isSafeInteger(room.gallery_version) ? "Galleria · versione " + room.gallery_version : "");
    text("room-description", "Dispositivi e galleria della stessa sessione.");
    let nextStep;
    let state;
    if (room.closed) {
      state = "Conclusa";
      nextStep = "La sessione è stata chiusa dall’host. Per riprovare, crea una nuova sessione nell’app.";
      notice("Sessione conclusa. Questa pagina non riceverà altre operazioni.");
      stopped = true;
    } else if (evaluating) {
      state = "Verifica in corso";
      nextStep = "Il server sta elaborando la richiesta cifrata. Il risultato apparirà nell’app.";
      notice("");
    } else if (!gallery.length) {
      state = "Preparazione";
      nextStep = "L’host può registrare la prima persona dall’app. Il riconoscimento sarà disponibile quando la galleria è pronta.";
      notice("");
    } else if (!ready) {
      state = "Sincronizzazione";
      nextStep = "I dispositivi stanno completando la preparazione o aggiornando la galleria.";
      notice("");
    } else {
      state = "Pronta";
      nextStep = "Avvia una verifica dall’app. Le operazioni del server compariranno nell’attività recente.";
      notice("");
    }
    text("session-status", state);
    $("session-status").className = "pill" + (state === "Pronta" ? " ready" : "");
    text("next-step", nextStep);
    drawMembers(members, room.gallery_version, gallery.length > 0);
    drawGallery(gallery);
    drawEvents(events);
    const pending = Array.isArray(room.pending) ? room.pending.length : members.filter(member => !member.approved).length;
    visible("pending-message", pending > 0);
    text("pending-message", pending === 1 ? "Una richiesta di accesso attende l’approvazione dell’host nell’app." : pending + " richieste di accesso attendono l’approvazione dell’host nell’app.");
    if (room.closed) hideInvite("Questa sessione non accetta più partecipanti.");
    else drawInvite(room.invite, room.room_id);
    text("updated-at", "Aggiornato alle " + timeFormatter.format(new Date()));
    connection(room.closed ? "Sessione conclusa" : "Collegato", room.closed ? "" : "connected");
  }
  async function boundedJSON(response) {
    const maximum = 2 * 1024 * 1024;
    if (Number(response.headers.get("content-length")) > maximum || !response.body) throw new Error("Invalid response");
    const reader = response.body.getReader();
    const chunks = [];
    let length = 0;
    try {
      while (true) {
        const {done, value} = await reader.read();
        if (done) break;
        length += value.byteLength;
        if (length > maximum) throw new Error("Response too large");
        chunks.push(value);
      }
    } catch (error) {
      await reader.cancel();
      throw error;
    } finally {
      reader.releaseLock();
    }
    const bytes = new Uint8Array(length);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    return JSON.parse(new TextDecoder("utf-8", {fatal: true}).decode(bytes));
  }
  async function refresh() {
    clearTimeout(timer);
    if (stopped || document.hidden || fetching) return;
    fetching = true;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const response = await fetch("/session/demo", {
        headers: {"Authorization": "Bearer " + token, "Accept": "application/json"},
        method: "GET", credentials: "omit", cache: "no-store", redirect: "error",
        referrerPolicy: "no-referrer", signal: controller.signal
      });
      if (response.status === 401 || response.status === 403 || response.status === 404 || response.status === 410) {
        stopped = true;
        token = "";
        hideInvite("");
        entry("Sessione non disponibile", "Il collegamento è scaduto oppure l’accesso è stato revocato. Apri nuovamente la demo dall’app dell’host.");
        connection("Non collegato", "disconnected");
        return;
      }
      if (!response.ok) throw new Error("Server unavailable");
      render(await boundedJSON(response));
    } catch (_) {
      connection("Connessione interrotta", "disconnected");
      hideInvite("Il QR tornerà disponibile dopo la riconnessione.");
      if ($("session-content").hidden) {
        entry("Connessione non riuscita", "Verifica che il server della demo sia raggiungibile. La pagina riproverà automaticamente.");
      } else {
        notice("Collegamento interrotto. I dati mostrati risalgono all’ultimo aggiornamento; riconnessione in corso.");
      }
    } finally {
      clearTimeout(timeout);
      fetching = false;
      if (!stopped && !document.hidden) timer = setTimeout(refresh, 2500);
    }
  }
  $("copy-invite").addEventListener("click", async () => {
    if (!currentInvite || currentInvite.expiresAt <= Date.now()) return;
    try {
      await navigator.clipboard.writeText(currentInvite.url);
      text("copy-status", "Invito copiato");
      text("copy-invite", "Copiato");
      setTimeout(() => text("copy-invite", "Copia invito"), 2000);
    } catch (_) {
      text("copy-status", "Non è stato possibile copiare l’invito. Scansiona il QR dall’app.");
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) clearTimeout(timer);
    else refresh();
  });
  window.addEventListener("pagehide", () => {
    stopped = true;
    token = "";
    clearTimeout(timer);
    hideInvite("");
    entry("Apri la demo dall’app", "Apri nuovamente il collegamento dall’app per visualizzare la sessione.");
    connection("Non collegato", "");
  });
  setInterval(updateInviteExpiry, 1000);
  if (!validToken.test(token)) {
    stopped = true;
    token = "";
    connection("Non collegato", "");
    entry("Apri la demo dall’app", "Nella sessione di Varco, scegli «Apri demo» per visualizzare qui i dispositivi e l’attività del server.");
  } else {
    refresh();
  }
})();
