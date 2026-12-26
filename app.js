(() => {
  "use strict";
  // Siempre se respeta la cuota de bytes almacenados que anuncia el servidor.
  const MAX_PARTS = 20;
  const MAX_SIZE = 990_000_000;
  const ORIGINAL_LIMIT = 899_999_680;
  const K = 45_000_000;
  const partSizeFor = (size) => (size > ORIGINAL_LIMIT ? 49_500_000 : K);
  const codec = globalThis.EnlaceCompression;
  const removing = new Set();
  var B = new TextEncoder(),
    de = new TextDecoder(),
    fe = B.encode("enlace-metadata-v1"),
    V = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/,
    ue = /^[a-f0-9]{64}$/,
    Re = MAX_SIZE,
    z = () => {
      throw new Error("El enlace no es v\xE1lido.");
    };
  function pe(e) {
    return (
      e &&
      typeof e == "object" &&
      !Array.isArray(e) &&
      typeof e.group == "string" &&
      V.test(e.group) &&
      Number.isSafeInteger(e.index) &&
      Number.isSafeInteger(e.count) &&
      e.count >= 2 &&
      e.count <= MAX_PARTS &&
      e.index >= 0 &&
      e.index < e.count &&
      Number.isSafeInteger(e.totalSize) &&
      e.totalSize > 0 &&
      e.totalSize <= Re
    );
  }
  function he(e, t) {
    return (
      e &&
      typeof e == "object" &&
      !Array.isArray(e) &&
      typeof e.group == "string" &&
      V.test(e.group) &&
      Array.isArray(e.ids) &&
      e.ids.length >= 2 &&
      e.ids.length <= MAX_PARTS &&
      e.ids[0] === t &&
      e.ids.every((r) => typeof r == "string" && V.test(r)) &&
      new Set(e.ids).size === e.ids.length
    );
  }
  function D(e) {
    let t = "";
    for (let r = 0; r < e.length; r += 8192)
      t += String.fromCharCode(...e.subarray(r, r + 8192));
    return btoa(t)
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .replaceAll("=", "");
  }
  function L(e) {
    if (typeof e != "string" || !/^[A-Za-z0-9_-]+$/.test(e))
      throw new Error("El enlace no es v\xE1lido.");
    let t =
      e.replaceAll("-", "+").replaceAll("_", "/") +
      "=".repeat((4 - (e.length % 4)) % 4);
    return Uint8Array.from(atob(t), (r) => r.charCodeAt(0));
  }
  function N(e) {
    return crypto.getRandomValues(new Uint8Array(e));
  }
  function ye() {
    return [...N(32)].map((e) => e.toString(16).padStart(2, "0")).join("");
  }
  async function we(e) {
    return [
      ...new Uint8Array(await crypto.subtle.digest("SHA-256", B.encode(e))),
    ]
      .map((t) => t.toString(16).padStart(2, "0"))
      .join("");
  }
  async function ee(e) {
    return crypto.subtle.importKey("raw", e, "AES-GCM", !1, [
      "encrypt",
      "decrypt",
    ]);
  }
  async function me(e, t) {
    let r = await crypto.subtle.importKey("raw", B.encode(e), "PBKDF2", !1, [
      "deriveKey",
    ]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt: t, iterations: 6e5 },
      r,
      { name: "AES-GCM", length: 256 },
      !1,
      ["encrypt", "decrypt"],
    );
  }
  async function ge(e, t = {}) {
    if (
      t.key !== void 0 &&
      (!(t.key instanceof Uint8Array) || t.key.length !== 32)
    )
      throw new Error("La clave del archivo no es v\xE1lida.");
    if (
      t.batch !== void 0 &&
      (!pe(t.batch) || e.size < 1 || e.size > t.batch.totalSize)
    )
      throw new Error("Los datos del archivo no son v\xE1lidos.");
    let r = t.key === void 0 ? N(32) : new Uint8Array(t.key),
      i = await ee(r),
      a = N(12),
      o = N(12),
      s = await (t.packed || e).arrayBuffer(),
      c = await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: a,
          additionalData: B.encode("enlace-data-v1:" + e.size),
        },
        i,
        s,
      ),
      l = {
        name: e.name,
        size: e.size,
        type: e.type || "application/octet-stream",
        iv: D(a),
      };
    if (t.packed) l.gzipBytes = t.packed.size;
    t.batch !== void 0 &&
      (l.batch = {
        group: t.batch.group,
        index: t.batch.index,
        count: t.batch.count,
        totalSize: t.batch.totalSize,
      });
    let p = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: o, additionalData: fe },
      i,
      B.encode(JSON.stringify(l)),
    );
    return {
      key: r,
      cipher: new Uint8Array(c),
      metadata: { iv: D(o), cipher: D(new Uint8Array(p)) },
    };
  }
  async function ve({
    id: e,
    token: t,
    key: r,
    pin: i = "",
    batch: a,
    folder: o = !1,
  }) {
    ((typeof e != "string" ||
      !V.test(e) ||
      typeof t != "string" ||
      !ue.test(t) ||
      !(r instanceof Uint8Array) ||
      r.length !== 32) &&
      z(),
      a !== void 0 && !he(a, e) && z(),
      typeof o != "boolean" && z());
    let s =
      a === void 0
        ? { v: 1, id: e, token: t }
        : { v: 2, id: e, token: t, batch: { group: a.group, ids: [...a.ids] } };
    if ((o && (s.folder = !0), i)) {
      if (!/^[0-9]{6,12}$/.test(i))
        throw new Error("El PIN debe tener de 6 a 12 n\xFAmeros.");
      let c = N(16),
        l = N(12),
        p = await me(i, c),
        d = await crypto.subtle.encrypt({ name: "AES-GCM", iv: l }, p, r);
      s.pin = { salt: D(c), iv: D(l), cipher: D(new Uint8Array(d)) };
    } else s.key = D(r);
    return compactLink(s);
  }
  // Mismo formato que el QR ENLACE1. El primer byte (0–3) distingue
  // estos enlaces del JSON anterior. Todo sigue dentro del fragmento #f=.
  function compactLink(data) {
    const hexBytes = value => value.replaceAll("-", "").match(/../g).map(pair => parseInt(pair, 16));
    const flags = (data.folder ? 1 : 0) | (data.pin ? 2 : 0);
    const key = data.pin ? [data.pin.salt, data.pin.iv, data.pin.cipher] : [data.key];
    const ids = data.batch ? [data.batch.group, ...data.batch.ids] : [data.id];
    return D(Uint8Array.from([
      flags, ...hexBytes(data.token),
      ...key.flatMap(value => Array.from(L(value))), ...ids.flatMap(hexBytes),
    ]));
  }
  function unpackLink(bytes) {
    const flags = bytes[0];
    const hasPin = flags & 2;
    // Tras los secretos va un UUID o el grupo seguido de 2 a 20 UUID.
    const count = (bytes.length - 1 - 32 - (hasPin ? 76 : 32)) / 16;
    if (!Number.isInteger(count) || (count !== 1 && (count < 3 || count > MAX_PARTS + 1))) z();
    let offset = 1;
    function take(length) {
      const start = offset;
      offset += length;
      return bytes.subarray(start, offset);
    }
    const hex = length => Array.from(take(length), b => b.toString(16).padStart(2, "0")).join("");
    const uuid = () => [hex(4), hex(2), hex(2), hex(2), hex(6)].join("-");
    const data = { v: 1, token: hex(32) };
    if (flags & 1) data.folder = true;
    if (hasPin) data.pin = { salt: D(take(16)), iv: D(take(12)), cipher: D(take(48)) };
    else data.key = D(take(32));
    if (count === 1) data.id = uuid();
    else {
      data.v = 2;
      data.batch = { group: uuid(), ids: Array.from({ length: count - 1 }, uuid) };
      data.id = data.batch.ids[0];
    }
    return data;
  }
  function be(e, compactOnly = false) {
    (typeof e != "string" || e.length > 2048) && z();
    let t;
    try {
      const bytes = L(e);
      if (bytes[0] <= 3) {
        if (D(bytes) !== e) z();
        t = unpackLink(bytes);
      } else {
        if (compactOnly) z();
        t = JSON.parse(de.decode(bytes));
      }
    } catch {
      throw new Error("El enlace no es v\xE1lido.");
    }
    ((!t ||
      typeof t != "object" ||
      Array.isArray(t) ||
      (t.v !== 1 && t.v !== 2) ||
      typeof t.id != "string" ||
      !V.test(t.id) ||
      typeof t.token != "string" ||
      !ue.test(t.token)) &&
      z(),
      Object.hasOwn(t, "folder") && t.folder !== !0 && z(),
      ((t.v === 1 && Object.hasOwn(t, "batch")) ||
        (t.v === 2 && !he(t.batch, t.id))) &&
        z());
    let r = Object.hasOwn(t, "pin"),
      i = Object.hasOwn(t, "key");
    r === i && z();
    try {
      r
        ? ((!t.pin ||
            typeof t.pin != "object" ||
            Array.isArray(t.pin) ||
            !["salt", "iv", "cipher"].every(
              (a) => typeof t.pin[a] == "string" && t.pin[a].length < 100,
            )) &&
            z(),
          (L(t.pin.salt).length !== 16 ||
            L(t.pin.iv).length !== 12 ||
            L(t.pin.cipher).length !== 48) &&
            z())
        : L(t.key).length !== 32 && z();
    } catch {
      z();
    }
    return t;
  }
  async function Ee(e, t = "") {
    if (!e.pin) return L(e.key);
    try {
      let r = await me(t, L(e.pin.salt));
      return new Uint8Array(
        await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: L(e.pin.iv) },
          r,
          L(e.pin.cipher),
        ),
      );
    } catch {
      throw new Error("El PIN no es correcto.");
    }
  }
  // La URL y el código son dos formas de compartir el mismo envío.
  // El servidor recibe una referencia opaca y el fragmento cifrado, nunca el código.
  function isShareCode(value) {
    return typeof value === "string" && /^[A-Za-z0-9_-]{21}[AQgw]$/.test(value);
  }
  const SHORT_HOME = "https://is.gd/EnlacePE";
  const FILE_PREFIX = "https://salempro123a-sudo.github.io/enlace-web/#f=";
  const publicPattern = /^https:\/\/is\.gd\/[a-zA-Z0-9]{6}$/;

  async function isgdRequest(action, params) {
    let body;
    if (action === "create" && params.url.startsWith(FILE_PREFIX) &&
        isShareCode(params.url.slice(FILE_PREFIX.length))) {
      body = "format=json&url=" + encodeURIComponent(params.url);
    } else if (action === "forward" && publicPattern.test(params.shorturl)) {
      body = "format=json&shorturl=" + encodeURIComponent(params.shorturl);
    } else z();
    const response = await fetch("https://is.gd/" + action + ".php", {
      method: "POST", credentials: "omit", redirect: "error", cache: "no-store",
      referrerPolicy: "no-referrer", signal: globalThis.AbortSignal?.timeout?.(10000),
      headers: { "Content-Type": "application/x-www-form-urlencoded" }, body,
    });
    if (!response.ok) z();
    return response.json();
  }
  async function expandPublicLink(slug) {
    try {
      const { url } = await isgdRequest("forward", { shorturl: "https://is.gd/" + slug });
      if (!url.startsWith(FILE_PREFIX) || !isShareCode(url.slice(FILE_PREFIX.length))) z();
      return url.slice(FILE_PREFIX.length);
    } catch {
      throw new Error("No se pudo abrir el enlace corto. Comprueba que sea de Enlace.");
    }
  }
  async function shareAddress(original, code, publish) {
    if (!code || original !== FILE_PREFIX + code) return original;
    // El alias de la página es fijo. Solo se registra un envío si el remitente
    // eligió la opción pública de este archivo antes de enviarlo.
    if (publish) {
      try {
        const { shorturl } = await isgdRequest("create", { url: original });
        if (typeof shorturl === "string" && publicPattern.test(shorturl)) return shorturl;
      } catch {}
    }
    return SHORT_HOME + "#" + code;
  }
  const codeLookup = code => we("enlace-lookup-v1:" + code);
  async function codeKey(code, iv) {
    const secret = await crypto.subtle.importKey("raw", L(code), "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: iv, info: B.encode("enlace-box-v1") },
      secret, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
    );
  }
  async function publicRpc(name, body) {
    const response = await fetch(new URL(R).origin + "/rest/v1/rpc/" + name, {
      method: "POST", credentials: "omit", redirect: "error", cache: "no-store",
      signal: globalThis.AbortSignal?.timeout?.(8000),
      headers: {
        "Content-Type": "application/json",
        apikey: "sb_publishable_AKuElxfnbw9WoOY6vACsrA_CHunsM15",
      },
      body: JSON.stringify(body),
    });
    if (!response.ok) throw new Error("No se pudo completar la consulta.");
    return response.json();
  }
  function codeRequest(action, body) {
    return publicRpc("enlace_short_" + action, body);
  }
  async function registerCode(fragment, part) {
    const code = D(N(16));
    const iv = N(12);
    const cipher = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv }, await codeKey(code, iv), L(fragment),
    );
    const saved = await codeRequest("register", {
      p_id: part.id,
      p_proof: await we("enlace-register-v1:" + await we(part.upload_token)),
      p_lookup: await codeLookup(code),
      p_box: D(Uint8Array.from([...iv, ...new Uint8Array(cipher)])),
    });
    return saved === true ? code : "";
  }
  async function resolveCode(code) {
    let box;
    try {
      box = await codeRequest("open", { p_lookup: await codeLookup(code) });
    } catch {
      throw new Error("No se pudo consultar el código. Comprueba tu conexión y vuelve a intentarlo.");
    }
    if (!box) throw new Error("El código venció, se eliminó o no es válido.");
    try {
      if (typeof box !== "string" || box.length < 146 || box.length > 631) z();
      const bytes = L(box);
      if (D(bytes) !== box) z();
      const iv = bytes.subarray(0, 12);
      const payload = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv }, await codeKey(code, iv), bytes.subarray(12),
      );
      return be(D(new Uint8Array(payload)), true);
    } catch {
      throw new Error("No se pudo verificar el código. Pide uno nuevo.");
    }
  }
  async function xe(e, t) {
    let r = await ee(t),
      i;
    try {
      i = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: L(e.iv), additionalData: fe },
        r,
        L(e.cipher),
      );
    } catch {
      throw new Error("No se pudo verificar el archivo. Pide un enlace nuevo.");
    }
    let a;
    try {
      a = JSON.parse(de.decode(i));
    } catch {
      throw new Error("Los datos del archivo no son v\xE1lidos.");
    }
    if (
      !a ||
      typeof a != "object" ||
      Array.isArray(a) ||
      typeof a.name != "string" ||
      a.name.length > 1024 ||
      !Number.isSafeInteger(a.size) ||
      a.size < 0 ||
      a.size > 49999984 ||
      (Object.hasOwn(a, "gzipBytes") &&
        (!Number.isSafeInteger(a.gzipBytes) ||
          a.gzipBytes < 1 ||
          a.gzipBytes >= a.size)) ||
      L(a.iv).length !== 12
    )
      throw new Error("Los datos del archivo no son v\xE1lidos.");
    if (
      Object.hasOwn(a, "batch") &&
      (!pe(a.batch) || a.size < 1 || a.size > a.batch.totalSize)
    )
      throw new Error("Los datos del archivo no son v\xE1lidos.");
    return (
      (a.name =
        a.name.replace(/[/\\\x00-\x1f\x7f]/g, "_").slice(0, 255) || "archivo"),
      a
    );
  }
  async function Ae(e, t, r) {
    if (e.byteLength !== (t.gzipBytes ?? t.size) + 16)
      throw new Error("La descarga est\xE1 incompleta.");
    let i = await ee(r);
    let plain;
    try {
      plain = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: L(t.iv),
          additionalData: B.encode("enlace-data-v1:" + t.size),
        },
        i,
        e,
      );
    } catch {
      throw new Error("No se pudo verificar la integridad del archivo.");
    }
    if (!t.gzipBytes) return plain;
    if (!codec?.supported)
      throw new Error(
        "Para abrir este envío comprimido, actualiza tu navegador.",
      );
    return codec.unpack(new Blob([plain]), t.size);
  }
  async function Ce({ name: e, size: t }) {
    if (
      !("serviceWorker" in navigator) ||
      typeof ReadableStream > "u" ||
      typeof MessageChannel > "u" ||
      !crypto.getRandomValues
    )
      return null;
    let r;
    try {
      let u = new URL("./download-sw.js", location.href);
      (u.searchParams.set("v", "11730009f346f637"),
        (r = await navigator.serviceWorker.register(u.href, {
          scope: "./",
          updateViaCache: "none",
        })),
        await new Promise((f, h) => {
          let m = setTimeout(() => {
            (navigator.serviceWorker.removeEventListener("controllerchange", E),
              h(new Error("worker timeout")));
          }, 15e3);
          function E() {
            let g = navigator.serviceWorker.controller;
            g &&
              g.scriptURL === u.href &&
              (clearTimeout(m),
              navigator.serviceWorker.removeEventListener(
                "controllerchange",
                E,
              ),
              f());
          }
          (navigator.serviceWorker.addEventListener("controllerchange", E),
            E());
        }));
    } catch {
      return null;
    }
    let i = new Uint8Array(24);
    crypto.getRandomValues(i);
    let a = Array.from(i, (u) => u.toString(16).padStart(2, "0")).join(""),
      o = new MessageChannel(),
      s = new Map(),
      c = 0,
      l = !1;
    function p(u, f) {
      return new Promise((h, m) => {
        let E = setTimeout(() => {
          (s.delete(u), m(new Error("La descarga se interrumpi\xF3.")));
        }, f);
        s.set(u, {
          resolve: (g) => {
            (clearTimeout(E), h(g));
          },
          reject: (g) => {
            (clearTimeout(E), m(g));
          },
        });
      });
    }
    o.port1.onmessage = ({ data: u }) => {
      if (!u || typeof u != "object") return;
      if (u.type === "error") {
        for (let m of s.values())
          m.reject(new Error("La descarga se interrumpi\xF3."));
        s.clear();
        return;
      }
      let f = u.type === "ack" ? "ack:" + u.sequence : u.type,
        h = s.get(f);
      h && (s.delete(f), h.resolve(u));
    };
    let d = p("ready", 1e4);
    try {
      (navigator.serviceWorker.controller.postMessage(
        { type: "enlace-download", id: a, name: e, size: t },
        [o.port2],
      ),
        await d);
    } catch {
      return (d.catch(() => {}), o.port1.close(), null);
    }
    async function y(u, f) {
      if (l) throw new Error("La descarga se interrumpi\xF3.");
      let h = ++c,
        m = p("ack:" + h, 3e5);
      try {
        o.port1.postMessage(
          { type: u, sequence: h, ...(f ? { buffer: f } : {}) },
          f ? [f] : [],
        );
      } catch (E) {
        let g = s.get("ack:" + h);
        throw (
          g && (s.delete("ack:" + h), g.reject(E)),
          await m.catch(() => {}),
          E
        );
      }
      await m;
    }
    return {
      async start() {
        let u = p("started", 15e3),
          f = document.createElement("a");
        f.href = new URL("__enlace_download__/" + a, r.scope).href;
        try {
          (document.body.append(f), f.click(), f.remove(), await u);
        } catch (h) {
          f.remove();
          let m = s.get("started");
          throw (
            m && (s.delete("started"), m.reject(h)),
            await u.catch(() => {}),
            h
          );
        }
      },
      async write(u) {
        if (!(u instanceof ArrayBuffer))
          throw new Error("La descarga se interrumpi\xF3.");
        await y("chunk", u);
      },
      async close() {
        (await y("end"), (l = !0), o.port1.close());
      },
      async abort() {
        if (!l) {
          l = !0;
          try {
            o.port1.postMessage({ type: "abort" });
          } finally {
            o.port1.close();
          }
        }
      },
    };
  }
  var te = "enlace:history:v1:" + location.pathname.replace(/[^/]*$/, ""),
    Be = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    Oe = new Intl.DateTimeFormat("es", {
      day: "numeric",
      month: "short",
      hour: "2-digit",
      minute: "2-digit",
    }),
    je = (e) => {
      if (e < 1e3) return e + " B";
      let t = Math.min(3, Math.floor(Math.log(e) / Math.log(1e3)));
      return (
        (e / 1e3 ** t).toLocaleString("es", { maximumFractionDigits: 1 }) +
        " " +
        ["B", "KB", "MB", "GB"][t]
      );
    };
  function Le(e) {
    return !e ||
      typeof e != "object" ||
      typeof e.id != "string" ||
      !Be.test(e.id) ||
      typeof e.name != "string" ||
      !e.name ||
      e.name.length > 1e3 ||
      !Number.isSafeInteger(e.size) ||
      e.size < 0 ||
      e.size > MAX_SIZE ||
      typeof e.expiresAt != "string" ||
      !Number.isFinite(Date.parse(e.expiresAt))
      ? null
      : {
          id: e.id,
          name: e.name,
          size: e.size,
          expiresAt: e.expiresAt,
          stored:
            Number.isSafeInteger(e.stored) &&
            e.stored > 0 &&
            e.stored <= e.size + 16 * MAX_PARTS
              ? e.stored
              : e.size,
          parts: removalParts(e.parts),
        };
  }
  // Cada permiso sirve únicamente para revocar una parte del envío.
  // Nunca guardamos el enlace, el PIN ni la clave de descifrado aquí.
  function removalParts(parts) {
    if (
      !Array.isArray(parts) ||
      parts.length > MAX_PARTS ||
      !parts.every(
        (part) =>
          typeof part?.id === "string" &&
          Be.test(part.id) &&
          typeof part.upload_token === "string" &&
          /^[a-zA-Z0-9._~+\/=-]{16,1024}$/.test(part.upload_token),
      )
    )
      return [];
    return parts.map(({ id, upload_token, bytes }) => ({
      id,
      upload_token,
      ...(Number.isSafeInteger(bytes) && bytes >= 16 && bytes <= 50_000_000
        ? { bytes }
        : {}),
    }));
  }
  function updateRemaining(item, parts) {
    const stored = parts.every((p) => p.bytes)
      ? parts.reduce((total, p) => total + p.bytes, 0)
      : item.stored;
    return { ...item, stored, parts };
  }
  function confirmRemoval(name) {
    return window.confirm(
      "¿Eliminar «" +
        name +
        "» y liberar su espacio?\n\nEl enlace dejará de funcionar. Las copias ya descargadas se conservarán.",
    );
  }
  async function deleteFromHistory(item) {
    if (
      removing.has(item.id) ||
      !item.parts.length ||
      !confirmRemoval(item.name)
    )
      return;
    removing.add(item.id);
    n("history-error").textContent = "";
    ce.render();
    try {
      const remaining = await Fe(item.parts);
      if (remaining.length) {
        ce.save(updateRemaining(item, remaining));
        n("history-error").textContent =
          "No se pudo borrar todo el envío. Vuelve a intentarlo.";
      } else {
        ce.forget(item.id);
        ie("Envío eliminado");
      }
    } finally {
      removing.delete(item.id);
      ce.render();
      await W();
    }
  }
  function ke() {
    let e = document.getElementById("history"),
      t = document.getElementById("history-list"),
      r = document.getElementById("history-scope"),
      i = !0,
      a = [];
    function o(f) {
      if (((a = f), !i)) return !1;
      try {
        return (localStorage.setItem(te, JSON.stringify(f)), !0);
      } catch {
        return ((i = !1), !1);
      }
    }
    function s() {
      if (i)
        try {
          let h = localStorage.getItem(te),
            m = h ? JSON.parse(h) : [];
          a = Array.isArray(m) ? m.map(Le).filter(Boolean) : [];
        } catch {
          i = !1;
        }
      let f = a.filter((h) => Date.parse(h.expiresAt) > Date.now());
      return (f.length !== a.length ? o(f) : (a = f), a);
    }
    function c() {
      let f = [...s()].sort(
        (h, m) => Date.parse(h.expiresAt) - Date.parse(m.expiresAt),
      );
      (t.replaceChildren(),
        (e.hidden = f.length === 0),
        (r.textContent = i ? "Este navegador" : "Solo esta pesta\xF1a"));
      for (let h of f) {
        let m = document.createElement("li"),
          E = document.createElement("strong"),
          g = document.createElement("span");
        ((m.className = "history-item"),
          (E.className = "history-name"),
          (g.className = "history-meta"),
          (E.textContent = h.name),
          (g.textContent =
            je(h.stored) + " · Vence " + Oe.format(new Date(h.expiresAt))));
        const details = document.createElement("div");
        details.append(E, g);
        m.append(details);
        if (h.parts.length) {
          const remove = document.createElement("button");
          remove.type = "button";
          remove.className = "remove-transfer";
          remove.disabled = removing.has(h.id);
          remove.textContent = remove.disabled ? "Eliminando…" : "Eliminar";
          remove.setAttribute("aria-label", "Eliminar " + h.name);
          remove.addEventListener("click", () => deleteFromHistory(h));
          m.append(remove);
        } else {
          g.textContent += " · Sin permiso de borrado guardado";
        }
        t.append(m);
      }
    }
    function l(f) {
      let h = Le(f);
      if (!h || Date.parse(h.expiresAt) <= Date.now()) return !1;
      let m = s().filter((g) => g.id !== h.id);
      m.push(h);
      let E = o(m);
      return (c(), E);
    }
    function p(f) {
      let h = s().filter((m) => m.id !== f);
      (o(h), c());
    }
    function d(f) {
      (f.key === te || f.key === null) && c();
    }
    function y() {
      document.visibilityState === "visible" && c();
    }
    (window.addEventListener("storage", d),
      document.addEventListener("visibilitychange", y));
    let u = setInterval(c, 6e4);
    return (
      c(),
      {
        save: l,
        forget: p,
        entries: s,
        updateParts(id, parts) {
          const item = s().find((row) => row.id === id);
          if (item?.parts.length) l(updateRemaining(item, parts));
        },
        render: c,
        destroy() {
          (clearInterval(u),
            window.removeEventListener("storage", d),
            document.removeEventListener("visibilitychange", y));
        },
      }
    );
  }
  var q = "application/vnd.enlace.folder-v1",
    Se = new TextEncoder().encode("ENLFLDR1"),
    U = 12,
    ze = 2e6,
    re = 2e4,
    $ = MAX_SIZE,
    He = new TextEncoder(),
    Ke = new TextDecoder("utf-8", { fatal: !0 }),
    b = () => {
      throw new Error("La carpeta no es v\xE1lida o est\xE1 incompleta.");
    };
  function H(e) {
    return (
      typeof e == "string" &&
      e.length > 0 &&
      e.length <= 255 &&
      e !== "." &&
      e !== ".." &&
      !/[\/\\\x00-\x1f\x7f]/.test(e)
    );
  }
  function Me(e, t) {
    (!H(e) || !Array.isArray(t) || !t.length || t.length > re) && b();
    let r = new Map(),
      i = 0;
    for (let a of t) {
      (!a ||
        typeof a != "object" ||
        Array.isArray(a) ||
        typeof a.path != "string" ||
        a.path.length > 4096 ||
        !Number.isSafeInteger(a.size) ||
        a.size < 0 ||
        a.size > $) &&
        b();
      let o = a.path.split("/");
      (o.length > 64 || o.some((c) => !H(c))) && b();
      let s = "";
      for (let c = 0; c < o.length; c++) {
        s += (s ? "/" : "") + o[c];
        let l = s.normalize("NFC").toLowerCase(),
          p = c === o.length - 1 ? "file" : "dir",
          d = r.get(l);
        (d && (d.type !== p || d.path !== s || p === "file") && b(),
          r.set(l, { type: p, path: s }));
      }
      ((i += a.size), (!Number.isSafeInteger(i) || i > $) && b());
    }
    return i;
  }
  function Ne(e, t) {
    (!e.length || e.length > re) && b();
    let r = "",
      i = [];
    for (let c = 0; c < e.length; c++) {
      let l = e[c],
        p = t[c];
      (!l ||
        typeof p != "string" ||
        !Number.isSafeInteger(l.size) ||
        typeof l.slice != "function") &&
        b();
      let d = p.split("/");
      ((d.length < 2 || !H(d[0]) || (r && d[0] !== r)) && b(),
        (r = d.shift()),
        i.push({ path: d.join("/"), size: l.size }));
    }
    Me(r, i);
    let a = He.encode(JSON.stringify({ v: 1, root: r, files: i }));
    if (a.byteLength > ze)
      throw new Error("La carpeta contiene demasiados nombres.");
    let o = new Uint8Array(U);
    (o.set(Se), new DataView(o.buffer).setUint32(8, a.byteLength));
    let s = new File([o, a, ...e], r, { type: q });
    if (s.size > $) throw new Error("No hay espacio suficiente.");
    return s;
  }
  function _e(e) {
    let t = Array.from(e || []);
    return Ne(
      t,
      t.map((r) => r.webkitRelativePath),
    );
  }
  async function De(e) {
    (!e ||
      !e.isDirectory ||
      !H(e.name) ||
      typeof e.createReader != "function") &&
      b();
    let t = [],
      r = [],
      i = 0;
    async function a(o, s, c) {
      if (((++i > re || c > 64 || !H(o.name)) && b(), o.isFile)) {
        typeof o.file != "function" && b();
        let p = await new Promise((d, y) => o.file(d, y));
        (t.push(p), r.push(s));
        return;
      }
      (!o.isDirectory || typeof o.createReader != "function") && b();
      let l = o.createReader();
      for ((!l || typeof l.readEntries != "function") && b(); ; ) {
        let p = await new Promise((d, y) => l.readEntries(d, y));
        if ((Array.isArray(p) || b(), !p.length)) break;
        for (let d of p)
          ((!d || !H(d.name)) && b(), await a(d, s + "/" + d.name, c + 1));
      }
    }
    return (await a(e, e.name, 0), Ne(t, r));
  }
  function ne(e) {
    return e && e.name === "NotFoundError";
  }
  async function Ge(e, t) {
    for (let r = 0; r < 100; r++) {
      let i = new Uint8Array(4);
      crypto.getRandomValues(i);
      let a = Array.from(i, (s) => s.toString(16).padStart(2, "0")).join(""),
        o = Array.from(t).slice(0, 220).join("") + " (" + a + ")";
      try {
        await e.getDirectoryHandle(o);
        continue;
      } catch (s) {
        if (s?.name === "TypeMismatchError") continue;
        if (!ne(s)) throw s;
      }
      try {
        await e.getFileHandle(o);
        continue;
      } catch (s) {
        if (!ne(s)) throw s;
      }
      return e.getDirectoryHandle(o, { create: !0 });
    }
    throw new Error("No se pudo crear una carpeta nueva.");
  }
  function Ue({ directory: e, size: t }) {
    (!e ||
      typeof e.getDirectoryHandle != "function" ||
      !Number.isSafeInteger(t) ||
      t < U ||
      t > $) &&
      b();
    let r = new Uint8Array(U),
      i = 0,
      a = null,
      o = 0,
      s = null,
      c = null,
      l = null,
      p = 0,
      d = 0,
      y = 0,
      u = !1;
    async function f() {
      for (; s && p < s.length && !l; ) {
        let A = s[p],
          v = A.path.split("/"),
          x = v.pop(),
          w = c;
        for (let S of v) w = await w.getDirectoryHandle(S, { create: !0 });
        try {
          throw (await w.getFileHandle(x), new Error("El archivo ya existe."));
        } catch (S) {
          if (!ne(S)) throw S;
        }
        ((l = await (
          await w.getFileHandle(x, { create: !0 })
        ).createWritable()),
          (d = A.size),
          d === 0 && (await l.close(), (l = null), p++));
      }
    }
    async function h() {
      let A;
      try {
        A = JSON.parse(Ke.decode(a));
      } catch {
        b();
      }
      (!A || typeof A != "object" || Array.isArray(A) || A.v !== 1) && b();
      let v = Me(A.root, A.files);
      (U + a.byteLength + v !== t && b(),
        (s = A.files),
        (c = await Ge(e, A.root)),
        (a = null),
        await f());
    }
    async function m(A) {
      (u || !(A instanceof ArrayBuffer)) && b();
      let v = new Uint8Array(A);
      (y + v.length > t && b(), (y += v.length));
      let x = 0;
      for (; x < v.length; )
        if (i < U) {
          let w = Math.min(U - i, v.length - x);
          if ((r.set(v.subarray(x, x + w), i), (i += w), (x += w), i === U)) {
            Se.every((S, J) => r[J] === S) || b();
            let k = new DataView(r.buffer).getUint32(8);
            ((!k || k > ze || U + k > t) && b(),
              (a = new Uint8Array(k)),
              (r = null));
          }
        } else if (a) {
          let w = Math.min(a.length - o, v.length - x);
          (a.set(v.subarray(x, x + w), o),
            (o += w),
            (x += w),
            o === a.length && (await h()));
        } else {
          (await f(), (!l || d <= 0) && b());
          let w = Math.min(d, v.length - x);
          (await l.write(v.subarray(x, x + w)),
            (x += w),
            (d -= w),
            d === 0 && (await l.close(), (l = null), p++));
        }
    }
    async function E() {
      ((u || y !== t || !s) && b(),
        await f(),
        (l || p !== s.length) && b(),
        (u = !0));
    }
    async function g() {
      if (!u && ((u = !0), l)) {
        try {
          await l.abort();
        } catch {}
        l = null;
      }
    }
    return { write: m, close: E, abort: g };
  }
  var R = "https://pjaszmbselyhtvuhaegx.supabase.co/functions/v1/enlace",
    Ie = 49999984,
    Ve = ORIGINAL_LIMIT,
    n = (e) => document.getElementById(e),
    I = null,
    se = !1,
    M = !1,
    ae = !1,
    O = null,
    Y = null,
    G = null,
    C = null,
    T = null,
    receiveHash = "",
    outgoingFragment = "",
    receiveVersion = 0,
    preview = null,
    X = !1,
    _ = (e, digits = 1) => {
      let t = e || 0;
      if (t < 1e3) return t + " B";
      let r = Math.min(3, Math.floor(Math.log(t) / Math.log(1e3)));
      return (
        (t / 1e3 ** r).toLocaleString("es", { maximumFractionDigits: digits }) +
        " " +
        ["B", "KB", "MB", "GB"][r]
      );
    },
    ce = ke();
  n("compression-option").hidden = !codec?.supported;
  function F(e) {
    for (let t of ["send", "progress", "result", "receive"])
      n(t + "-view").hidden = t !== e;
  }
  function ie(e) {
    ((n("toast").textContent = e),
      (n("toast").hidden = !1),
      setTimeout(() => (n("toast").hidden = !0), 3500));
  }
  async function P(e, { method: t = "GET", body: r, headers: i = {} } = {}) {
    let a = {
      method: t,
      headers: { ...i },
      credentials: "omit",
      cache: "no-store",
    };
    r &&
      ((a.body = JSON.stringify(r)),
      (a.headers["Content-Type"] = "application/json"));
    let o;
    try {
      o = await fetch(R + e, a);
    } catch {
      throw new Error(
        "No se pudo conectar. Revisa tu conexi\xF3n e int\xE9ntalo de nuevo.",
      );
    }
    let s = {};
    try {
      s = await o.json();
    } catch {}
    if (!o.ok) {
      let c = new Error(s.message || "No se pudo completar la operaci\xF3n.");
      throw ((c.status = o.status), c);
    }
    return s;
  }
  let spaceVersion = 0;
  const usageDate = new Intl.DateTimeFormat("es", {
    day: "numeric", month: "short", year: "numeric",
    hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
  });
  const usageStates = {
    ready: "", pending: "Pendiente", uploading: "Subiendo",
    deleting: "Eliminando", expired: "Vencido",
  };
  function usageMessage(message) {
    const list = n("usage-list");
    list.replaceChildren();
    list.hidden = true;
    n("usage-privacy").hidden = true;
    n("usage-status").textContent = message;
  }
  async function usageNames() {
    // La referencia de un lote puede corresponder a cualquiera de sus partes.
    // El cruce con el historial se hace aquí, sin enviar nombres ni identificadores.
    const names = new Map();
    for (const item of ce.entries()) {
      names.set(item.id, item.name);
      for (const part of item.parts) names.set(part.id, item.name);
    }
    return new Map(await Promise.all([...names].map(async ([id, name]) =>
      [await we("enlace-usage-v1:" + id.toLowerCase()), name]
    )));
  }
  async function showUsage(used, version) {
    const list = n("usage-list");
    n("space-usage").hidden = false;
    n("usage-total").textContent = _(used, 2);
    n("usage-total").title = used.toLocaleString("es") + " bytes";
    if (used === 0) return usageMessage("No hay envíos.");
    if (list.hidden) usageMessage("Consultando envíos…");
    try {
      const rows = await publicRpc("enlace_space_usage", {});
      if (version !== spaceVersion) return;
      if (!Array.isArray(rows) || !rows.every(row =>
        typeof row?.ref === "string" && ue.test(row.ref) &&
        Number.isSafeInteger(row.size) && row.size > 0 &&
        typeof row.expires_at === "string" && Number.isFinite(Date.parse(row.expires_at)) &&
        typeof row.state === "string" && Object.hasOwn(usageStates, row.state)
      )) throw new Error();
      if (!rows.length) return usageMessage("No hay envíos para mostrar.");
      const names = await usageNames();
      if (version !== spaceVersion) return;
      rows.sort((a, b) => Date.parse(a.expires_at) - Date.parse(b.expires_at));
      let unknown = 0;
      const items = rows.map(row => {
        const item = document.createElement("li");
        const name = document.createElement("bdi");
        const size = document.createElement("span");
        const time = document.createElement("time");
        name.textContent = names.get(row.ref) || "Envío " + ++unknown;
        name.title = name.textContent;
        size.textContent = _(row.size, 2);
        size.title = row.size.toLocaleString("es") + " bytes";
        const date = new Date(row.expires_at);
        const state = usageStates[row.state];
        const past = row.state === "expired" || date.getTime() <= Date.now();
        time.dateTime = date.toISOString();
        time.textContent = (state && row.state !== "expired" ? state + " · " : "") +
          (past ? "Venció " : "Vence ") + usageDate.format(date);
        item.append(name, size, time);
        return item;
      });
      list.replaceChildren(...items);
      list.hidden = false;
      n("usage-status").textContent = "";
      n("usage-privacy").hidden = false;
    } catch {
      if (version === spaceVersion) usageMessage("No se pudo cargar el detalle de los envíos.");
    }
  }
  function le(e) {
    if (e?.ready && !n("setup-notice").hidden) {
      n("setup-notice").hidden = true;
      n("choose-file").disabled = n("choose-folder").disabled = false;
    }
    if (
      Number.isSafeInteger(e?.max_batch_file_bytes) &&
      e.max_batch_file_bytes > 0
    ) {
      Ve = Math.min(MAX_SIZE, e.max_batch_file_bytes);
      n("upload-limit").textContent = _(Ve);
    }
    if (Number.isSafeInteger(e?.retention_hours) && e.retention_hours > 0)
      n("retention").textContent = e.retention_hours + " h";
    if (
      Number.isSafeInteger(e?.available_bytes) &&
      Number.isSafeInteger(e.capacity_bytes) &&
      e.capacity_bytes > 0
    ) {
      const meter = n("capacity");
      meter.max = e.capacity_bytes;
      meter.value = Math.max(0, e.capacity_bytes - e.available_bytes);
      meter.hidden = false;
    }
    if (Number.isSafeInteger(e?.used_bytes) && e.used_bytes >= 0)
      void showUsage(e.used_bytes, spaceVersion);
    else n("space-usage").hidden = true;
    Number.isSafeInteger(e?.available_bytes) &&
    Number.isSafeInteger(e?.capacity_bytes)
      ? (n("space-available").textContent =
          _(e.available_bytes) + " libres de " + _(e.capacity_bytes))
      : (n("space-available").textContent = "\u2014");
  }
  async function W({ initial = false, required = false } = {}) {
    if (!R) return;
    const version = ++spaceVersion;
    try {
      const status = await P("/status");
      if (version === spaceVersion) le(status);
      return status;
    } catch (error) {
      if (version === spaceVersion) {
        n("space-available").textContent = "\u2014";
        n("capacity").hidden = true;
        n("space-usage").hidden = false;
        n("usage-total").textContent = "—";
        n("usage-total").title = "";
        usageMessage("No se pudo consultar el espacio. Revisa tu conexión.");
        if (initial) {
          n("setup-notice").hidden = false;
          n("setup-notice").textContent = error.message;
          n("choose-file").disabled = n("choose-folder").disabled = true;
        }
      }
      if (required) throw error;
    }
  }
  function Z(e, t = !1) {
    if (!(M || !e)) {
      n("send-error").textContent = "";
      const limit = codec?.supported && Ve >= ORIGINAL_LIMIT ? MAX_SIZE : Ve;
      if (e.size > limit) {
        Te();
        n("send-error").textContent =
          "El máximo por envío es " + _(limit) + ".";
        return;
      }
      if (e.size > Ve) n("save-space").checked = true;
      ((I = e),
        (se = t),
        (n("selected-name").textContent = e.name),
        (n("selected-size").textContent =
          _(e.size) + (e.size > Ve ? " · Requiere compresión" : "")),
        (n("selected-file").hidden = !1),
        (n("send-button").disabled = !R),
        (n("drop-zone").hidden = !0));
    }
  }
  function Te() {
    ((I = null),
      (se = !1),
      (n("file-input").value = ""),
      (n("folder-input").value = ""),
      (n("selected-file").hidden = !0),
      (n("drop-zone").hidden = !1),
      (n("send-button").disabled = !0));
  }
  function Xe(e, t, r, i, a) {
    return new Promise((o, s) => {
      let c = new XMLHttpRequest();
      (c.open("PUT", R + "/upload/" + e),
        (c.timeout = 6e5),
        c.setRequestHeader("Content-Type", "application/octet-stream"),
        c.setRequestHeader("X-Upload-Token", t),
        (c.upload.onprogress = (l) => {
          let p = Math.min(a, i + l.loaded),
            d =
              l.lengthComputable && a
                ? Math.min(99, Math.round((p / a) * 100))
                : 0;
          ((n("progress-bar").style.width = d + "%"),
            (n("progress-percent").textContent = d + "%"),
            (n("progress-size").textContent = _(p) + " de " + _(a)));
        }),
        (c.onerror = () =>
          s(new Error("La subida se interrumpi\xF3. Vuelve a intentarlo."))),
        (c.ontimeout = () =>
          s(
            new Error(
              "La subida tard\xF3 demasiado. Int\xE9ntalo con un archivo m\xE1s peque\xF1o o una conexi\xF3n m\xE1s r\xE1pida.",
            ),
          )),
        (c.onload = () => {
          let l = {};
          try {
            l = JSON.parse(c.responseText);
          } catch {}
          c.status >= 200 && c.status < 300
            ? o(l)
            : s(new Error(l.message || "No se pudo guardar el archivo."));
        }),
        c.send(new Blob([r], { type: "application/octet-stream" })));
    });
  }
  function We() {
    if (crypto.randomUUID) return crypto.randomUUID();
    let e = N(16);
    ((e[6] = (e[6] & 15) | 64), (e[8] = (e[8] & 63) | 128));
    let t = [...e].map((r) => r.toString(16).padStart(2, "0")).join("");
    return (
      t.slice(0, 8) +
      "-" +
      t.slice(8, 12) +
      "-" +
      t.slice(12, 16) +
      "-" +
      t.slice(16, 20) +
      "-" +
      t.slice(20)
    );
  }
  async function Fe(e, t = "") {
    let r = await Promise.allSettled(
      e.map(async (i) => {
        try {
          await P("/file/" + i.id, {
            method: "DELETE",
            headers: { "X-Upload-Token": i.upload_token },
          });
        } catch (a) {
          if (a.status === 404 || a.status === 410) return;
          if (a.status === 403 && t)
            try {
              await P("/file/" + i.id, { headers: { "X-Access-Token": t } });
            } catch (o) {
              if (o.status === 404) return;
            }
          throw a;
        }
      }),
    );
    return e.filter((i, a) => r[a].status === "rejected");
  }
  async function Je() {
    if (!I || M || !R) return;
    const publish = n("public-link").checked === true;
    const compress = n("save-space").checked && codec?.supported;
    const remember = n("remember-removal").checked;
    let e = se,
      t = n("pin").value,
      r =
        !e && I.type === q
          ? new File([I], I.name, {
              type: "application/octet-stream",
              lastModified: I.lastModified,
            })
          : I;
    if (t && !/^[0-9]{6,12}$/.test(t)) {
      n("send-error").textContent = "PIN: de 6 a 12 n\xFAmeros.";
      return;
    }
    n("public-link").checked = false;
    ((M = !0),
      F("progress"),
      (n("progress-title").textContent = "Preparando\u2026"),
      (n("progress-description").textContent = ""),
      (n("progress-bar").style.width = "0%"),
      (n("progress-percent").textContent = ""),
      (n("progress-size").textContent = ""));
    let i = [],
      a = null;
    try {
      const partBytes = partSizeFor(r.size);
      let o = r.size > Ie,
        s = o ? Math.ceil(r.size / partBytes) : 1,
        c = await W({ required: true });
      if (
        r.size > MAX_SIZE ||
        (r.size > Ve && (!compress || Ve < ORIGINAL_LIMIT))
      )
        throw new Error(
          "El máximo sin comprimir es " +
            _(Ve) +
            ". Activa «Ahorrar espacio» para intentar reducirlo.",
        );
      const partAt = (g) =>
        o
          ? new File(
              [
                r.slice(
                  g * partBytes,
                  Math.min(r.size, (g + 1) * partBytes),
                  r.type,
                ),
              ],
              r.name,
              { type: r.type, lastModified: r.lastModified },
            )
          : r;
      let stored = 0;
      const partSizes = new Map();
      if (!Number.isSafeInteger(c.available_bytes) || c.available_bytes < 0)
        throw new Error(
          "No se pudo comprobar el espacio disponible. Vuelve a intentarlo.",
        );
      if (r.size > Ve || r.size + 16 * s > c.available_bytes) {
        // Si el archivo original no cabe, medir antes de reservar espacio.
        // Una segunda pasada evita acumular todo el envío en la RAM del móvil.
        let needed = r.size + 16 * s;
        if (compress) {
          n("progress-title").textContent = "Calculando…";
          needed = 16 * s;
          for (let g = 0; g < s; g++) {
            const part = partAt(g);
            needed += (await codec.pack(part))?.size ?? part.size;
            n("progress-size").textContent = g + 1 + " de " + s + " partes";
          }
        }
        if (needed - 16 * s > Ve)
          throw new Error(
            "Incluso comprimido supera el máximo de " + _(Ve) + " por envío.",
          );
        if (needed > c.available_bytes)
          throw new Error(
            "Faltan " +
              _(needed - c.available_bytes) +
              ". " +
              (!compress && codec?.supported
                ? "Prueba «Ahorrar espacio» o elimina un envío."
                : "Elimina un envío o espera a que venza."),
          );
      }
      let l = ye(),
        p = await we(l),
        d = N(32),
        y = o ? We() : null,
        u = (g) =>
          (async () => {
            let v = o ? g * partBytes : 0,
              x = partAt(g),
              w = o
                ? { group: y, index: g, count: s, totalSize: r.size }
                : void 0,
              packed = compress ? await codec.pack(x) : null,
              k = await ge(x, { key: d, batch: w, packed }),
              S = await P("/init", {
                method: "POST",
                body: {
                  size: k.cipher.byteLength,
                  metadata: k.metadata,
                  access_hash: p,
                  ...(o ? { batch: !0 } : {}),
                },
              });
            stored += k.cipher.byteLength;
            partSizes.set(S.id, k.cipher.byteLength);
            return (i.push(S), { offset: v, sealed: k, upload: S });
          })().then(
            (v) => ({ value: v }),
            (v) => ({ error: v }),
          ),
        f;
      a = u(0);
      for (let g = 0; g < s; g++) {
        let A = await a;
        if (((a = null), A.error)) throw A.error;
        let { offset: v, sealed: x, upload: w } = A.value;
        (g + 1 < s && (a = u(g + 1)),
          (n("progress-title").textContent = "Subiendo\u2026"),
          (n("progress-description").textContent = ""),
          (f = await Xe(w.id, w.upload_token, x.cipher, v, r.size)));
      }
      o &&
        (f = await P("/finish-batch", { method: "POST", body: { parts: i } }));
      let h = o ? { group: y, ids: i.map((g) => g.id) } : void 0,
        m = await ve({
          id: i[0].id,
          token: l,
          key: d,
          pin: t,
          batch: h,
          ...(e ? { folder: !0 } : {}),
        }),
        E = new URL(location.href);
      n("progress-title").textContent = "Creando enlace…";
      // El fallo del registro opcional nunca invalida una subida terminada.
      const code = await registerCode(m, i[0]).catch(() => "");
      outgoingFragment = m;
      n("share-code").value = code;
      n("short-share").hidden = !code;
      n("short-share").open = false;
      E.search = "";
      if (E.pathname.endsWith("/index.html")) E.pathname = E.pathname.slice(0, -10);
      E.hash = "f=" + (code || m);
      const address = await shareAddress(E.href, code, publish);
      const shortened = publicPattern.test(address);
      n("full-share").className = shortened ? "link-box public" : "link-box";
      n("short-status").hidden = !publish;
      n("short-status").textContent = !publish ? "" : shortened
        ? "Enlace público de is.gd. El acceso vence con el envío."
        : "No se pudo confirmar el enlace de 20 caracteres. Puedes copiar el enlace de arriba.";
      ((n("share-link").value = address),
        (n("result-name").textContent = r.name),
        (n("result-size").textContent = _(r.size)),
        (n("expiration-text").textContent =
          "Vence " +
          new Intl.DateTimeFormat("es", {
            day: "numeric",
            month: "short",
            hour: "2-digit",
            minute: "2-digit",
          }).format(new Date(f.expires_at))),
        (G = i[0].id));
      const result = n("saving-result");
      result.textContent =
        "Espacio usado: " +
        _(stored) +
        (stored < r.size ? " · Ahorraste " + _(r.size - stored) : "");
      result.hidden = false;
      const receipts = i.map((part) => ({
        ...part,
        bytes: partSizes.get(part.id),
      }));
      const parts = remember ? removalParts(receipts) : [];
      try {
        const persisted = ce.save({
          id: G,
          name: r.name,
          size: r.size,
          stored,
          expiresAt: f.expires_at,
          parts,
        });
        if (remember && (!persisted || !parts.length))
          result.textContent +=
            " · No se pudo guardar el permiso de borrado en este navegador.";
      } catch {}
      ((n("pin").value = ""),
        (n("result-error").textContent = ""),
        (O = receipts),
        (Y = l),
        F("result"),
        Te());
    } catch (o) {
      (a && (await a),
        i.length && (await Fe(i)),
        F("send"),
        (n("send-error").textContent = o.message));
    } finally {
      ((M = !1), W(), X && ((X = !1), Q()));
    }
  }
  // Esta petición devuelve metadatos y una URL temporal, nunca el contenido.
  async function readPart(link, key, index) {
    const batch = link.batch;
    const id = batch ? batch.ids[index] : link.id;
    const info = await P("/file/" + id, {
      headers: { "X-Access-Token": link.token },
    });
    const meta = await xe(info.metadata, key);
    if (
      (meta.type === q) !== Boolean(link.folder) ||
      info.size !== (meta.gzipBytes ?? meta.size) + 16
    )
      throw new Error(
        "No se pudo verificar el contenido. Pide un enlace nuevo.",
      );
    const part = meta.batch;
    if (
      batch
        ? !part ||
          part.group !== batch.group ||
          part.index !== index ||
          part.count !== batch.ids.length ||
          Math.ceil(part.totalSize / partSizeFor(part.totalSize)) !==
            batch.ids.length ||
          meta.size !==
            Math.min(
              partSizeFor(part.totalSize),
              part.totalSize - index * partSizeFor(part.totalSize),
            )
        : part !== undefined
    )
      throw new Error("No se pudo verificar el archivo. Pide un enlace nuevo.");
    return { info, meta, size: part ? part.totalSize : meta.size };
  }
  function currentHash() {
    return receiveHash === location.hash && !X;
  }
  function isCurrentLink(link) {
    return link && C === link && currentHash();
  }
  function showFile(name, size) {
    n("receive-name").textContent = name;
    n("receive-size").textContent = _(size);
    n("receive-file").hidden = false;
  }
  function receiveError(error) {
    if ([401, 403, 404, 410].includes(error.status))
      return "El enlace venció, se eliminó o no es válido. Pide uno nuevo a quien te lo envió.";
    if (error.status || error instanceof TypeError)
      return "No se pudo consultar la transferencia. Inténtalo de nuevo más tarde.";
    return error.message;
  }
  async function previewFile(link) {
    n("receive-title").textContent = "Archivo";
    n("receive-description").textContent = "Consultando nombre y tamaño…";
    n("receive-error").textContent = "";
    n("download-again").hidden = true;
    try {
      const { meta, size } = await readPart(link, await Ee(link), 0);
      if (!isCurrentLink(link)) return;
      // No conservar la URL firmada. Puede vencer antes de que se pulse Descargar.
      preview = { name: meta.name, size };
      showFile(preview.name, size);
      n("receive-description").textContent =
        "Descarga solo si esperabas este archivo y conoces a quien lo envió.";
      n("download-again").textContent = "Descargar";
    } catch (error) {
      if (!isCurrentLink(link)) return;
      n("receive-title").textContent = "No disponible";
      n("receive-description").textContent = "";
      n("receive-error").textContent = receiveError(error);
      n("download-again").textContent = "Reintentar";
    }
    n("download-again").hidden = false;
  }
  async function oe(e = "", t = null) {
    if (M) return;
    ((M = !0),
      (n("receive-error").textContent = ""),
      (n("download-again").hidden = !0));
    n("receive-progress").hidden = true;
    n("download-bar").style.width = "0%";
    n("download-size").textContent = "";
    n("download-percent").textContent = "0%";
    const link = C;
    let r = null,
      i = null;
    try {
      (T || (T = await Ee(C, e)), (n("pin-form").hidden = !0));
      if (!isCurrentLink(link)) return;
      n("receive-title").textContent = "Preparando…";
      n("receive-description").textContent = "";
      let a = C.v === 2 ? C.batch : null,
        o = a ? a.ids : [C.id],
        s = [],
        c = 0,
        l = 0,
        p = "";
      for (let d = 0; d < o.length; d++) {
        const { info: j, meta: y, size } = await readPart(link, T, d);
        if (!isCurrentLink(link)) throw new Error("El enlace cambió.");
        if (d === 0) {
          c = size;
          p = y.name;
          if (preview && (preview.name !== p || preview.size !== c))
            throw new Error("El archivo cambió. Pide un enlace nuevo.");
          showFile(p, c);
          n("receive-title").textContent = "Descargando…";
          n("receive-progress").hidden = false;
          if (link.folder) i = Ue({ directory: t, size: c });
          else if (a) {
            r = await Ce({ name: p, size: c });
            if (!isCurrentLink(link)) throw new Error("El enlace cambió.");
            if (r) await r.start();
          }
        } else if (size !== c || y.name !== p) {
          throw new Error(
            "No se pudo verificar el archivo. Pide un enlace nuevo.",
          );
        }
        let u = new URL(j.url);
        if (
          u.protocol !== "https:" &&
          !(
            location.hostname === "127.0.0.1" ||
            location.hostname === "localhost"
          )
        )
          throw new Error("La direcci\xF3n de descarga no es segura.");
        let f = new URL(R, location.href).origin;
        if (u.origin !== f)
          throw new Error(
            "La direcci\xF3n de descarga no pertenece a este espacio.",
          );
        let h = await fetch(u.href, { credentials: "omit", cache: "no-store" });
        if (!h.ok || !h.body)
          throw new Error("El archivo ya no est\xE1 disponible.");
        let m = h.body.getReader(),
          E = [],
          g = 0;
        for (;;) {
          let { done: w, value: k } = await m.read();
          if (!isCurrentLink(link)) {
            await m.cancel();
            throw new Error("El enlace cambió.");
          }
          if (w) break;
          if (((g += k.byteLength), g > j.size || g > Ie + 16))
            throw (
              await m.cancel(),
              new Error("El archivo no tiene el tama\xF1o previsto.")
            );
          E.push(k);
          let S = Math.min(c, l + Math.min(g, y.size)),
            J = c ? Math.min(99, Math.round((S / c) * 100)) : 0;
          ((n("download-bar").style.width = J + "%"),
            (n("download-percent").textContent = J + "%"),
            (n("download-size").textContent = _(S) + " de " + _(c)));
        }
        let A = new Uint8Array(g),
          v = 0;
        for (let w of E) (A.set(w, v), (v += w.byteLength));
        let x = await Ae(A, y, T);
        if (!isCurrentLink(link)) throw new Error("El enlace cambió.");
        (i
          ? await i.write(x)
          : r
            ? await r.write(x)
            : s.push(new Blob([x], { type: "application/octet-stream" })),
          (l += y.size));
      }
      if (l !== c) throw new Error("La descarga est\xE1 incompleta.");
      if (i) await i.close();
      else if (r) await r.close();
      else {
        let d = new Blob(s, { type: "application/octet-stream" }),
          y = document.createElement("a"),
          u = URL.createObjectURL(d);
        ((y.href = u),
          (y.download = p),
          document.body.append(y),
          y.click(),
          y.remove(),
          setTimeout(() => URL.revokeObjectURL(u), 6e4));
      }
      ((n("download-bar").style.width = "100%"),
        (n("download-percent").textContent = "100%"),
        (n("receive-title").textContent = link.folder
          ? "Guardada"
          : "Descargado"),
        (n("receive-description").textContent = link.folder
          ? "La carpeta se guardó en el destino elegido."
          : "Revisa las descargas de tu navegador."),
        (n("download-again").textContent = link.folder
          ? "Guardar carpeta"
          : "Descargar de nuevo"),
        (n("download-again").hidden = !1));
    } catch (a) {
      (r && (await r.abort().catch(() => {})),
        i && (await i.abort().catch(() => {})),
        (n("receive-title").textContent =
          C?.pin && !T ? (C.folder ? "Carpeta" : "Archivo") : "No disponible"),
        (n("receive-progress").hidden = true),
        (n("receive-description").textContent = C?.pin && !T ? pinHint : ""),
        (n("receive-error").textContent =
          receiveError(a) + (i ? " La carpeta puede estar incompleta." : "")),
        C?.pin && !T
          ? (n("pin-form").hidden = !1)
          : (n("download-again").hidden = !1));
    } finally {
      ((M = !1), X && ((X = !1), Q()));
    }
  }
  n("choose-file").addEventListener("click", () => n("file-input").click());
  n("choose-folder").addEventListener("click", () => n("folder-input").click());
  n("file-input").addEventListener("change", (e) => Z(e.target.files[0]));
  n("folder-input").addEventListener("change", (e) => {
    if (e.target.files.length)
      try {
        Z(_e(e.target.files), !0);
      } catch (t) {
        n("send-error").textContent = t.message;
      }
  });
  for (let e of ["pin", "receive-pin"])
    n(e).addEventListener("input", (t) => {
      t.target.value = t.target.value.replace(/\D/g, "").slice(0, 12);
    });
  n("clear-file").addEventListener("click", Te);
  n("send-button").addEventListener("click", Je);
  for (let e of ["dragenter", "dragover"])
    n("drop-zone").addEventListener(e, (t) => {
      (t.preventDefault(), n("drop-zone").classList.add("dragging"));
    });
  n("drop-zone").addEventListener("dragleave", () =>
    n("drop-zone").classList.remove("dragging"),
  );
  n("drop-zone").addEventListener("drop", async (e) => {
    (e.preventDefault(), n("drop-zone").classList.remove("dragging"));
    let t = e.dataTransfer.items?.[0],
      r = t?.webkitGetAsEntry?.();
    if (r?.isDirectory)
      try {
        Z(await De(r), !0);
      } catch (i) {
        n("send-error").textContent = i.message;
      }
    else Z(e.dataTransfer.files[0]);
  });
  async function copyShareCode(code, url) {
    if (!isShareCode(code) || new URL(url).hash !== "#f=" + code) z();
    if (window.EnlaceAndroid) {
      if (!window.EnlaceAndroid.copyCode(code, url)) z();
      return;
    }
    // Un editor con formato recibe un vínculo. Un chat de texto recibe solo el código.
    if (navigator.clipboard?.write && globalThis.ClipboardItem && url.startsWith("https://")) {
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.textContent = code;
      try {
        await navigator.clipboard.write([new ClipboardItem({
          "text/plain": new Blob([code], { type: "text/plain" }),
          "text/html": new Blob([anchor.outerHTML], { type: "text/html" }),
        })]);
        return;
      } catch {}
    }
    await navigator.clipboard.writeText(code);
  }
  n("copy-code").addEventListener("click", async () => {
    try {
      const code = n("share-code").value;
      await copyShareCode(code, FILE_PREFIX + code);
      ie("Código copiado");
    } catch {
      n("share-code").select();
      ie("Copia el código.");
    }
  });
  if (n("code-open")) {
    const open = n("code-open"), form = n("code-form"), input = n("code-entry");
    open.hidden = false;
    open.addEventListener("click", () => {
      form.hidden = !form.hidden;
      open.setAttribute("aria-expanded", String(!form.hidden));
      n("code-error").textContent = "";
      if (form.hidden) input.value = "";
      else input.focus();
    });
    form.addEventListener("submit", event => {
      event.preventDefault();
      if (M || ae) return;
      const value = input.value.trim();
      if (!isShareCode(value)) {
        n("code-error").textContent = "Pega los 22 caracteres del código.";
        return;
      }
      input.value = "";
      form.hidden = true;
      open.setAttribute("aria-expanded", "false");
      n("code-error").textContent = "";
      location.hash = "f=" + value;
    });
  }
  function clearShare() {
    outgoingFragment = "";
    n("share-code").value = "";
    n("share-link").value = "";
    n("short-share").hidden = true;
  }
  n("copy-link").addEventListener("click", async () => {
    try {
      (await navigator.clipboard.writeText(n("share-link").value),
        ie("Copiado"));
    } catch {
      (n("share-link").select(), ie("Copia el enlace."));
    }
  });
  n("new-upload").addEventListener("click", () => {
    clearShare();
    ((O = null), (Y = null), (G = null), ce.render(), W(), F("send"));
  });
  n("delete-upload").addEventListener("click", async () => {
    if (!O || !confirmRemoval(n("result-name").textContent)) return;
    let e = n("delete-upload");
    n("new-upload").disabled = true;
    ((e.disabled = !0), (n("result-error").textContent = ""));
    try {
      if (((O = await Fe(O, Y)), O.length)) {
        ce.updateParts(G, O);
        throw new Error("No se pudo eliminar todo. Int\xE9ntalo de nuevo.");
      }
      (G && ce.forget(G),
        (O = null),
        (Y = null),
        (G = null),
        clearShare(),
        F("send"),
        ie("Eliminado"));
    } catch (t) {
      n("result-error").textContent = t.message;
    } finally {
      e.disabled = !1;
      n("new-upload").disabled = false;
      W();
    }
  });
  const pinHint =
    "Usa solo el PIN que te dio quien comparte este envío. Nunca introduzcas contraseñas, códigos SMS ni el PIN del celular.";
  async function Pe(e = "") {
    const link = C;
    if (M || ae || !isCurrentLink(link)) return;
    if (!link.folder && !link.pin && !preview) return previewFile(link);
    if (link.pin && !T && !/^[0-9]{6,12}$/.test(e)) {
      n("receive-error").textContent =
        "El PIN de la transferencia debe tener de 6 a 12 dígitos.";
      return;
    }
    if (!link.folder) return oe(e);
    if (typeof window.showDirectoryPicker != "function") {
      n("receive-error").textContent =
        "Para guardar esta carpeta, usa un navegador compatible como Chrome o Edge.";
      return;
    }
    let t;
    ae = !0;
    try {
      t = await window.showDirectoryPicker({ mode: "readwrite" });
    } catch (r) {
      isCurrentLink(link) &&
        r?.name !== "AbortError" &&
        (n("receive-error").textContent =
          "No se pudo elegir la carpeta de destino.");
      return;
    } finally {
      ae = !1;
    }
    if (isCurrentLink(link)) await oe(e, t);
  }
  n("pin-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (n("pin-form").hidden) return;
    const pin = n("receive-pin").value;
    n("receive-pin").value = "";
    await Pe(pin);
  });
  n("download-again").addEventListener("click", () => {
    if (!n("download-again").hidden) return Pe();
  });
  n("send-my-file").addEventListener("click", () => {
    if (M) return;
    history.replaceState(null, "", location.pathname + location.search);
    Q();
  });
  window.addEventListener("beforeunload", (e) => {
    M && (e.preventDefault(), (e.returnValue = ""));
  });
  async function Q() {
    if (M) {
      X = !0;
      return;
    }
    C = null;
    T = null;
    const version = ++receiveVersion;
    receiveHash = location.hash;
    preview = null;
    n("receive-pin").value = "";
    for (const id of [
      "receive-error",
      "receive-description",
      "receive-name",
      "receive-size",
      "download-percent",
      "download-size",
    ])
      n(id).textContent = "";
    n("download-bar").style.width = "0%";
    n("receive-file").hidden = true;
    n("receive-progress").hidden = true;
    n("download-again").hidden = true;
    n("pin-form").hidden = true;
    const privateCode = isShareCode(receiveHash.slice(1)) ? receiveHash.slice(1) : "";
    const publicAlias = n("link-entry") && /^#isgd=([A-Za-z0-9]{6})$/.exec(receiveHash);
    if (receiveHash.startsWith("#f=") || privateCode || publicAlias) {
      if ((F("receive"), !R)) {
        ((n("receive-title").textContent = "No disponible"),
          (n("receive-description").textContent = ""));
        return;
      }
      try {
        const fragment = privateCode || receiveHash.slice(3);
        if (publicAlias || isShareCode(fragment)) {
          n("receive-title").textContent = "Abriendo…";
          const code = publicAlias ? await expandPublicLink(publicAlias[1]) : fragment;
          if (version !== receiveVersion || !currentHash()) return;
          const resolved = await resolveCode(code);
          if (version !== receiveVersion || !currentHash()) return;
          C = resolved;
        } else C = be(fragment);
        const action = C.folder ? "Guardar carpeta" : "Descargar";
        n("download-again").textContent = action;
        n("pin-download").textContent = action;
        n("receive-title").textContent = C.folder ? "Carpeta" : "Archivo";
        if (C.pin) {
          n("receive-description").textContent = pinHint;
          n("pin-form").hidden = false;
        } else if (C.folder) {
          n("receive-description").textContent =
            "Guarda la carpeta solo si esperabas recibirla. Podrás elegir dónde guardarla.";
          n("download-again").hidden = false;
        } else {
          await previewFile(C);
        }
      } catch (e) {
        if (version !== receiveVersion || !currentHash()) return;
        ((n("receive-title").textContent = "No disponible"),
          (n("receive-error").textContent = e.message));
      }
    } else F("send");
  }
  window.addEventListener("hashchange", () => Q());
  Q();
  document.addEventListener("visibilitychange", () => {
    document.visibilityState === "visible" && W();
  });
  setInterval(() => {
    document.visibilityState === "visible" && !M && W();
  }, 6e4);
  if (!R) {
    n("setup-notice").hidden = false;
    n("choose-file").disabled = n("choose-folder").disabled = true;
  } else {
    window.addEventListener("online", W);
    W({ initial: true });
  }
})();
