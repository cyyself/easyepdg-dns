"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  const data = document.body.dataset;
  const base = (data.publicUrl || location.origin).replace(/\/+$/, "");

  // Quote a word for a POSIX shell, only when it needs it.
  const sh = (s) =>
    /^[A-Za-z0-9_@%+=:,./-]+$/.test(s) ? s : "'" + s.replace(/'/g, "'\\''") + "'";

  const humanDuration = (secs) => {
    const plural = (n, unit) => `${n} ${unit}${n === 1 ? "" : "s"}`;
    if (secs % 86400 === 0) return plural(secs / 86400, "day");
    if (secs % 3600 === 0) return plural(secs / 3600, "hour");
    if (secs % 60 === 0) return plural(secs / 60, "minute");
    return plural(secs, "second");
  };

  const values = () => ({
    mcc: $("mcc").value.trim(),
    mnc: $("mnc").value.trim(),
    ipv4: $("ipv4").value.trim(),
    epdg: $("epdg-ipv6").value.trim(),
    valid: Number($("valid").value),
    ttl: Number($("ttl").value),
    token: $("token").value.trim(),
  });

  const apiUrl = (path, params) => `${base}${path}?${new URLSearchParams(params)}`;

  function updateCommands() {
    const v = values();
    const own = { mcc: v.mcc, mnc: v.mnc };
    const body = {
      mcc: v.mcc,
      mnc: v.mnc,
      epdg_ipv6: v.epdg || "YOUR_EPDG_IPV6",
      valid_duration_secs: v.valid,
      ttl: v.ttl,
    };
    if (v.token) body.token = v.token;

    $("cmd-register").textContent =
      `curl -4 -X POST ${sh(base + "/api/v1/records")} \\\n` +
      `  -H 'Content-Type: application/json' \\\n` +
      `  -d ${sh(JSON.stringify(body, null, 4).replace(/\n}$/, "\n  }"))}`;
    $("cmd-get").textContent = `curl -4 ${sh(apiUrl("/api/v1/records", own))}`;
    const auth = v.token ? ` -H ${sh("Authorization: Bearer " + v.token)}` : "";
    $("cmd-delete").textContent = `curl -4 -X DELETE${auth} ${sh(apiUrl("/api/v1/records", own))}`;
    $("cmd-myaddr").textContent = `curl -4 ${sh(apiUrl("/api/v1/encode", own))}`;
  }

  function fillValidity() {
    const min = Number(data.minValid);
    const max = Number(data.maxValid);
    const def = Number(data.defaultValid);
    const choices = [3600, 6 * 3600, 86400, 3 * 86400, 7 * 86400].filter((s) => s >= min && s <= max);
    if (!choices.includes(def)) choices.push(def);
    if (!choices.includes(max)) choices.push(max);
    choices.sort((a, b) => a - b);
    const select = $("valid");
    select.replaceChildren(...choices.map((s) => new Option(humanDuration(s), String(s), false, s === def)));
  }

  function showError(message) {
    const el = $("make-error");
    el.textContent = message;
    el.hidden = false;
  }

  async function makeAddresses(event) {
    event.preventDefault();
    $("make-error").hidden = true;
    const v = values();
    let res;
    let json;
    try {
      res = await fetch(`/api/v1/encode?${new URLSearchParams({ mcc: v.mcc, mnc: v.mnc, ipv4: v.ipv4 })}`, {
        headers: { Accept: "application/json" },
      });
      json = await res.json();
    } catch {
      showError("Could not reach the server. Please try again in a moment.");
      return;
    }
    if (!res.ok) {
      showError(json.error || `The server answered HTTP ${res.status}.`);
      return;
    }
    const l = json.listeners;
    $("addr-0").textContent = l.ipv4_only;
    $("addr-6").textContent = l.ipv6_only;
    $("addr-a").textContent = l.dual_stack;
    $("cmd-dig").textContent =
      `dig @${l.ipv4_only} ${json.epdg_fqdn_3digit} A\n` +
      `dig @${l.ipv6_only} ${json.epdg_fqdn_3digit} AAAA`;
  }

  async function copy(button) {
    const target = $(button.dataset.copy);
    button.dataset.label ||= button.textContent;
    try {
      await navigator.clipboard.writeText(target.textContent);
      button.textContent = "Copied";
    } catch {
      const range = document.createRange();
      range.selectNodeContents(target);
      const selection = getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      button.textContent = "Selected";
    }
    setTimeout(() => {
      button.textContent = button.dataset.label;
    }, 1500);
  }

  document.addEventListener("click", (event) => {
    const button = event.target.closest("button.copy");
    if (button) copy(button);
  });
  $("make-form").addEventListener("submit", makeAddresses);
  $("reg-form").addEventListener("submit", (event) => event.preventDefault());
  for (const el of document.querySelectorAll("input, select")) {
    el.addEventListener("input", updateCommands);
  }

  fillValidity();
  updateCommands();
})();
