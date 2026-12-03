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

  const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

  // RFC 5952 text form: lowercase hex without leading zeros, and the longest run of two or more
  // zero groups (the first one on a tie) written as "::".
  function ipv6Hex(groups) {
    let best = -1;
    let bestLen = 1;
    for (let i = 0; i < groups.length; ) {
      if (groups[i] !== 0) {
        i += 1;
        continue;
      }
      let j = i;
      while (j < groups.length && groups[j] === 0) j += 1;
      if (j - i > bestLen) [best, bestLen] = [i, j - i];
      i = j;
    }
    const hex = groups.map((g) => g.toString(16));
    if (best < 0) return hex.join(":");
    return `${hex.slice(0, best).join(":")}::${hex.slice(best + bestLen).join(":")}`;
  }

  // Same encoding as the server: <prefix /64>:<mode nibble><MCC>:<MNC>:<IPv4>, where the MCC and
  // MNC digits are read as hex digits (460 -> 0x460, 01 and 001 -> 0x1). Returns an error message
  // for invalid input instead.
  function encodeListeners(mcc, mnc, ipv4) {
    if (!/^\d{3}$/.test(mcc) || mcc === "000") return "MCC must be 3 digits, 001 to 999.";
    if (!/^\d{2,3}$/.test(mnc)) return "MNC must be 2 or 3 digits.";
    if (!IPV4.test(ipv4) || ipv4 === "0.0.0.0") return "Enter an IPv4 address like 203.0.113.7.";
    const mccBcd = parseInt(mcc, 16);
    const mncBcd = parseInt(mnc, 16);
    const head = data.prefixHead.split(":").map((g) => parseInt(g, 16));
    const [a, b, c, d] = ipv4.split(".").map(Number);
    const listener = (mode) => {
      const s4 = (mode << 12) | mccBcd;
      return {
        mixed: `${data.prefixHead}:${s4.toString(16)}:${mncBcd.toString(16)}:${ipv4}`,
        hex: ipv6Hex([...head, s4, mncBcd, (a << 8) | b, (c << 8) | d]),
      };
    };
    return {
      ipv4Only: listener(0x0),
      ipv6Only: listener(0x6),
      dualStack: listener(0xa),
      fqdn: `epdg.epc.mnc${mnc.padStart(3, "0")}.mcc${mcc}.pub.3gppnetwork.org`,
    };
  }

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

  function updateAddresses() {
    const v = values();
    const l = encodeListeners(v.mcc, v.mnc, v.ipv4);
    const results = $("results");
    if (typeof l === "string") {
      showError(l);
      results.classList.add("stale");
      return;
    }
    $("make-error").hidden = true;
    results.classList.remove("stale");
    for (const [id, addr] of [["0", l.ipv4Only], ["6", l.ipv6Only], ["a", l.dualStack]]) {
      $(`addr-${id}`).textContent = addr.mixed;
      $(`addr-${id}-hex`).textContent = addr.hex;
    }
    $("cmd-dig").textContent = `dig @${l.ipv4Only.mixed} ${l.fqdn} A\ndig @${l.ipv6Only.mixed} ${l.fqdn} AAAA`;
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
  for (const form of ["make-form", "reg-form"]) {
    $(form).addEventListener("submit", (event) => event.preventDefault());
  }
  for (const id of ["mcc", "mnc", "ipv4"]) {
    $(id).addEventListener("input", updateAddresses);
  }
  for (const el of document.querySelectorAll("input, select")) {
    el.addEventListener("input", updateCommands);
  }

  fillValidity();
  updateAddresses();
  updateCommands();
})();
