// ConsentGuard Dashboard JS
// Guidance only, not legal advice.

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
  });
});

async function api(url, options = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await res.json();
  return { status: res.status, data };
}

async function refreshAll() {
  await Promise.all([
    verifyChain(),
    loadConsentMatrix(),
    loadCertificates(),
    loadRetention(),
    loadIncidents(),
  ]);
}

async function verifyChain() {
  const { data } = await api("/api/consent/verify");
  const badge = document.getElementById("chain-badge");
  const out = document.getElementById("chain-output");
  if (data.valid) {
    badge.textContent = `VALID (${data.total_entries} entries)`;
    badge.className = "badge ok";
  } else {
    badge.textContent = `TAMPERED (${data.broken_count} broken)`;
    badge.className = "badge fail";
  }
  out.textContent = JSON.stringify(
    {
      guidance_notice: data.guidance_notice,
      valid: data.valid,
      total_entries: data.total_entries,
      broken_count: data.broken_count,
      broken_links: data.broken_links,
    },
    null,
    2
  );
}

async function tamperDemo() {
  const { data } = await api("/api/consent/tamper-demo", { method: "POST" });
  document.getElementById("chain-output").textContent = JSON.stringify(data, null, 2);
  await verifyChain();
}

async function reseedDemo() {
  const { data } = await api("/api/demo/reseed", { method: "POST" });
  document.getElementById("shop-output").textContent = JSON.stringify(data, null, 2);
  await refreshAll();
}

async function loadConsentMatrix() {
  const { data } = await api("/api/consent/matrix");
  const tbody = document.querySelector("#consent-matrix-table tbody");
  const testSelect = document.getElementById("test-user-select");
  const eraseSelect = document.getElementById("erase-user-select");

  const prevTest = testSelect.value || "user_402";
  const prevErase = eraseSelect.value || "user_402";

  tbody.innerHTML = "";
  testSelect.innerHTML = "";
  eraseSelect.innerHTML = "";

  const pairs = [
    ["email", "order_updates"],
    ["email", "marketing"],
    ["phone", "delivery"],
    ["location", "analytics"],
  ];

  // Put user_402 at the top for easy demo visibility
  const sortedUsers = [...data.users].sort((a, b) => {
    if (a.user_id === "user_402") return -1;
    if (b.user_id === "user_402") return 1;
    return a.user_id.localeCompare(b.user_id);
  });

  for (const u of sortedUsers) {
    const opt1 = new Option(`${u.user_id} (${u.name})`, u.user_id);
    const opt2 = new Option(`${u.user_id} (${u.name})`, u.user_id);
    testSelect.add(opt1);
    eraseSelect.add(opt2);

    const tr = document.createElement("tr");
    if (u.user_id === "user_402") tr.className = "highlight-402";

    let cells = `<td><strong>${u.user_id}</strong>${u.is_erased ? ' <span class="badge fail">ERASED</span>' : ""}</td>`;
    cells += `<td>${u.name}<br><span style="color:var(--muted);font-size:0.78rem;">${u.email}</span></td>`;

    for (const [field, purpose] of pairs) {
      const key = `${field}/${purpose}`;
      const granted = u.consents[key]?.granted;
      const disabled = u.is_erased ? "disabled" : "";
      cells += `<td>
        <button class="toggle-btn ${granted ? "on" : "off"}" ${disabled}
          onclick="toggleConsent('${u.user_id}', '${field}', '${purpose}', ${!granted})">
          ${granted ? "GRANTED" : "WITHDRAWN"}
        </button>
      </td>`;
    }
    tr.innerHTML = cells;
    tbody.appendChild(tr);
  }

  testSelect.value = prevTest;
  eraseSelect.value = prevErase;
}

async function toggleConsent(user_id, field, purpose, granted) {
  await api("/api/consent", {
    method: "POST",
    body: JSON.stringify({ user_id, field, purpose, granted, actor: "dashboard_toggle" }),
  });
  await Promise.all([loadConsentMatrix(), verifyChain()]);
}

async function testSendPromo() {
  const uid = document.getElementById("test-user-select").value;
  const res = await api(`/shop/users/${uid}/send-promo`, { method: "POST" });
  document.getElementById("shop-output").textContent = `HTTP ${res.status}\n` + JSON.stringify(res.data, null, 2);
}

async function testSendOrderUpdate() {
  const uid = document.getElementById("test-user-select").value;
  const res = await api(`/shop/users/${uid}/send-order-update`, { method: "POST" });
  document.getElementById("shop-output").textContent = `HTTP ${res.status}\n` + JSON.stringify(res.data, null, 2);
}

async function inspectUser() {
  const uid = document.getElementById("test-user-select").value;
  const res = await api(`/shop/users/${uid}`);
  document.getElementById("shop-output").textContent = `HTTP ${res.status}\n` + JSON.stringify(res.data, null, 2);
}

async function eraseSelectedUser() {
  const uid = document.getElementById("erase-user-select").value;
  const res = await api(`/api/erasure/erase/${uid}`, {
    method: "POST",
    body: JSON.stringify({ mode: "tombstone", reason: "dashboard_erasure_request" }),
  });
  document.getElementById("shop-output").textContent = `Erasure HTTP ${res.status}\n` + JSON.stringify(res.data, null, 2);
  await Promise.all([loadConsentMatrix(), loadCertificates(), loadRetention()]);
}

async function loadCertificates() {
  const { data } = await api("/api/erasure/certificates");
  const tbody = document.querySelector("#certificates-table tbody");
  tbody.innerHTML = "";
  if (!data.certificates.length) {
    tbody.innerHTML = `<tr><td colspan="5" style="color:var(--muted);">No erasure certificates issued yet.</td></tr>`;
    return;
  }
  for (const c of data.certificates) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><code>${c.certificate_id}</code></td>
      <td>${c.user_id}</td>
      <td>${c.rows_affected}</td>
      <td><span class="badge ${c.verification.verified_zero_remaining ? "ok" : "fail"}">${c.verification.total_pii_rows_remaining} remaining</span></td>
      <td>
        <a class="btn" href="/api/erasure/certificates/${c.certificate_id}" target="_blank">JSON</a>
        <a class="btn" href="/api/erasure/certificates/${c.certificate_id}/html" target="_blank">HTML/PDF</a>
      </td>
    `;
    tbody.appendChild(tr);
  }
}

async function loadRetention() {
  const { data } = await api("/api/retention/status");
  document.getElementById("clock-offset-badge").textContent = `Offset: +${data.simulated_day_offset}d`;
  const tbody = document.querySelector("#retention-table tbody");
  tbody.innerHTML = "";
  if (!data.items.length) {
    tbody.innerHTML = `<tr><td colspan="4" style="color:var(--muted);">No upcoming expiries within 7 days. Advance time to preview.</td></tr>`;
    return;
  }
  for (const item of data.items.slice(0, 30)) {
    const tr = document.createElement("tr");
    const cls = item.status === "expired" ? "fail" : "warn";
    tr.innerHTML = `
      <td>${item.user_id}</td>
      <td>${item.layer}.${item.field}</td>
      <td>${item.days_remaining}d</td>
      <td><span class="badge ${cls}">${item.status}</span> ${item.notice}</td>
    `;
    tbody.appendChild(tr);
  }
}

async function advanceTime() {
  const days = parseInt(document.getElementById("advance-days-input").value || "10", 10);
  await api("/api/retention/advance", {
    method: "POST",
    body: JSON.stringify({ days }),
  });
  await loadRetention();
}

async function purgeExpired() {
  const { data } = await api("/api/retention/purge", { method: "POST" });
  document.getElementById("shop-output").textContent = JSON.stringify(data, null, 2);
  await Promise.all([loadRetention(), loadConsentMatrix()]);
}

async function simulateBulkRead() {
  for (let i = 401; i <= 407; i++) {
    await api(`/shop/users/user_${i}`, { headers: { "X-Actor": "bulk_scraper_bot" } });
  }
  await loadIncidents();
}

async function simulateLargeExport() {
  await api("/shop/users?limit=20&export=true", { headers: { "X-Actor": "analytics_exporter" } });
  await loadIncidents();
}

async function simulateOffHours() {
  await api("/shop/users/user_402", {
    headers: { "X-Actor": "night_admin", "X-Simulated-Hour": "2" },
  });
  await loadIncidents();
}

async function loadIncidents() {
  const { data } = await api("/api/breach/incidents");
  const container = document.getElementById("incidents-container");
  if (!data.incidents.length) {
    container.textContent = "No incidents recorded yet. Use the simulation buttons above or trigger anomalous access.";
    return;
  }
  container.textContent = JSON.stringify(data, null, 2);
}

refreshAll();
