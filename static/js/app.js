const API_BASE = "https://signipa-whml.onrender.com";
const apiUrl = (path) => (!path || /^https?:\/\//i.test(path) ? path : `${API_BASE}${path}`);

const state = {
  apps: [],
  selectedAppId: "esign2",
  certToken: null,
  certDownloadUrl: null,
  selectedFiles: [],
  lookingUp: false,
  lastQueriedUdid: "",
  signing: false,
  lastInstallUrl: "",
};

const el = {
  tabButtons: document.querySelectorAll(".seg-btn"),
  tabUdid: document.getElementById("tab-udid"),
  tabUpload: document.getElementById("tab-upload"),
  deviceUdid: document.getElementById("deviceUdid"),
  btnPasteUdid: document.getElementById("btnPasteUdid"),
  btnGetUdid: document.getElementById("btnGetUdid"),
  btnQueryCert: document.getElementById("btnQueryCert"),
  certDropzone: document.getElementById("certDropzone"),
  certFileInput: document.getElementById("certFileInput"),
  uploadTitle: document.getElementById("uploadTitle"),
  uploadDesc: document.getElementById("uploadDesc"),
  certPassword: document.getElementById("certPassword"),
  btnUploadCert: document.getElementById("btnUploadCert"),
  certStatusBanner: document.getElementById("certStatusBanner"),
  certList: document.getElementById("certList"),
  certSummary: document.getElementById("certSummary"),
  certCommonName: document.getElementById("certCommonName"),
  certStateBadge: document.getElementById("certStateBadge"),
  certExpiresDate: document.getElementById("certExpiresDate"),
  certDaysLeft: document.getElementById("certDaysLeft"),
  certRevocationText: document.getElementById("certRevocationText"),
  certTeamId: document.getElementById("certTeamId"),
  btnDownloadCertZip: document.getElementById("btnDownloadCertZip"),
  appGrid: document.getElementById("appGrid"),
  btnStartSign: document.getElementById("btnStartSign"),
  signProgressWrap: document.getElementById("signProgressWrap"),
  signProgressLabel: document.getElementById("signProgressLabel"),
  signProgressPct: document.getElementById("signProgressPct"),
  signProgressFill: document.getElementById("signProgressFill"),
  signStatusBanner: document.getElementById("signStatusBanner"),
  resultModal: document.getElementById("resultModal"),
  modalMeta: document.getElementById("modalMeta"),
  btnInstallOta: document.getElementById("btnInstallOta"),
  btnCopyInstallLink: document.getElementById("btnCopyInstallLink"),
  btnCloseModal: document.getElementById("btnCloseModal"),
};

function showBanner(node, message, kind = "") {
  node.textContent = message;
  node.className = `status-banner${kind ? " " + kind : ""}`;
  node.hidden = false;
}

function hideBanner(node) {
  node.hidden = true;
}

function updateSignButtonState() {
  el.btnStartSign.disabled = state.signing || !state.certToken || !state.selectedAppId;
}

function setProgress(pct, label) {
  el.signProgressWrap.hidden = false;
  el.signProgressLabel.textContent = label;
  el.signProgressPct.textContent = `${pct}%`;
  el.signProgressFill.style.transform = `scaleX(${Math.max(0, Math.min(1, pct / 100))})`;
}

function switchTab(targetId) {
  el.tabButtons.forEach((btn) => {
    const active = btn.dataset.tab === targetId;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  el.tabUdid.hidden = targetId !== "tab-udid";
  el.tabUpload.hidden = targetId !== "tab-upload";
}

function renderCertSummary(data) {
  state.certToken = data.certToken;
  state.certDownloadUrl = apiUrl(data.downloadZipUrl);

  const c = data.cert || {};
  el.certCommonName.textContent = c.commonName || c.teamName || "Chứng chỉ Apple";
  el.certTeamId.textContent = c.teamId || "---";
  el.certExpiresDate.textContent = c.expiresDisplay || "---";

  if (typeof c.daysLeft === "number") {
    el.certDaysLeft.textContent =
      c.daysLeft >= 0 ? `Còn ${c.daysLeft} ngày` : `Hết hạn ${Math.abs(c.daysLeft)} ngày`;
  } else {
    el.certDaysLeft.textContent = "---";
  }

  const status = c.revocationStatus || "unknown";
  if (status === "revoked" || c.revoked) {
    el.certStateBadge.textContent = "Đã bị thu hồi";
    el.certStateBadge.className = "cert-state revoked";
    el.certRevocationText.textContent = "Đã bị thu hồi";
    showBanner(el.certStatusBanner, "Chứng chỉ này đã bị thu hồi.", "error");
  } else if (status === "expired") {
    el.certStateBadge.textContent = "Đã hết hạn";
    el.certStateBadge.className = "cert-state revoked";
    el.certRevocationText.textContent = "Đã hết hạn sử dụng";
    showBanner(el.certStatusBanner, "Chứng chỉ này đã hết hạn.", "error");
  } else if (status === "good") {
    el.certStateBadge.textContent = "Chưa thu hồi";
    el.certStateBadge.className = "cert-state active";
    el.certRevocationText.textContent = "Chưa bị thu hồi (Hoạt động)";
    showBanner(el.certStatusBanner, "Chứng chỉ hợp lệ, sẵn sàng ký IPA.", "ok");
  } else {
    el.certStateBadge.textContent = "Còn hạn";
    el.certStateBadge.className = "cert-state warn";
    el.certRevocationText.textContent = "Không kiểm tra được thu hồi";
    showBanner(el.certStatusBanner, "Đã nạp chứng chỉ, sẵn sàng ký IPA.", "ok");
  }

  el.btnDownloadCertZip.href = apiUrl(data.downloadZipUrl);
  el.certSummary.hidden = false;
  updateSignButtonState();
}

function renderApps() {
  el.appGrid.innerHTML = "";
  for (const app of state.apps) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `app-row${app.id === state.selectedAppId ? " selected" : ""}`;
    btn.setAttribute("role", "radio");
    btn.setAttribute("aria-checked", String(app.id === state.selectedAppId));
    btn.innerHTML = `
      <img src="${app.icon}" alt="${app.name}" class="app-icon" width="52" height="52">
      <div class="app-info">
        <div class="app-name">${app.name}</div>
        <div class="app-meta num">v${app.version}, ${app.sizeLabel}</div>
      </div>
      <span class="app-check" aria-hidden="true">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
          <polyline points="20 6 9 17 4 12"></polyline>
        </svg>
      </span>
    `;
    btn.addEventListener("click", () => {
      state.selectedAppId = app.id;
      renderApps();
      updateSignButtonState();
    });
    el.appGrid.appendChild(btn);
  }
}

async function loadApps() {
  try {
    const res = await fetch(apiUrl("/api/apps"));
    const data = await res.json();
    if (data.success && Array.isArray(data.apps)) {
      state.apps = data.apps;
      if (!state.apps.some((a) => a.id === state.selectedAppId) && state.apps.length > 0) {
        state.selectedAppId = state.apps[0].id;
      }
      renderApps();
    }
  } catch {
    showBanner(el.signStatusBanner, "Không tải được danh sách ứng dụng.", "error");
  }
}

async function loadSelectedCert(item) {
  showBanner(el.certStatusBanner, "Đang tải và kiểm tra chứng chỉ...");
  try {
    const res = await fetch(apiUrl("/api/certificate/load"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id: item.id,
        downloadUrl: item.downloadUrl || null,
      }),
    });
    const data = await res.json();
    if (!res.ok || !data.success) {
      showBanner(el.certStatusBanner, data.error || "Không nạp được chứng chỉ.", "error");
      return;
    }
    renderCertSummary(data);
  } catch {
    showBanner(el.certStatusBanner, "Lỗi kết nối khi tải chứng chỉ.", "error");
  }
}

async function lookupByUdid(force = false) {
  const udid = el.deviceUdid.value.trim();
  if (!udid) {
    showBanner(el.certStatusBanner, "Vui lòng nhập hoặc lấy mã UDID thiết bị.", "error");
    return;
  }
  if (state.lookingUp) return;
  if (!force && udid === state.lastQueriedUdid) return;

  state.lookingUp = true;
  state.lastQueriedUdid = udid;
  el.btnQueryCert.disabled = true;
  el.certList.hidden = true;
  el.certSummary.hidden = true;
  state.certToken = null;
  updateSignButtonState();
  showBanner(el.certStatusBanner, "Đang tra cứu chứng chỉ...");

  try {
    const res = await fetch(apiUrl(`/api/certificate/${encodeURIComponent(udid)}`));
    const data = await res.json();
    if (!res.ok || !data.success) {
      showBanner(el.certStatusBanner, data.error || "Không tìm thấy chứng chỉ cho UDID này.", "error");
      return;
    }

    const certs = Array.isArray(data.certificates) ? data.certificates : [];
    if (certs.length === 0) {
      showBanner(el.certStatusBanner, "UDID này chưa có chứng chỉ nào.", "error");
      return;
    }

    if (certs.length === 1) {
      await loadSelectedCert(certs[0]);
      return;
    }

    el.certList.innerHTML = "";
    certs.forEach((item, idx) => {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "cert-item";
      const model = item.model || "Thiết bị iOS";
      const status = item.status || "Active";
      row.innerHTML = `
        <div>
          <div class="cert-item-title">${model}</div>
          <div class="cert-item-sub num">Gói ${item.package || "-"} · ${status}</div>
        </div>
        <span class="cert-state ${status.toLowerCase().includes("revoked") ? "revoked" : "active"}">${status}</span>
      `;
      row.addEventListener("click", async () => {
        document.querySelectorAll(".cert-item").forEach((n) => n.classList.remove("active"));
        row.classList.add("active");
        await loadSelectedCert(item);
      });
      el.certList.appendChild(row);
      if (idx === 0) {
        row.classList.add("active");
      }
    });
    el.certList.hidden = false;
    await loadSelectedCert(certs[0]);
  } catch {
    showBanner(el.certStatusBanner, "Lỗi kết nối máy chủ tra cứu.", "error");
  } finally {
    state.lookingUp = false;
    el.btnQueryCert.disabled = false;
  }
}

function handleSelectedFiles(fileList) {
  const incoming = Array.from(fileList || []);
  if (incoming.length === 0) return;

  const hasZip = incoming.some((f) => f.name.toLowerCase().endsWith(".zip"));
  if (hasZip) {
    state.selectedFiles = incoming;
  } else {
    const byExt = new Map();
    for (const f of state.selectedFiles) {
      const lower = f.name.toLowerCase();
      if (lower.endsWith(".p12")) byExt.set("p12", f);
      else if (lower.endsWith(".mobileprovision")) byExt.set("mp", f);
    }
    for (const f of incoming) {
      const lower = f.name.toLowerCase();
      if (lower.endsWith(".p12")) byExt.set("p12", f);
      else if (lower.endsWith(".mobileprovision")) byExt.set("mp", f);
      else byExt.set(lower, f);
    }
    state.selectedFiles = Array.from(byExt.values());
  }

  const files = state.selectedFiles;
  el.certDropzone.classList.add("has-files");
  el.uploadTitle.textContent = `Đã chọn ${files.length} tệp`;
  el.uploadDesc.textContent = files.map((f) => f.name).join(", ");

  const hasP12 = files.some((f) => f.name.toLowerCase().endsWith(".p12"));
  const hasMp = files.some((f) => f.name.toLowerCase().endsWith(".mobileprovision"));

  if (hasZip || (hasP12 && hasMp)) {
    uploadManualCert();
  } else if (hasP12 && !hasMp) {
    showBanner(el.certStatusBanner, "Đã nhận tệp .p12, vui lòng chọn thêm tệp .mobileprovision.");
  } else if (hasMp && !hasP12) {
    showBanner(el.certStatusBanner, "Đã nhận tệp .mobileprovision, vui lòng chọn thêm tệp .p12.");
  }
}

async function uploadManualCert() {
  if (state.selectedFiles.length === 0) {
    showBanner(el.certStatusBanner, "Vui lòng chọn tệp .zip hoặc cặp .p12 và .mobileprovision.", "error");
    return;
  }

  el.btnUploadCert.disabled = true;
  el.certList.hidden = true;
  el.certSummary.hidden = true;
  state.certToken = null;
  updateSignButtonState();
  showBanner(el.certStatusBanner, "Đang kiểm tra hạn sử dụng và trạng thái thu hồi...");

  try {
    const form = new FormData();
    for (const file of state.selectedFiles) {
      form.append("files", file, file.name);
    }
    form.append("password", el.certPassword.value || "1");

    const res = await fetch(apiUrl("/api/certificate/upload"), {
      method: "POST",
      body: form,
    });
    const data = await res.json();
    if (!res.ok || !data.success) {
      showBanner(el.certStatusBanner, data.error || "Tệp chứng chỉ không hợp lệ.", "error");
      return;
    }
    renderCertSummary(data);
  } catch {
    showBanner(el.certStatusBanner, "Lỗi kết nối khi kiểm tra chứng chỉ.", "error");
  } finally {
    el.btnUploadCert.disabled = false;
  }
}

async function startSigning() {
  if (!state.certToken || !state.selectedAppId || state.signing) return;
  state.signing = true;
  updateSignButtonState();
  hideBanner(el.signStatusBanner);
  setProgress(25, "Đang giải nén tệp ứng dụng");

  const timer = setInterval(() => {
    const cur = parseInt(el.signProgressPct.textContent, 10) || 25;
    if (cur < 88) {
      setProgress(cur + 7, "Đang ký chứng chỉ và đóng gói IPA");
    }
  }, 450);

  try {
    const res = await fetch(apiUrl("/api/sign"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        appId: state.selectedAppId,
        certToken: state.certToken,
      }),
    });
    const data = await res.json();
    clearInterval(timer);

    if (!res.ok || !data.success) {
      setProgress(0, "Ký thất bại");
      el.signProgressWrap.hidden = true;
      showBanner(el.signStatusBanner, data.error || "Ký ứng dụng thất bại.", "error");
      return;
    }

    setProgress(100, "Hoàn tất ký IPA");
    const sizeMb = (data.sizeBytes / (1024 * 1024)).toFixed(1);
    el.modalMeta.textContent = `${data.appName} v${data.version}, ${sizeMb} MB`;
    el.btnInstallOta.href = data.installUrl;
    state.lastInstallUrl = data.shortUrl || data.installUrl;
    el.resultModal.hidden = false;
  } catch {
    clearInterval(timer);
    el.signProgressWrap.hidden = true;
    showBanner(el.signStatusBanner, "Lỗi kết nối trong quá trình ký.", "error");
  } finally {
    state.signing = false;
    updateSignButtonState();
  }
}

el.tabButtons.forEach((btn) => {
  btn.addEventListener("click", () => {
    switchTab(btn.dataset.tab);
  });
});

el.btnPasteUdid.addEventListener("click", async () => {
  try {
    const text = await navigator.clipboard.readText();
    if (text && text.trim()) {
      el.deviceUdid.value = text.trim();
      lookupByUdid(true);
    }
  } catch {
    showBanner(el.certStatusBanner, "Trình duyệt không cấp quyền đọc clipboard.", "error");
  }
});

let udidInputTimer = null;
const isValidUdidPattern = (v) =>
  /^[a-fA-F0-9]{8}-[a-fA-F0-9]{16}$/.test(v) || /^[a-fA-F0-9]{40}$/.test(v);

el.deviceUdid.addEventListener("paste", () => {
  setTimeout(() => {
    const val = el.deviceUdid.value.trim();
    if (val.length >= 10) {
      lookupByUdid();
    }
  }, 0);
});

el.deviceUdid.addEventListener("input", () => {
  clearTimeout(udidInputTimer);
  const val = el.deviceUdid.value.trim();
  if (isValidUdidPattern(val)) {
    udidInputTimer = setTimeout(() => {
      lookupByUdid();
    }, 400);
  }
});

el.btnQueryCert.addEventListener("click", () => lookupByUdid(true));
el.deviceUdid.addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    lookupByUdid(true);
  }
});

el.certFileInput.addEventListener("change", (e) => {
  handleSelectedFiles(e.target.files);
  el.certFileInput.value = "";
});

el.certDropzone.addEventListener("dragover", (e) => {
  e.preventDefault();
  el.certDropzone.classList.add("dragover");
});

el.certDropzone.addEventListener("dragleave", () => {
  el.certDropzone.classList.remove("dragover");
});

el.certDropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  el.certDropzone.classList.remove("dragover");
  handleSelectedFiles(e.dataTransfer.files);
});

el.btnUploadCert.addEventListener("click", uploadManualCert);
el.btnStartSign.addEventListener("click", startSigning);

el.btnCopyInstallLink.addEventListener("click", async () => {
  if (!state.lastInstallUrl) return;
  try {
    await navigator.clipboard.writeText(state.lastInstallUrl);
    el.btnCopyInstallLink.textContent = "Đã sao chép liên kết";
    setTimeout(() => {
      el.btnCopyInstallLink.textContent = "Sao chép liên kết";
    }, 2000);
  } catch {
    el.btnCopyInstallLink.textContent = "Không sao chép được";
  }
});

el.btnCloseModal.addEventListener("click", () => {
  el.resultModal.hidden = true;
});

el.resultModal.addEventListener("click", (e) => {
  if (e.target === el.resultModal) {
    el.resultModal.hidden = true;
  }
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !el.resultModal.hidden) {
    el.resultModal.hidden = true;
  }
});

loadApps();

const params = new URLSearchParams(window.location.search);
const urlUdid = params.get("udid");
if (urlUdid && urlUdid.trim()) {
  switchTab("tab-udid");
  el.deviceUdid.value = urlUdid.trim();
  lookupByUdid();
} else if (params.get("error") === "udid_failed") {
  showBanner(el.certStatusBanner, "Không đọc được UDID từ hồ sơ iOS.", "error");
}
