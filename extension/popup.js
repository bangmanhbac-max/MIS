const API_BASE = "http://127.0.0.1:8000";

const urlInput = document.getElementById("url-input");
const scanBtn = document.getElementById("scan-btn");
const apiStatusEl = document.getElementById("api-status");
const resultPanel = document.getElementById("result-panel");
const offlinePanel = document.getElementById("offline-panel");
const verdictCard = document.getElementById("verdict-card");
const verdictTitle = document.getElementById("verdict-title");
const riskScore = document.getElementById("risk-score");
const gaugeFill = document.getElementById("gauge-fill");
const aiProb = document.getElementById("ai-prob");
const unicodeGate = document.getElementById("unicode-gate");
const opticalDiff = document.getElementById("optical-diff");
const latencyMs = document.getElementById("latency-ms");
const domainRaw = document.getElementById("domain-raw");
const domainSkel = document.getElementById("domain-skel");
const anomaliesCard = document.getElementById("anomalies-card");
const anomaliesList = document.getElementById("anomalies-list");
const xrayCard = document.getElementById("xray-card");
const xrayList = document.getElementById("xray-list");

function setApiOnline(isOnline, modelName = "") {
  apiStatusEl.classList.remove("status-checking", "status-online", "status-offline");
  if (isOnline) {
    apiStatusEl.classList.add("status-online");
    apiStatusEl.textContent = "AI ONLINE";
    offlinePanel.classList.add("hidden");
  } else {
    apiStatusEl.classList.add("status-offline");
    apiStatusEl.textContent = "OFFLINE";
    resultPanel.classList.add("hidden");
    offlinePanel.classList.remove("hidden");
  }
}

function renderPrediction(data) {
  resultPanel.classList.remove("hidden");
  offlinePanel.classList.add("hidden");

  verdictCard.classList.remove("state-safe", "state-warn", "state-danger");
  if (data.verdict === "PHISHING") {
    verdictCard.classList.add("state-danger");
    verdictTitle.textContent = "NGUY HIEM (PHISHING)";
    verdictTitle.style.color = "#ef4444";
    riskScore.style.color = "#ef4444";
    gaugeFill.style.backgroundColor = "#ef4444";
  } else if (data.verdict === "SUSPICIOUS") {
    verdictCard.classList.add("state-warn");
    verdictTitle.textContent = "NGHI NGO (CAN CHU Y)";
    verdictTitle.style.color = "#f59e0b";
    riskScore.style.color = "#f59e0b";
    gaugeFill.style.backgroundColor = "#f59e0b";
  } else {
    verdictCard.classList.add("state-safe");
    verdictTitle.textContent = "AN TOAN (BENIGN)";
    verdictTitle.style.color = "#10b981";
    riskScore.style.color = "#10b981";
    gaugeFill.style.backgroundColor = "#10b981";
  }

  const pct = Math.min(100, Math.max(0, Number(data.risk_percent || 0)));
  riskScore.textContent = `${pct.toFixed(1)}%`;
  gaugeFill.style.width = `${pct}%`;

  aiProb.textContent = `${(data.ai_probability * 100).toFixed(2)}%`;
  unicodeGate.textContent = data.unicode_gate === 1 ? "BAT (CO DAU HIEU)" : "SACH (0)";
  unicodeGate.style.color = data.unicode_gate === 1 ? "#ef4444" : "#10b981";
  if (data.is_brand_spoof && data.optical_pixel_similarity > 0) {
    opticalDiff.textContent = `${(data.optical_pixel_similarity * 100).toFixed(1)}% (${data.spoofed_brand})`;
    opticalDiff.style.color = "#ef4444";
  } else if (data.verified_brand) {
    opticalDiff.textContent = `Chinh chu (${data.verified_brand})`;
    opticalDiff.style.color = "#10b981";
  } else {
    opticalDiff.textContent = `Lech ${data.optical_discrepancy}`;
    opticalDiff.style.color = "#f1f5f9";
  }
  latencyMs.textContent = `${data.latency_ms} ms`;

  domainRaw.textContent = data.domain_raw || "--";
  domainSkel.textContent = data.domain_skeleton || "--";

  anomaliesList.innerHTML = "";
  if (Array.isArray(data.anomalies) && data.anomalies.length > 0) {
    anomaliesCard.classList.remove("hidden");
    data.anomalies.forEach((msg) => {
      const li = document.createElement("li");
      li.textContent = msg;
      anomaliesList.appendChild(li);
    });
  } else {
    anomaliesCard.classList.add("hidden");
  }

  xrayList.innerHTML = "";
  if (Array.isArray(data.xray_chars) && data.xray_chars.length > 0) {
    xrayCard.classList.remove("hidden");
    data.xray_chars.forEach((item) => {
      const box = document.createElement("div");
      box.className = "xray-item";
      const topDiv = document.createElement("div");
      topDiv.className = "xray-top";
      const leftSpan = document.createElement("span");
      leftSpan.textContent = `VT #${item.pos}: '${item.char}' (${item.script})`;
      const rightSpan = document.createElement("span");
      rightSpan.textContent = item.unicode;
      topDiv.appendChild(leftSpan);
      topDiv.appendChild(rightSpan);

      const bitsDiv = document.createElement("div");
      bitsDiv.className = "xray-bits";
      bitsDiv.textContent = `UTF-8 Hex: ${item.utf8_hex} | Bits: ${item.binary}`;

      box.appendChild(topDiv);
      box.appendChild(bitsDiv);
      xrayList.appendChild(box);
    });
  } else {
    xrayCard.classList.add("hidden");
  }
}

async function analyzeUrl(url) {
  if (!url || !url.trim()) return;
  try {
    const resp = await fetch(`${API_BASE}/predict`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: url.trim() })
    });
    if (!resp.ok) throw new Error("API error");
    const data = await resp.json();
    setApiOnline(true);
    renderPrediction(data);
  } catch (err) {
    setApiOnline(false);
  }
}

scanBtn.addEventListener("click", () => analyzeUrl(urlInput.value));
urlInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") analyzeUrl(urlInput.value);
});

document.querySelectorAll(".pill-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const sampleUrl = btn.getAttribute("data-url");
    urlInput.value = sampleUrl;
    analyzeUrl(sampleUrl);
  });
});

document.addEventListener("DOMContentLoaded", async () => {
  try {
    const healthResp = await fetch(`${API_BASE}/health`);
    if (healthResp.ok) {
      setApiOnline(true);
    } else {
      setApiOnline(false);
    }
  } catch (err) {
    setApiOnline(false);
  }

  if (chrome && chrome.tabs) {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs && tabs[0] && tabs[0].url) {
        const activeUrl = tabs[0].url;
        urlInput.value = activeUrl;
        if (activeUrl.startsWith("http://") || activeUrl.startsWith("https://")) {
          analyzeUrl(activeUrl);
        }
      }
    });
  }
});
