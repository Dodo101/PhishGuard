const $ = (id) => document.getElementById(id);

const suspiciousTLDs = new Set(["xyz", "top", "click", "work", "zip", "mov", "cam", "tk", "gq"]);
const shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "is.gd", "s.id"];

function safeParseUrl(raw) {
  let s = (raw || "").trim();
  if (!s) return null;
  if (!/^https?:\/\//i.test(s)) s = "https://" + s;
  try { return new URL(s); } catch { return null; }
}

function isIPv4(host) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
}

function analyze(urlStr) {
  const u = safeParseUrl(urlStr);
  if (!u) return { error: "Invalid URL. Example: https://example.com/login" };

  const host = u.hostname.toLowerCase();
  const tld = host.split(".").pop();

  let score = 0;
  const reasons = [];

  // Brand impersonation check (CRITICAL)
  const brands = ["paypal", "google", "instagram", "facebook", "apple", "microsoft", "amazon"];

  brands.forEach(brand => {
    if (host.includes(brand) && !host.endsWith(brand + ".com")) {
      score = Math.max(score, 75); // force high risk
      reasons.push(`Possible brand impersonation: contains "${brand}" but not official domain.`);
    }
  });

  if (u.protocol !== "https:") {
    score += 25;
    reasons.push("Not using HTTPS (data can be intercepted).");
  }

  if (isIPv4(host)) {
    score += 30;
    reasons.push("Uses an IP address instead of a domain (common in phishing).");
  }

  if (suspiciousTLDs.has(tld)) {
    score += 15;
    reasons.push(`Suspicious top-level domain: .${tld}`);
  }

  const parts = host.split(".");
  if (parts.length >= 4) {
    score += 12;
    reasons.push("Many subdomains (can hide the real domain).");
  }

  if (u.href.length > 80) {
    score += 8;
    reasons.push("Very long URL (often used to confuse users).");
  }

  if (u.href.includes("@")) {
    score += 18;
    reasons.push("Contains '@' in URL (can redirect users unexpectedly).");
  }

  if (shorteners.includes(host)) {
    score += 20;
    reasons.push("Link shortener detected (hides destination).");
  }

  if (score > 100) score = 100;

  let verdict = "Low risk";
  if (score >= 70) verdict = "High risk ⚠️";
  else if (score >= 40) verdict = "Medium risk";

  return {
    score,
    verdict,
    reasons,
    parsed: {
      normalized: u.href,
      protocol: u.protocol,
      host: u.hostname,
      path: u.pathname,
      query: u.search
    }
  };
}

function render(result) {
  // Progress bar
const bar = $("bar");
if (bar) {
  bar.style.width = `${result.score}%`;
  if (result.score >= 70) bar.style.background = "red";
  else if (result.score >= 40) bar.style.background = "orange";
  else bar.style.background = "lime";
}

  $("out").classList.remove("hidden");
  $("reasons").innerHTML = "";

  // Error case
  if (result.error) {
    $("score").innerText = "—";
    $("verdict").innerText = result.error;
    $("parsed").innerText = "";
    return;
  }

  // Score
  $("score").innerText = `${result.score}/100`;

  const scoreEl = $("score");
  const verdictEl = $("verdict");

  if (result.score >= 70) {
    scoreEl.style.color = "red";
    verdictEl.style.color = "red";
  } else if (result.score >= 40) {
    scoreEl.style.color = "orange";
    verdictEl.style.color = "orange";
  } else {
    scoreEl.style.color = "lime";
    verdictEl.style.color = "lime";
  }

  verdictEl.innerText = result.verdict;

  // Reasons
  if (result.reasons.length === 0) {
    const li = document.createElement("li");
    li.textContent = "No obvious red flags found (still double-check the domain).";
    $("reasons").appendChild(li);
  } else {
    result.reasons.forEach(r => {
      const li = document.createElement("li");
      li.textContent = r;
      $("reasons").appendChild(li);
    });
  }
const d = $("domain");
if (d) {
  d.innerText = result.parsed.host;

  d.classList.remove("domain-high", "domain-medium", "domain-low");

  if (result.score >= 70) d.classList.add("domain-high");
  else if (result.score >= 40) d.classList.add("domain-medium");
  else d.classList.add("domain-low");
}
// SSL fetch (from backend)
const sslBox = $("ssl");
if (sslBox) {
  sslBox.innerText = "Checking SSL…";

  fetch(`http://localhost:5050/api/ssl?host=${encodeURIComponent(result.parsed.host)}`)
    .then(r => r.json())
    .then(data => {
      if (data.error) {
        sslBox.innerText = `SSL error: ${data.error}${data.details ? " - " + data.details : ""}`;
        return;
      }

      // Provider (Let's Encrypt vs others)
      const issuerOrg = (data.issuer && (data.issuer.O || data.issuer.o)) ? (data.issuer.O || data.issuer.o) : "Unknown CA";
      const issuerCN  = (data.issuer && (data.issuer.CN || data.issuer.cn)) ? (data.issuer.CN || data.issuer.cn) : "";

      let provider = issuerOrg;
      const issuerText = `${issuerOrg} ${issuerCN}`.toLowerCase();
      if (issuerText.includes("let's encrypt") || issuerText.includes("lets encrypt") || issuerText.includes("isrg")) {
        provider = "Let's Encrypt";
      }

      const statusTR = data.expired ? "❌ Süresi dolmuş" : "✅ Geçerli";
      const daysLeftTR = (typeof data.days_left === "number") ? `(${data.days_left} gün kaldı)` : "";

      sslBox.innerText =
        `SSL Sağlayıcı: ${provider}\n` +
        `Durum: ${statusTR} ${daysLeftTR}\n` +
        `Başlangıç: ${data.valid_from}\n` +
        `Bitiş:     ${data.valid_to}`;
    })
    .catch(err => {
      sslBox.innerText = "SSL fetch failed: " + err.message;
    });
}

  // Parsed info
  $("parsed").innerText = JSON.stringify(result.parsed, null, 2);
}

$("analyzeBtn").addEventListener("click", () => {
  render(analyze($("urlInput").value));
});

$("urlInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") render(analyze($("urlInput").value));
});
