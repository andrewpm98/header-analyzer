(() => {
  "use strict";

  const CIRCUMFERENCE = 301.6;

  const els = {
    urlInput: document.getElementById("url-input"),
    analyzeBtn: document.getElementById("analyze-btn"),
    inputError: document.getElementById("input-error"),
    loadingSection: document.getElementById("loading-section"),
    loadingText: document.getElementById("loading-text"),
    resultsSection: document.getElementById("results-section"),
    scoreRing: document.getElementById("score-ring"),
    scoreNumber: document.getElementById("score-number"),
    scoreLabel: document.getElementById("score-label"),
    scoreGrade: document.getElementById("score-grade"),
    summaryText: document.getElementById("summary-text"),
    scanCaption: document.getElementById("scan-caption"),
    downloadBtn: document.getElementById("download-btn"),
    findingsGroups: document.getElementById("findings-groups"),
    resetBtn: document.getElementById("reset-btn"),
  };

  const GROUP_ORDER = ["alta", "media", "baja", "informativa"];
  const GROUP_LABELS = { alta: "Alta", media: "Media", baja: "Baja", informativa: "Informativa" };

  const state = {
    phase: "idle", // idle | loading | results
    expandedIds: new Set(),
    downloadState: "idle", // idle | generating | done
    lastScannedUrl: null,
    lastResult: null,
  };

  function normalizeUrl(raw) {
    const trimmed = (raw || "").trim();
    if (!trimmed) return { valid: false };
    const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    try {
      const parsed = new URL(withScheme);
      return { valid: true, url: withScheme, host: parsed.hostname };
    } catch (e) {
      return { valid: false };
    }
  }

  function showInputError(message) {
    els.inputError.textContent = message;
    els.inputError.hidden = false;
    els.urlInput.classList.add("invalid");
  }

  function clearInputError() {
    els.inputError.hidden = true;
    els.urlInput.classList.remove("invalid");
  }

  function setAnalyzing(isAnalyzing) {
    els.analyzeBtn.disabled = isAnalyzing;
    els.analyzeBtn.textContent = isAnalyzing ? "Analizando…" : "Analizar";
  }

  function scoreTier(score) {
    if (score >= 80) return { cls: "tier-good", label: "Bien protegido" };
    if (score >= 50) return { cls: "tier-mid", label: "Protección moderada" };
    return { cls: "tier-bad", label: "Protección débil" };
  }

  function buildSummaryText(counts) {
    const alta = counts.alta || 0;
    const media = counts.media || 0;
    if (alta === 0 && media === 0) {
      return "No se han detectado incidencias de severidad alta o media en las cabeceras evaluadas.";
    }
    return `${alta} hallazgo${alta === 1 ? "" : "s"} de severidad alta y ${media} de media requieren atención antes de producción.`;
  }

  function renderGroups(groups) {
    els.findingsGroups.innerHTML = "";
    const bySeverity = Object.fromEntries(groups.map((g) => [g.severity, g]));

    for (const sev of GROUP_ORDER) {
      const group = bySeverity[sev];
      if (!group || group.items.length === 0) continue;

      const groupEl = document.createElement("div");
      groupEl.className = "finding-group";
      groupEl.dataset.severity = sev;

      const header = document.createElement("div");
      header.className = "finding-group-header";
      header.innerHTML = `
        <div class="finding-group-dot"></div>
        <span class="finding-group-label">${GROUP_LABELS[sev]}</span>
        <span class="finding-group-count">(${group.items.length})</span>
      `;
      groupEl.appendChild(header);

      const list = document.createElement("div");
      list.className = "finding-list";

      for (const item of group.items) {
        const expanded = state.expandedIds.has(item.id);
        const card = document.createElement("div");
        card.className = "finding-card";
        card.dataset.severity = sev;
        card.innerHTML = `
          <div class="finding-card-top">
            <span class="finding-card-header">${escapeHtml(item.header)}</span>
            <span class="finding-card-chevron">${expanded ? "▲" : "▼"}</span>
          </div>
          <div class="finding-card-description">${escapeHtml(item.description)}</div>
          ${expanded
            ? `<div class="finding-card-expanded"><strong>Recomendación: </strong>${escapeHtml(item.recommendation)}</div>`
            : ""}
        `;
        card.addEventListener("click", () => {
          if (state.expandedIds.has(item.id)) {
            state.expandedIds.delete(item.id);
          } else {
            state.expandedIds.add(item.id);
          }
          renderGroups(state.lastResult.groups);
        });
        list.appendChild(card);
      }

      groupEl.appendChild(list);
      els.findingsGroups.appendChild(groupEl);
    }
  }

  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
  }

  function renderResults(result) {
    state.lastResult = result;
    state.expandedIds = new Set();

    const tier = scoreTier(result.score);

    els.scoreNumber.textContent = result.score;
    els.scoreLabel.textContent = tier.label;
    els.scoreLabel.className = `score-label ${tier.cls}`;
    els.scoreGrade.textContent = `grado ${result.grade}`;
    els.summaryText.textContent = buildSummaryText(result.severityCounts);
    els.scanCaption.textContent = `${result.host} · analizado ahora`;

    renderGroups(result.groups);

    // Anima el anillo de progreso desde 0 tras el pintado inicial.
    els.scoreRing.style.stroke = "";
    els.scoreRing.setAttribute("stroke-dashoffset", String(CIRCUMFERENCE));
    els.scoreRing.style.stroke = tierStrokeColor(tier.cls);
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        const offset = CIRCUMFERENCE * (1 - result.score / 100);
        els.scoreRing.setAttribute("stroke-dashoffset", String(offset));
      });
    });
  }

  function tierStrokeColor(cls) {
    if (cls === "tier-good") return "oklch(75% 0.16 165)";
    if (cls === "tier-mid") return "oklch(72% 0.15 55)";
    return "oklch(65% 0.19 25)";
  }

  function setPhase(phase) {
    state.phase = phase;
    els.loadingSection.hidden = phase !== "loading";
    els.resultsSection.hidden = phase !== "results";
  }

  async function onAnalyze() {
    if (state.phase === "loading") return;

    const { valid, url, host } = normalizeUrl(els.urlInput.value);
    if (!valid) {
      showInputError("Introduce una URL válida, por ejemplo: https://ejemplo.com");
      return;
    }
    clearInputError();

    state.lastScannedUrl = url;
    setPhase("loading");
    setAnalyzing(true);
    els.loadingText.textContent = `Analizando ${host}…`;

    try {
      const resp = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });
      const data = await resp.json();

      if (!data.success) {
        setPhase("idle");
        showInputError(data.error || "No se pudo completar el análisis.");
        return;
      }

      setPhase("results");
      renderResults(data);
    } catch (err) {
      setPhase("idle");
      showInputError("No se pudo contactar con el servidor. Inténtalo de nuevo.");
    } finally {
      setAnalyzing(false);
    }
  }

  async function onDownload() {
    if (state.downloadState !== "idle" || !state.lastScannedUrl) return;

    state.downloadState = "generating";
    els.downloadBtn.disabled = true;
    els.downloadBtn.textContent = "Generando…";
    els.downloadBtn.classList.remove("done");

    try {
      const resp = await fetch("/api/report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: state.lastScannedUrl }),
      });

      if (!resp.ok) throw new Error("report generation failed");

      const blob = await resp.blob();
      const disposition = resp.headers.get("Content-Disposition") || "";
      const match = disposition.match(/filename="?([^"]+)"?/);
      const filename = match ? match[1] : "informe.docx";

      const blobUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = blobUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(blobUrl);

      state.downloadState = "done";
      els.downloadBtn.textContent = "Descargado ✓";
      els.downloadBtn.classList.add("done");
      els.downloadBtn.disabled = false;

      setTimeout(() => {
        state.downloadState = "idle";
        els.downloadBtn.textContent = "Descargar informe (.docx)";
        els.downloadBtn.classList.remove("done");
      }, 2400);
    } catch (err) {
      state.downloadState = "idle";
      els.downloadBtn.disabled = false;
      els.downloadBtn.textContent = "Descargar informe (.docx)";
    }
  }

  function onReset() {
    setPhase("idle");
    state.downloadState = "idle";
    els.downloadBtn.textContent = "Descargar informe (.docx)";
    els.downloadBtn.classList.remove("done");
    clearInputError();
  }

  els.analyzeBtn.addEventListener("click", onAnalyze);
  els.urlInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") onAnalyze();
  });
  els.urlInput.addEventListener("input", clearInputError);
  els.downloadBtn.addEventListener("click", onDownload);
  els.resetBtn.addEventListener("click", onReset);
})();
