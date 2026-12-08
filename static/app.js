/**
 * Frontend logic for Port Status Checker Dashboard.
 * Handles basic client-side validation, calling `/api/scan`,
 * rendering the results table, filtering by status, and clearing results.
 */

(() => {
  const scanForm = document.getElementById("scan-form");
  const targetInput = document.getElementById("target-input");
  const portsInput = document.getElementById("ports-input");
  const timeoutSelect = document.getElementById("timeout-select");
  const permissionCheckbox = document.getElementById("permission-checkbox");

  const scanBtn = document.getElementById("scan-btn");
  const scanBtnText = document.getElementById("scan-btn-text");
  const scanSpinner = document.getElementById("scan-spinner");
  const clearBtn = document.getElementById("clear-btn");
  const fillLocalhostBtn = document.getElementById("fill-localhost-btn");

  const errorBox = document.getElementById("error-box");
  const errorMessage = document.getElementById("error-message");

  const statTotal = document.getElementById("stat-total");
  const statOpen = document.getElementById("stat-open");
  const statClosed = document.getElementById("stat-closed");
  const statFiltered = document.getElementById("stat-filtered");

  const scanMeta = document.getElementById("scan-meta");
  const resultsTbody = document.getElementById("results-tbody");
  const filterTabs = document.querySelectorAll(".filter-tab");
  const presetChips = document.querySelectorAll(".preset-chip");

  let latestResults = [];
  let activeFilter = "ALL";

  /** Display a user-friendly validation or network error message. */
  function showError(message) {
    errorMessage.textContent = message;
    errorBox.hidden = false;
  }

  /** Hide the error banner. */
  function hideError() {
    errorBox.hidden = true;
    errorMessage.textContent = "";
  }

  /** Toggle loading state on the Scan Ports button. */
  function setLoading(isLoading) {
    scanBtn.disabled = isLoading;
    clearBtn.disabled = isLoading;
    scanSpinner.hidden = !isLoading;
    scanBtnText.textContent = isLoading ? "Scanning..." : "Scan Ports";
  }

  /** Map status string to its CSS badge class. */
  function getBadgeClass(status) {
    if (status === "OPEN") return "badge-open";
    if (status === "CLOSED") return "badge-closed";
    return "badge-filtered";
  }

  /** Render the results table based on `latestResults` and `activeFilter`. */
  function renderTable() {
    resultsTbody.innerHTML = "";

    const filtered =
      activeFilter === "ALL"
        ? latestResults
        : latestResults.filter((item) => item.status === activeFilter);

    if (latestResults.length === 0) {
      const tr = document.createElement("tr");
      tr.className = "empty-row";
      const td = document.createElement("td");
      td.colSpan = 6;
      td.innerHTML =
        'Ready to scan. Try scanning <code>127.0.0.1</code> on port <code>5000</code> (this dashboard\'s own server!) alongside common ports like <code>22, 80, 443</code>.';
      tr.appendChild(td);
      resultsTbody.appendChild(tr);
      return;
    }

    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      tr.className = "empty-row";
      const td = document.createElement("td");
      td.colSpan = 6;
      td.textContent = `No ports matched the '${activeFilter}' filter in this scan.`;
      tr.appendChild(td);
      resultsTbody.appendChild(tr);
      return;
    }

    for (const row of filtered) {
      const tr = document.createElement("tr");

      const portTd = document.createElement("td");
      portTd.className = "port-cell";
      portTd.textContent = row.port;

      const protoTd = document.createElement("td");
      protoTd.textContent = row.protocol;

      const serviceTd = document.createElement("td");
      serviceTd.textContent = row.service;

      const statusTd = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = `badge ${getBadgeClass(row.status)}`;
      badge.textContent = row.status;
      statusTd.appendChild(badge);

      const timeTd = document.createElement("td");
      timeTd.textContent = `${row.response_ms} ms`;

      const reasonTd = document.createElement("td");
      reasonTd.textContent = row.reason;

      tr.append(portTd, protoTd, serviceTd, statusTd, timeTd, reasonTd);
      resultsTbody.appendChild(tr);
    }
  }

  /** Perform basic client-side validation before calling the backend API. */
  function validateClientInputs(target, ports) {
    if (!permissionCheckbox.checked) {
      return "Please confirm that you have permission to scan the target before proceeding.";
    }
    if (!target) {
      return "Please enter a target IP address or hostname (for example: 127.0.0.1 or localhost).";
    }
    if (target.includes("://") || target.includes("/") || /\s/.test(target)) {
      return "Enter only a hostname or IP address without 'http://', paths, or spaces.";
    }
    if (!ports) {
      return "Please enter at least one port number or range (for example: 22, 80, 443).";
    }
    return null;
  }

  /** Reset results, summary statistics, filters, and errors. */
  function clearResults() {
    hideError();
    latestResults = [];
    activeFilter = "ALL";

    filterTabs.forEach((tab) => {
      tab.classList.toggle("active", tab.dataset.filter === "ALL");
    });

    statTotal.textContent = "—";
    statOpen.textContent = "—";
    statClosed.textContent = "—";
    statFiltered.textContent = "—";
    scanMeta.innerHTML =
      'Results cleared. Enter a target and click <strong>Scan Ports</strong> to begin.';

    renderTable();
  }

  /** Handle form submission and request scan from `/api/scan`. */
  async function handleScanSubmit(event) {
    event.preventDefault();
    hideError();

    const target = targetInput.value.trim();
    const ports = portsInput.value.trim();
    const timeout = parseFloat(timeoutSelect.value);

    const clientError = validateClientInputs(target, ports);
    if (clientError) {
      showError(clientError);
      return;
    }

    setLoading(true);
    scanMeta.textContent = `Scanning ${target} ... please wait.`;

    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target, ports, timeout }),
      });

      const data = await response.json();

      if (!response.ok) {
        showError(data.error || "Scan failed due to an unexpected server error.");
        scanMeta.textContent = "Scan failed. Fix the error above and try again.";
        return;
      }

      latestResults = Array.isArray(data.results) ? data.results : [];
      statTotal.textContent = data.total_ports;
      statOpen.textContent = data.open_count;
      statClosed.textContent = data.closed_count;
      statFiltered.textContent = data.filtered_count;

      scanMeta.textContent =
        `Target: ${data.target} (${data.resolved_ip}, ${data.address_family}) ` +
        `• Timeout: ${data.timeout_seconds}s • Completed in ${data.duration_ms} ms`;

      renderTable();
    } catch (err) {
      showError(
        "Could not reach the local Python server. Make sure 'python app.py' is running."
      );
      scanMeta.textContent = "Connection to backend server failed.";
    } finally {
      setLoading(false);
    }
  }

  // Event listeners
  scanForm.addEventListener("submit", handleScanSubmit);
  clearBtn.addEventListener("click", clearResults);

  fillLocalhostBtn.addEventListener("click", () => {
    targetInput.value = "127.0.0.1";
    hideError();
    targetInput.focus();
  });

  presetChips.forEach((chip) => {
    chip.addEventListener("click", () => {
      portsInput.value = chip.dataset.ports || "";
      hideError();
    });
  });

  filterTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      activeFilter = tab.dataset.filter || "ALL";
      filterTabs.forEach((t) => t.classList.toggle("active", t === tab));
      renderTable();
    });
  });
})();
