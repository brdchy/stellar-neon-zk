const contractIdVal = document.getElementById("contractIdVal");
const contractLink = document.getElementById("contractLink");
const heroExplorerLink = document.getElementById("heroExplorerLink");
const wasmHashVal = document.getElementById("wasmHashVal");
const ledgerVal = document.getElementById("ledgerVal");
const poolCountMeta = document.getElementById("poolCountMeta");
const pipelineStatus = document.getElementById("pipelineStatus");
const runSimBtn = document.getElementById("runSimBtn");
const runSimBtnText = document.getElementById("runSimBtnText");
const refreshBtn = document.getElementById("refreshBtn");
const clearLogBtn = document.getElementById("clearLogBtn");
const terminalBody = document.getElementById("terminalBody");
const ringVisualizer = document.getElementById("ringVisualizer");
const ringBadge = document.getElementById("ringBadge");
const proofMetrics = document.getElementById("proofMetrics");
const txReceipts = document.getElementById("txReceipts");
const txLinksContainer = document.getElementById("txLinksContainer");
const footerStats = document.getElementById("footerStats");

function fmtTime(iso) {
  const d = iso ? new Date(iso) : new Date();
  return d.toTimeString().slice(0, 8);
}

function appendLog(tag, text, cls = "log-sys", linkUrl = null, linkLabel = null) {
  const div = document.createElement("div");
  div.className = `log-line ${cls}`;

  const ts = document.createElement("span");
  ts.className = "log-ts";
  ts.textContent = `[${fmtTime()}] [${tag}]`;
  div.appendChild(ts);

  const msgSpan = document.createElement("span");
  msgSpan.textContent = " " + text;
  div.appendChild(msgSpan);

  if (linkUrl) {
    const sp = document.createTextNode(" ");
    const a = document.createElement("a");
    a.href = linkUrl;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = linkLabel || "View on stellar.expert ↗";
    div.appendChild(sp);
    div.appendChild(a);
  }

  terminalBody.appendChild(div);
  terminalBody.scrollTop = terminalBody.scrollHeight;
}

function resetPipeline() {
  document.querySelectorAll(".step-node").forEach((el) => {
    el.classList.remove("active", "done", "blocked", "error");
  });
  document.getElementById("step-detail-accounts").textContent = "Friendbot + 5 BLS12-381 keys";
  document.getElementById("step-detail-create_pool").textContent = "create_pool() + H_pool";
  document.getElementById("step-detail-fund_pool").textContent = "50 XLM via XLM SAC";
  document.getElementById("step-detail-zk_prove").textContent = "1-of-5 CDS OR + Audit";
  document.getElementById("step-detail-private_claim").textContent = "On-chain verify + 25 XLM";
  document.getElementById("step-detail-double_spend").textContent = "Same nullifier → Reject #8";
  document.getElementById("step-detail-selective_disclosure").textContent = "Auditor view-key decrypt";
  txLinksContainer.innerHTML = "";
  txReceipts.style.display = "none";
  proofMetrics.style.display = "none";
}

function setStepState(step, state, detailText) {
  const node = document.querySelector(`.step-node[data-step="${step}"]`);
  if (!node) return;
  node.classList.remove("active", "done", "blocked", "error");
  if (state) node.classList.add(state);
  if (detailText) {
    const det = document.getElementById(`step-detail-${step}`);
    if (det) det.textContent = detailText;
  }
}

function addTxChip(label, url) {
  txReceipts.style.display = "block";
  const a = document.createElement("a");
  a.className = "tx-chip";
  a.href = url;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  a.textContent = `${label} ↗`;
  txLinksContainer.appendChild(a);
}

function renderRing(members, matchedAlias = null) {
  ringVisualizer.innerHTML = "";
  members.forEach((m) => {
    const card = document.createElement("div");
    const isMatch = matchedAlias && m.alias === matchedAlias;
    card.className = "ring-member" + (isMatch ? " audited-match" : "");
    card.innerHTML = `
      <div class="ring-member-top">
        <span class="ring-alias">${m.alias}</span>
        <span class="ring-tag">${isMatch ? "AUDITOR DECRYPTED" : "HIDDEN (1/5)"}</span>
      </div>
      <div class="ring-pk">P_${m.index}: ${m.commitmentShort}</div>
    `;
    ringVisualizer.appendChild(card);
  });
}

let cachedRing = [];

async function loadStatus() {
  try {
    const res = await fetch("/api/status");
    const data = await res.json();
    if (!data.ok) throw new Error(data.error || "Status failed");

    const dep = data.deployment;
    contractIdVal.textContent = dep.contractId;
    contractLink.href = data.explorerUrls.contract;
    heroExplorerLink.href = data.explorerUrls.contract;

    wasmHashVal.textContent = dep.wasmHash.slice(0, 14) + "..." + dep.wasmHash.slice(-10);

    if (data.liveChain?.rpcHealthy) {
      ledgerVal.textContent = `#${data.liveChain.latestLedger.toLocaleString()} (P${data.liveChain.protocolVersion})`;
      const pools = data.liveChain.poolCount ?? 0;
      poolCountMeta.textContent = `RPC healthy · ${pools} confidential pool${pools === 1 ? "" : "s"} created`;
    } else {
      ledgerVal.textContent = "RPC Offline";
      poolCountMeta.textContent = "Retrying Soroban Testnet RPC...";
    }

    footerStats.textContent = `Simulations completed: ${data.totalSimulationsCompleted || 0}`;
  } catch (err) {
    appendLog("ERR", `Failed to fetch status: ${err.message}`, "log-err");
  }
}

function handleEvent(ev) {
  if (ev.type === "step_start") {
    pipelineStatus.textContent = `RUNNING STEP ${ev.index}/${ev.total}: ${ev.title.toUpperCase()}`;
    setStepState(ev.step, "active", "Executing...");
    appendLog(`STEP ${ev.index}/${ev.total}`, ev.title, "log-step");
    return;
  }

  if (ev.type === "log") {
    appendLog("ZK", ev.message, "log-sys");
    return;
  }

  if (ev.type === "step_done") {
    const d = ev.data || {};
    if (ev.step === "accounts") {
      cachedRing = d.ringCommitments || [];
      renderRing(cachedRing, null);
      ringBadge.textContent = "5-MEMBER ANONYMITY SET (PUBLICLY INDISTINGUISHABLE)";
      setStepState("accounts", "done", `5 keys · Bal: ${d.recipientBalanceBeforeXlm.toFixed(1)} XLM`);
      appendLog("OK", `Admin funded: ${d.adminPublicKey.slice(0, 10)}...`, "log-ok", d.adminExplorer, "Admin Account ↗");
      appendLog("OK", `Fresh Recipient funded: ${d.recipientPublicKey.slice(0, 10)}...`, "log-ok", d.recipientExplorer, "Recipient Account ↗");
      addTxChip("Recipient Wallet", d.recipientExplorer);
    } else if (ev.step === "create_pool") {
      setStepState("create_pool", "done", `Pool #${d.poolId} · Ledger ${d.ledger}`);
      appendLog("TX", `create_pool() succeeded (Pool #${d.poolId}, H_pool parity=${d.hashToG1Verified})`, "log-ok", d.explorerUrl, "Tx on stellar.expert ↗");
      addTxChip(`create_pool #${d.poolId}`, d.explorerUrl);
    } else if (ev.step === "fund_pool") {
      setStepState("fund_pool", "done", `${d.remainingBalanceXlm} XLM Locked`);
      appendLog("TX", `fund_pool() deposited ${d.depositedXlm} XLM via XLM SAC`, "log-ok", d.explorerUrl, "Tx on stellar.expert ↗");
      addTxChip(`fund_pool (${d.depositedXlm} XLM)`, d.explorerUrl);
    } else if (ev.step === "zk_prove") {
      proofMetrics.style.display = "flex";
      document.getElementById("mNullifier").textContent = d.nullifierShort;
      document.getElementById("mProofStats").textContent = `${d.proofSizeBytes} bytes / ${d.generationTimeMs} ms`;
      document.getElementById("mChallenge").textContent = d.fiatShamirChallengeShort;
      setStepState("zk_prove", "done", `${d.proofSizeBytes}B · ${d.generationTimeMs}ms`);
      appendLog("ZK", `1-of-5 CDS OR-Proof + ElGamal Audit generated (${d.proofSizeBytes} bytes in ${d.generationTimeMs}ms). Nullifier: ${d.nullifierShort}`, "log-ok");
    } else if (ev.step === "private_claim") {
      document.getElementById("mPayoutDelta").textContent = `+${d.payoutXlm} XLM (${d.recipientBalanceBeforeXlm.toFixed(2)} → ${d.recipientBalanceAfterXlm.toFixed(2)} XLM)`;
      setStepState("private_claim", "done", `+${d.payoutXlm} XLM · Ledger ${d.ledger}`);
      appendLog("TX", `claim() VERIFIED ON-CHAIN! Fresh recipient paid +${d.payoutXlm} XLM anonymously.`, "log-ok", d.explorerUrl, "Claim Tx ↗");
      addTxChip(`claim (+${d.payoutXlm} XLM)`, d.explorerUrl);
    } else if (ev.step === "double_spend") {
      document.getElementById("mDoubleSpend").textContent = "BLOCKED · Error #8 (NullifierAlreadyUsed)";
      setStepState("double_spend", "blocked", "REJECTED · Error #8");
      appendLog("SHIELD", `Double-spend attempt with fresh proof & identical nullifier REJECTED by contract: ${d.errorCode}`, "log-warn");
    } else if (ev.step === "selective_disclosure") {
      renderRing(cachedRing, d.auditorDecryptedAlias);
      ringBadge.textContent = `AUDITOR DECRYPTED: ${d.auditorDecryptedAlias} (PUBLIC: HIDDEN)`;
      document.getElementById("mAuditResult").textContent = `MATCHED ${d.auditorDecryptedAlias} (${d.auditorDecryptedCommitmentShort})`;
      setStepState("selective_disclosure", "done", `Decrypted: ${d.auditorDecryptedAlias}`);
      appendLog("AUDIT", `Compliance Auditor decrypted on-chain ElGamal handle → ${d.auditorDecryptedAlias} (${d.auditorDecryptedCommitmentShort})!`, "log-audit");
    }
    return;
  }

  if (ev.type === "complete") {
    pipelineStatus.textContent = "SIMULATION COMPLETE · ALL 7 CHECKS VERIFIED ON TESTNET";
    appendLog("DONE", `All 7 steps succeeded on Stellar Testnet (Pool #${ev.data.poolId}).`, "log-ok", ev.data.claimTx, "Inspect Private Claim ↗");
    loadStatus();
    return;
  }

  if (ev.type === "error") {
    pipelineStatus.textContent = "SIMULATION ERROR";
    appendLog("ERR", ev.message || "Unknown simulation error", "log-err");
  }
}

async function startSimulation() {
  runSimBtn.disabled = true;
  runSimBtnText.textContent = "RUNNING LIVE ON STELLAR TESTNET...";
  resetPipeline();
  ringVisualizer.innerHTML = `<div class="ring-placeholder">Provisioning ephemeral Stellar Testnet accounts &amp; BLS12-381 commitments...</div>`;
  ringBadge.textContent = "PROVISIONING...";
  appendLog("START", "Initiating live 7-step NeonZK simulation on Stellar Soroban Testnet...", "log-step");

  try {
    const res = await fetch("/api/simulate", { method: "POST" });
    if (res.status === 429) {
      const body = await res.json();
      appendLog("BUSY", body.error || "Simulation already running (HTTP 429).", "log-warn");
      pipelineStatus.textContent = "CONCURRENT RUN BLOCKED (429)";
      return;
    }
    if (!res.ok || !res.body) {
      throw new Error(`HTTP ${res.status}`);
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n");
      buffer = lines.pop() || "";
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          handleEvent(JSON.parse(trimmed));
        } catch {
          appendLog("RAW", trimmed, "log-sys");
        }
      }
    }
    if (buffer.trim()) {
      try {
        handleEvent(JSON.parse(buffer.trim()));
      } catch {}
    }
  } catch (err) {
    appendLog("ERR", `Stream failed: ${err.message}`, "log-err");
    pipelineStatus.textContent = "STREAM ERROR";
  } finally {
    runSimBtn.disabled = false;
    runSimBtnText.textContent = "LAUNCH LIVE TESTNET ZK SIMULATION";
  }
}

runSimBtn.addEventListener("click", startSimulation);
refreshBtn.addEventListener("click", loadStatus);
clearLogBtn.addEventListener("click", () => {
  terminalBody.innerHTML = "";
  appendLog("SYS", "Console cleared.", "log-sys");
});

loadStatus();
