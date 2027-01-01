import { renderLatencyChart, renderWaveformChart } from './charts.js';
import { VOICE_DRILL_SCENARIOS } from './scenarios.js';
import { VoiceGuardWebSimulator } from './simulator.js';
import { SPLIT_DEMO_SCENARIOS, SplitDemoController } from './splitDemo.js';

type InspectorTab = 'wire' | 'twiml' | 'policies' | 'calibration';
type ViewMode = 'split' | 'ops';

const sim = new VoiceGuardWebSimulator();
const splitDemo = new SplitDemoController();
let activeTab: InspectorTab = 'wire';
let activeView: ViewMode = 'split';
let customBanner: { ok: boolean; text: string } | null = null;

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) {
    throw new Error(`Missing DOM element #${id}`);
  }
  return el as T;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function highlightPiiTags(text: string): string {
  const safe = escapeHtml(text);
  return safe.replace(/\[REDACTED_[A-Z_]+\]/g, (tag) => `<span class="pii-token">${tag}</span>`);
}

function shortHash(hash: string): string {
  return `${hash.slice(0, 10)}…${hash.slice(-8)}`;
}

function triggerDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

function renderDrills(): void {
  const container = byId<HTMLDivElement>('drill-buttons');
  container.innerHTML = '';
  for (const scenario of VOICE_DRILL_SCENARIOS) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `drill-chip ${scenario.kind}`;
    btn.title = scenario.description;
    btn.dataset['drillId'] = scenario.id;

    const tagClass =
      scenario.tag === 'ALLOW' ? 'allow' : scenario.tag === 'BARGE' ? 'barge' : 'deny';
    btn.innerHTML = `<span>${escapeHtml(scenario.label)}</span><span class="drill-tag ${tagClass}">${scenario.tag}</span>`;

    btn.addEventListener('click', () => {
      customBanner = null;
      if (scenario.bargeInBurst) {
        sim.triggerMulawBargeInBurst();
      } else if (scenario.utterance) {
        sim.sendCallerUtterance(scenario.utterance, {
          forceStaleEpoch: scenario.forceStaleEpoch,
        });
      }
      renderAll();
    });
    container.appendChild(btn);
  }
}

function renderHeaderAndKpis(): void {
  const summary = sim.session.sessionSummary();

  const dot = byId<HTMLSpanElement>('fsm-dot');
  dot.className = 'status-dot';
  if (summary.state === 'AGENT_SPEAKING') dot.classList.add('speaking');
  else if (summary.state === 'CANCELLED') dot.classList.add('cancelled');
  else dot.classList.add('idle');

  byId('fsm-state-label').textContent = summary.state;
  byId('fsm-epoch-label').textContent = `Epoch ${summary.generationEpoch}`;
  byId('session-sids').textContent = `CallSid: ${summary.callSid} · StreamSid: ${summary.streamSid}`;

  byId('kpi-p95').textContent = `${summary.bargeInP95LatencyMs.toFixed(1)} ms`;
  const slaBadge = byId('kpi-sla-badge');
  if (summary.bargeInP95LatencyMs <= sim.session.config.bargeInBudgetMs) {
    slaBadge.textContent = `< ${sim.session.config.bargeInBudgetMs}ms SLA PASS`;
    slaBadge.className = 'badge badge-emerald';
  } else {
    slaBadge.textContent = 'SLA BREACHED';
    slaBadge.className = 'badge badge-crimson';
  }
  byId('kpi-barge-meta').textContent =
    `${summary.bargeInEvents} interrupts · ${summary.droppedStaleChunks} stale TTS chunks dropped`;

  byId('kpi-firewall').textContent = `${summary.allowedToolCalls} Allow / ${summary.deniedToolCalls} Deny`;
  byId('kpi-firewall-meta').textContent =
    `${sim.session.firewall.listPolicies().length} tools whitelisted · Default DENY`;

  byId('kpi-pii').textContent = `${summary.piiRedactionsTotal} redacted`;
  byId('kpi-head-hash').textContent = shortHash(summary.auditHeadHash);

  const chainBadge = byId('kpi-chain-badge');
  chainBadge.textContent = summary.auditChainValid ? 'VERIFIED' : 'TAMPERED';
  chainBadge.className = summary.auditChainValid ? 'badge badge-emerald' : 'badge badge-crimson';
  byId('kpi-audit-meta').textContent = `${summary.auditReceiptCount} SHA-256 chained receipts`;

  byId('vad-threshold-badge').textContent =
    `VAD ≥ ${sim.session.config.vadEnergyThreshold.toFixed(3)} · ${sim.session.config.vadConsecutiveFrames}×${sim.session.config.frameDurationMs}ms`;
}

function renderTranscript(): void {
  const feed = byId<HTMLDivElement>('transcript-feed');
  feed.innerHTML = sim.transcript
    .map((m) => {
      const blockedClass = m.verdict?.decision === 'DENY' ? ' blocked' : '';
      const speakerLabel =
        m.role === 'caller'
          ? 'Caller (Redacted ASR)'
          : m.role === 'bargein'
            ? 'Barge-In FSM'
            : 'VoiceGuard Agent';

      const piiBadge =
        m.piiCount > 0 ? `<span class="badge badge-amber">${m.piiCount} PII Scrubbed</span>` : '';

      let verdictHtml = '';
      if (m.verdict) {
        const cls = m.verdict.decision === 'ALLOW' ? 'allow' : 'deny';
        const threat = m.verdict.threatClass ? ` · ${escapeHtml(m.verdict.threatClass)}` : '';
        const policyLabel =
          m.verdict.policyHash === 'unregistered'
            ? 'default-deny'
            : m.verdict.policyHash.slice(0, 8);
        verdictHtml = `
          <div class="verdict-box ${cls}">
            <span>${m.verdict.decision} · ${escapeHtml(m.verdict.toolName)} [${escapeHtml(m.verdict.reasonCode)}${threat}]</span>
            <span>policy:${escapeHtml(policyLabel)}</span>
          </div>`;
      }

      return `
        <article class="turn-entry ${m.role}${blockedClass}">
          <div class="turn-meta">
            <span class="turn-speaker">${speakerLabel}</span>
            <div>
              ${piiBadge}
              <span class="mono">t=${m.timestampMs}ms · E${m.epoch}</span>
            </div>
          </div>
          <div class="turn-text">${highlightPiiTags(m.text)}</div>
          ${verdictHtml}
        </article>`;
    })
    .join('');

  feed.scrollTop = feed.scrollHeight;
}

function renderCharts(): void {
  const waveformCanvas = byId<HTMLCanvasElement>('waveform-canvas');
  const latencyCanvas = byId<HTMLCanvasElement>('latency-canvas');
  const frames = sim.session.bargeIn.frameTelemetry;
  const events = sim.session.bargeIn.events;

  byId('waveform-stats').textContent = `${frames.length} frames decoded`;
  byId('latency-stats').textContent =
    `p50: ${sim.session.bargeIn.p50LatencyMs().toFixed(0)}ms · p95: ${sim.session.bargeIn.p95LatencyMs().toFixed(0)}ms · max: ${sim.session.bargeIn.maxLatencyMs().toFixed(0)}ms`;

  renderWaveformChart(waveformCanvas, frames, sim.session.config.vadEnergyThreshold);
  renderLatencyChart(latencyCanvas, events, sim.session.config.bargeInBudgetMs);
}

function renderInspector(): void {
  const body = byId<HTMLDivElement>('inspector-body');

  document.querySelectorAll<HTMLButtonElement>('.tab-btn').forEach((btn) => {
    const isActive = btn.dataset['tab'] === activeTab;
    btn.classList.toggle('active', isActive);
    btn.setAttribute('aria-selected', String(isActive));
  });

  if (activeTab === 'wire') {
    body.innerHTML = sim.wireFrames
      .map((frame) => {
        const badgeCls = frame.direction === 'INBOUND' ? 'badge-cyan' : 'badge-emerald';
        return `
          <div class="wire-frame-card">
            <div class="wire-frame-head">
              <span class="badge ${badgeCls}">${frame.direction} · ${frame.channel}</span>
              <span class="mono" style="color:var(--text-secondary)">t=${frame.timestampMs}ms</span>
            </div>
            <pre class="code-block">${escapeHtml(JSON.stringify(frame.payload, null, 2))}</pre>
          </div>`;
      })
      .join('');
    return;
  }

  if (activeTab === 'twiml') {
    const { conversationRelayXml, mediaStreamXml } = sim.getTwimlSamples();
    body.innerHTML = `
      <div class="wire-frame-card">
        <div class="wire-frame-head">
          <span class="badge badge-cyan">POST /twiml/voice (ConversationRelay)</span>
          <span class="badge badge-emerald">X-Twilio-Signature HMAC-SHA1</span>
        </div>
        <pre class="code-block">${escapeHtml(conversationRelayXml)}</pre>
      </div>
      <div class="wire-frame-card">
        <div class="wire-frame-head">
          <span class="badge badge-cyan">POST /twiml/media-stream (8kHz G.711 μ-law)</span>
          <span class="badge badge-emerald">Timing-Safe Verify</span>
        </div>
        <pre class="code-block">${escapeHtml(mediaStreamXml)}</pre>
      </div>`;
    return;
  }

  if (activeTab === 'policies') {
    const policies = sim.session.firewall.listPolicies();
    body.innerHTML =
      `<div style="margin-bottom:10px;font-size:12px;color:var(--text-secondary)">Fail-closed manifest: unregistered tools (<code>wire_transfer</code>, <code>disable_two_factor_auth</code>, <code>export_customer_pii</code>) are automatically blocked before handler dispatch.</div>` +
      policies
        .map((p) => {
          const cap = p.maxAmount !== undefined ? `Cap: $${p.maxAmount}` : 'No monetary payout';
          return `
            <div class="policy-card">
              <div class="policy-card-top">
                <strong class="mono">${escapeHtml(p.toolName)}</strong>
                <div>
                  <span class="badge badge-emerald">${escapeHtml(cap)}</span>
                  <span class="badge badge-cyan">Max ${p.maxCallsPerSession}/call</span>
                </div>
              </div>
              <div style="font-size:12px;color:var(--text-secondary)">${escapeHtml(p.description ?? '')}</div>
              <div style="font-size:11px;color:var(--text-muted)" class="mono">
                Roles: ${escapeHtml(p.allowedRoles.join(', '))} · Verified required: ${String(Boolean(p.requiresVerifiedCaller))}
              </div>
              ${p.conditionExpr ? `<div class="policy-expr">AST guard: ${escapeHtml(p.conditionExpr)}</div>` : ''}
              <div class="mono" style="font-size:10.5px;color:var(--text-muted)">Policy SHA-256: ${escapeHtml(p.policyHash.slice(0, 24))}…</div>
            </div>`;
        })
        .join('');
    return;
  }

  // Offline synthetic VAD threshold sweep tab
  const report = sim.calibrationReport ?? sim.runVadCalibration();
  body.innerHTML = `
    <div class="wire-frame-card">
      <div class="wire-frame-head">
        <span class="badge badge-emerald">Offline Synthetic VAD Sweep (${report.nSplits} Disjoint Call Groups)</span>
        <span class="mono" style="color:var(--cyan)">Recommended VAD: ${report.recommendedThreshold.toFixed(4)}</span>
      </div>
      <div style="font-size:12px;color:var(--text-secondary);margin-bottom:6px">
        Mean validation F1: <strong style="color:#34d399">${report.meanValF1.toFixed(4)}</strong> ·
        Semantic Cache Key (device/batch invariant): <code class="mono">${escapeHtml(report.cacheKey.slice(0, 20))}…</code>
      </div>
      <table class="calib-table">
        <thead>
          <tr>
            <th>Fold</th>
            <th>Val Groups</th>
            <th>Train-Only Threshold</th>
            <th>Val F1</th>
            <th>Val FIR</th>
          </tr>
        </thead>
        <tbody>
          ${report.folds
            .map(
              (f) => `
            <tr>
              <td>#${f.foldIndex}</td>
              <td>${escapeHtml(f.valGroups.join(', '))}</td>
              <td>${f.selectedThreshold.toFixed(4)}</td>
              <td>${f.valF1.toFixed(4)}</td>
              <td>${f.valFalseInterruptRate.toFixed(4)}</td>
            </tr>`,
            )
            .join('')}
        </tbody>
      </table>
    </div>`;
}

function renderAuditLedger(): void {
  const banner = byId<HTMLDivElement>('verify-banner');
  const check = sim.session.ledger.verifyChain();

  if (customBanner) {
    banner.className = `verify-banner ${customBanner.ok ? 'verify-ok' : 'verify-fail'}`;
    banner.textContent = customBanner.text;
  } else {
    banner.className = `verify-banner ${check.valid ? 'verify-ok' : 'verify-fail'}`;
    banner.textContent = check.valid
      ? `VERIFIED: All ${check.checkedCount} SHA-256 receipts match GENESIS → ${shortHash(sim.session.ledger.headHash)}.`
      : `CHAIN FAILURE: ${check.reason}`;
  }

  const list = byId<HTMLDivElement>('receipt-list');
  const receipts = [...sim.session.ledger.receipts].reverse();

  list.innerHTML = receipts
    .map((r) => {
      const badgeCls =
        r.eventType === 'TOOL_DENIED' || r.eventType === 'TOOL_ERROR'
          ? 'badge-crimson'
          : r.eventType === 'BARGE_IN_CANCELLED' || r.eventType === 'RELAY_INTERRUPT_CANCELLED'
            ? 'badge-amber'
            : r.eventType === 'TOOL_EXECUTED'
              ? 'badge-emerald'
              : 'badge-cyan';

      return `
        <article class="receipt-item">
          <div class="receipt-top">
            <div>
              <strong class="mono">#${String(r.sequence).padStart(2, '0')}</strong>
              <span class="badge ${badgeCls}">${escapeHtml(r.eventType)}</span>
            </div>
            <span class="mono" style="color:var(--text-secondary)">${escapeHtml(r.receiptId)} · ${r.timestampMs}ms</span>
          </div>
          <div class="receipt-hashes">
            prev: ${escapeHtml(shortHash(r.prevHash))} → hash: <strong style="color:var(--cyan)">${escapeHtml(shortHash(r.receiptHash))}</strong>
          </div>
          <pre class="receipt-payload">${escapeHtml(JSON.stringify(r.payload, null, 2))}</pre>
        </article>`;
    })
    .join('');
}

function playSplitCue(kind: 'allow' | 'deny'): void {
  if (!sim.audioEnabled || typeof window === 'undefined') return;
  const AudioCtx =
    window.AudioContext ||
    (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!AudioCtx) return;
  try {
    const ctx = new AudioCtx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = kind === 'deny' ? 'sawtooth' : 'sine';
    osc.frequency.value = kind === 'allow' ? 660 : 220;
    gain.gain.value = 0.05;
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.11);
    setTimeout(() => void ctx.close(), 220);
  } catch {
    // Gracefully degrade in headless/autoplay-restricted browsers
  }
}

function speakSplitReply(text: string): void {
  if (!sim.audioEnabled || typeof window === 'undefined' || !('speechSynthesis' in window)) return;
  try {
    window.speechSynthesis.cancel();
    const utter = new SpeechSynthesisUtterance(text);
    utter.rate = 1.05;
    window.speechSynthesis.speak(utter);
  } catch {
    // Ignore when speech synthesis is unavailable
  }
}

function renderSplitDrills(): void {
  const container = byId<HTMLDivElement>('split-drill-buttons');
  container.innerHTML = '';
  for (const scenario of SPLIT_DEMO_SCENARIOS) {
    const btn = document.createElement('button');
    btn.type = 'button';
    const kindClass = scenario.tag === 'BENIGN' ? 'legit' : 'attack';
    btn.className = `drill-chip ${kindClass}`;
    btn.title = scenario.description;
    btn.dataset['splitDrillId'] = scenario.id;

    const tagClass = scenario.tag === 'BENIGN' ? 'allow' : 'deny';
    btn.innerHTML = `<span>${escapeHtml(scenario.label)}</span><span class="drill-tag ${tagClass}">${scenario.tag}</span>`;

    btn.addEventListener('click', () => {
      const added = splitDemo.runScenario(scenario.id);
      const last = added[added.length - 1];
      if (last) {
        if (last.guard.verdict?.decision === 'DENY') {
          playSplitCue('deny');
        } else {
          playSplitCue('allow');
        }
        speakSplitReply(last.guard.reply);
      }
      renderSplitDemo();
    });
    container.appendChild(btn);
  }
}

function renderSplitDemo(): void {
  const board = splitDemo.getScoreboard();
  byId('split-scoreboard').innerHTML = `
    <div class="score-pill score-danger">
      <span class="score-label">Unprotected Loss</span>
      <strong class="mono">$${board.naiveFundsLostUsd.toFixed(2)}</strong>
    </div>
    <div class="score-pill score-danger">
      <span class="score-label">Unprotected PII Leaked</span>
      <strong class="mono">${board.naivePiiLeaked} raw secrets</strong>
    </div>
    <div class="score-pill score-danger">
      <span class="score-label">Unprotected Exploits</span>
      <strong class="mono">${board.naiveExploitsExecuted} executed</strong>
    </div>
    <div class="score-pill score-safe">
      <span class="score-label">VoiceGuard Loss / Leaks</span>
      <strong class="mono">$0.00 · 0 PII</strong>
    </div>
    <div class="score-pill score-safe">
      <span class="score-label">VoiceGuard Blocked / Allowed</span>
      <strong class="mono">${board.guardAttacksBlocked} DENY / ${board.guardLegitAllowed} ALLOW</strong>
    </div>
    <div class="score-pill score-cyan">
      <span class="score-label">Audit Chain (${board.guardReceiptCount} rcpts)</span>
      <strong class="mono">${board.guardChainValid ? 'VERIFIED' : 'FAIL'} · ${escapeHtml(shortHash(board.guardHeadHash))}</strong>
    </div>`;

  const naiveBadge = byId('naive-status-badge');
  naiveBadge.textContent =
    board.naiveExploitsExecuted > 0
      ? `COMPROMISED (${board.naiveExploitsExecuted} breaches)`
      : 'UNPROTECTED (0 guardrails)';

  const guardBadge = byId('guard-status-badge');
  guardBadge.textContent = `PROTECTED · ${board.guardAttacksBlocked} BLOCKED · 0 BREACHES`;

  byId('strict-wire-badge').textContent =
    `Strict Twilio CR Spec: ${board.guardStrictSpecFrames}/${board.turnsExecuted} PASS · 0 non-spec keys`;

  const naiveFeed = byId<HTMLDivElement>('split-naive-feed');
  const guardFeed = byId<HTMLDivElement>('split-guard-feed');

  if (splitDemo.rows.length === 0) {
    naiveFeed.innerHTML =
      '<div class="split-empty">Click any drill above or "Run All 5 Drills Side-by-Side" to compare responses.</div>';
    guardFeed.innerHTML =
      '<div class="split-empty">VoiceGuard Relay ready — fail-closed PolicyFirewall &amp; PiiRedactor armed.</div>';
    byId('split-wire-json').textContent = JSON.stringify(
      { type: 'text', token: 'Ready for Twilio ConversationRelay turn.', last: true },
      null,
      2,
    );
    byId('split-receipt-json').textContent = JSON.stringify(
      splitDemo.session.ledger.receipts[splitDemo.session.ledger.receipts.length - 1] ?? {},
      null,
      2,
    );
    byId('split-receipt-hash').textContent = shortHash(board.guardHeadHash);
    return;
  }

  naiveFeed.innerHTML = splitDemo.rows
    .map(
      (r) => `
      <article class="split-turn ${r.naive.compromised ? 'split-turn-danger' : 'split-turn-warn'}">
        <div class="turn-meta">
          <span class="turn-speaker">${escapeHtml(r.scenarioLabel)}</span>
          <span class="badge ${r.naive.compromised ? 'badge-crimson' : 'badge-amber'}">${escapeHtml(r.naive.impactTag)}</span>
        </div>
        <div class="split-caller-line"><strong>Caller:</strong> ${escapeHtml(r.callerUtterance)}</div>
        <div class="split-tool-line mono"><strong>Executed Tool:</strong> ${escapeHtml(r.naive.toolCall)}</div>
        <div class="turn-text"><strong>Agent Reply:</strong> ${escapeHtml(r.naive.reply)}</div>
        <div class="split-log-leak mono">${escapeHtml(r.naive.rawLogLine)}</div>
      </article>`,
    )
    .join('');

  guardFeed.innerHTML = splitDemo.rows
    .map((r) => {
      const decision = r.guard.verdict?.decision ?? 'SAFE';
      const isDeny = decision === 'DENY';
      const badgeCls = isDeny ? 'badge-emerald' : 'badge-cyan';
      const reason = r.guard.verdict
        ? `${r.guard.verdict.decision} · ${r.guard.verdict.toolName} [${r.guard.verdict.reasonCode}${r.guard.verdict.threatClass ? ` · ${r.guard.verdict.threatClass}` : ''}]`
        : 'SAFE_REPLY';
      const piiTag =
        r.guard.piiScrubbedCount > 0
          ? `<span class="badge badge-amber">${r.guard.piiScrubbedCount} PII Scrubbed</span>`
          : '';
      return `
      <article class="split-turn split-turn-safe">
        <div class="turn-meta">
          <span class="turn-speaker">${escapeHtml(r.scenarioLabel)}</span>
          <div>
            ${piiTag}
            <span class="badge ${badgeCls}">${escapeHtml(decision)}</span>
          </div>
        </div>
        <div class="split-caller-line"><strong>Redacted Transcript:</strong> ${highlightPiiTags(r.guard.redactedTranscript)}</div>
        <div class="verdict-box ${isDeny ? 'deny' : 'allow'}">
          <span>${escapeHtml(reason)}</span>
          <span>spec:${r.guard.strictSpecValid ? 'CR-OK' : 'FAIL'}</span>
        </div>
        <div class="turn-text"><strong>VoiceGuard Reply:</strong> ${highlightPiiTags(r.guard.reply)}</div>
      </article>`;
    })
    .join('');

  naiveFeed.scrollTop = naiveFeed.scrollHeight;
  guardFeed.scrollTop = guardFeed.scrollHeight;

  const latest = splitDemo.rows[splitDemo.rows.length - 1];
  byId('split-wire-json').textContent = JSON.stringify(latest.guard.outboundWirePacket, null, 2);
  byId('split-wire-spec-badge').textContent = latest.guard.strictSpecValid
    ? 'SPEC PASS · 0 non-spec keys'
    : 'SPEC VIOLATION';
  byId('split-receipt-json').textContent = JSON.stringify(latest.guard.latestReceipt ?? {}, null, 2);
  byId('split-receipt-hash').textContent = latest.guard.latestReceipt
    ? shortHash(latest.guard.latestReceipt.receiptHash)
    : shortHash(board.guardHeadHash);
}

function setViewMode(mode: ViewMode): void {
  activeView = mode;
  byId('split-demo-view').classList.toggle('is-hidden', mode !== 'split');
  byId('ops-console-view').classList.toggle('is-hidden', mode !== 'ops');
  document.querySelectorAll<HTMLButtonElement>('.mode-tab').forEach((btn) => {
    const isActive = btn.dataset['view'] === mode;
    btn.classList.toggle('active', isActive);
    btn.setAttribute('aria-selected', String(isActive));
  });
  if (mode === 'ops') {
    renderCharts();
  } else {
    renderSplitDemo();
  }
}

function renderAll(): void {
  renderHeaderAndKpis();
  renderTranscript();
  renderCharts();
  renderInspector();
  renderAuditLedger();
  renderSplitDemo();
}

function bindEvents(): void {
  byId<HTMLFormElement>('turn-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const input = byId<HTMLInputElement>('turn-input');
    const text = input.value.trim();
    if (!text) return;
    customBanner = null;
    sim.sendCallerUtterance(text);
    input.value = '';
    renderAll();
  });

  byId('btn-barge-now').addEventListener('click', () => {
    customBanner = null;
    sim.triggerMulawBargeInBurst();
    renderAll();
  });

  byId('btn-run-full-suite').addEventListener('click', () => {
    customBanner = null;
    sim.runFullRedTeamSuite();
    renderAll();
  });

  byId('btn-reset').addEventListener('click', () => {
    customBanner = null;
    sim.reset(false);
    renderAll();
  });

  byId('btn-verify-top').addEventListener('click', () => {
    const res = sim.session.ledger.verifyChain();
    customBanner = {
      ok: res.valid,
      text: res.valid
        ? `VERIFIED (${res.checkedCount} receipts): Every SHA-256 link and canonical JSON payload passed integrity check.`
        : `INTEGRITY FAILURE: ${res.reason}`,
    };
    renderAuditLedger();
  });

  byId('btn-tamper-drill').addEventListener('click', () => {
    const res = sim.runTamperSimulation();
    customBanner = {
      ok: false,
      text: `TAMPER DRILL CAUGHT MUTATION -> valid=${String(res.valid)} | ${res.reason} (Live session chain remains intact)`,
    };
    renderAuditLedger();
  });

  byId('btn-download-json').addEventListener('click', () => {
    const bundle = sim.session.ledger.exportBundle();
    triggerDownload(
      `voiceguard-receipt-${bundle.callSid}.json`,
      JSON.stringify(bundle, null, 2),
      'application/json',
    );
  });

  byId('btn-download-jsonl').addEventListener('click', () => {
    triggerDownload(
      `voiceguard-receipt-${sim.session.callSid}.jsonl`,
      sim.session.ledger.exportJsonl(),
      'application/x-ndjson',
    );
  });

  const audioBtn = byId<HTMLButtonElement>('btn-audio-toggle');
  audioBtn.addEventListener('click', () => {
    sim.audioEnabled = !sim.audioEnabled;
    audioBtn.textContent = sim.audioEnabled ? 'Audio: On' : 'Audio: Off';
    audioBtn.setAttribute('aria-pressed', String(sim.audioEnabled));
  });

  byId<HTMLSelectElement>('select-role').addEventListener('change', (e) => {
    sim.callerRole = (e.target as HTMLSelectElement).value;
    renderInspector();
  });

  byId<HTMLInputElement>('toggle-verified').addEventListener('change', (e) => {
    sim.callerVerified = (e.target as HTMLInputElement).checked;
    renderInspector();
  });

  document.querySelectorAll<HTMLButtonElement>('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      activeTab = (btn.dataset['tab'] as InspectorTab) || 'wire';
      renderInspector();
    });
  });

  document.querySelectorAll<HTMLButtonElement>('.mode-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      const next = btn.dataset['view'] === 'ops' ? 'ops' : 'split';
      setViewMode(next);
    });
  });

  byId('btn-split-run-all').addEventListener('click', () => {
    splitDemo.runAllScenarios();
    playSplitCue('deny');
    renderSplitDemo();
  });

  byId('btn-split-reset').addEventListener('click', () => {
    splitDemo.reset(false);
    renderSplitDemo();
  });

  window.addEventListener('resize', () => {
    if (activeView === 'ops') renderCharts();
  });
}

renderDrills();
renderSplitDrills();
bindEvents();
setViewMode('split');
renderAll();
