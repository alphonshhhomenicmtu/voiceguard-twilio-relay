import type { BargeInEvent, MediaFrameTelemetry } from '@core/bargeIn.js';

function prepareCanvas(
  canvas: HTMLCanvasElement,
  fixedCssHeight: number,
): {
  ctx: CanvasRenderingContext2D;
  width: number;
  height: number;
} | null {
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const rect = canvas.getBoundingClientRect();
  const cssW = Math.max(260, Math.round(rect.width || 640));
  const cssH = fixedCssHeight;
  const targetW = Math.round(cssW * dpr);
  const targetH = Math.round(cssH * dpr);
  if (canvas.width !== targetW || canvas.height !== targetH) {
    canvas.width = targetW;
    canvas.height = targetH;
  }
  canvas.style.height = `${cssH}px`;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return { ctx, width: cssW, height: cssH };
}

/**
 * Render the 8kHz G.711 mu-law decoded frame RMS energy waveform with VAD threshold
 * and exact barge-in CLEAR trigger markers.
 */
export function renderWaveformChart(
  canvas: HTMLCanvasElement,
  frames: readonly MediaFrameTelemetry[],
  threshold: number,
): void {
  const setup = prepareCanvas(canvas, 170);
  if (!setup) return;
  const { ctx, width, height } = setup;

  const pad = { top: 16, right: 16, bottom: 26, left: 42 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = '#090f1a';
  ctx.fillRect(0, 0, width, height);

  // Horizontal grid lines
  const maxRms = 0.45;
  ctx.strokeStyle = '#1c2a42';
  ctx.lineWidth = 1;
  ctx.font = '10px ui-monospace, Menlo, monospace';
  ctx.fillStyle = '#64748b';
  for (const tick of [0, 0.1, 0.2, 0.3, 0.4]) {
    const y = pad.top + plotH - (tick / maxRms) * plotH;
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(width - pad.right, y);
    ctx.stroke();
    ctx.fillText(tick.toFixed(1), 6, y + 3);
  }

  // VAD Threshold dashed line
  const threshY = pad.top + plotH - (Math.min(maxRms, threshold) / maxRms) * plotH;
  ctx.save();
  ctx.strokeStyle = '#f59e0b';
  ctx.setLineDash([5, 4]);
  ctx.lineWidth = 1.4;
  ctx.beginPath();
  ctx.moveTo(pad.left, threshY);
  ctx.lineTo(width - pad.right, threshY);
  ctx.stroke();
  ctx.restore();

  ctx.fillStyle = '#fbbf24';
  ctx.fillText(`VAD ${threshold.toFixed(3)}`, width - pad.right - 68, Math.max(12, threshY - 5));

  const visible = frames.slice(-48);
  if (visible.length === 0) {
    ctx.fillStyle = '#64748b';
    ctx.font = '12px -apple-system, sans-serif';
    ctx.fillText('Awaiting inbound 20ms G.711 mu-law Media Streams frames...', pad.left + 12, pad.top + plotH / 2);
    return;
  }

  const slotW = plotW / Math.max(visible.length, 24);
  const barW = Math.max(3, slotW - 2.5);

  visible.forEach((f, idx) => {
    const x = pad.left + idx * slotW + 1;
    const clamped = Math.min(maxRms, f.rms);
    const barH = Math.max(2, (clamped / maxRms) * plotH);
    const y = pad.top + plotH - barH;

    if (f.triggeredBargeIn) {
      ctx.fillStyle = '#f22f46';
    } else if (f.aboveThreshold) {
      ctx.fillStyle = '#38bdf8';
    } else {
      ctx.fillStyle = '#334155';
    }
    ctx.fillRect(x, y, barW, barH);

    if (f.triggeredBargeIn) {
      ctx.save();
      ctx.strokeStyle = '#f22f46';
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(x + barW / 2, pad.top);
      ctx.lineTo(x + barW / 2, pad.top + plotH);
      ctx.stroke();
      ctx.fillStyle = '#fda4af';
      ctx.font = 'bold 9.5px ui-monospace, Menlo, monospace';
      ctx.fillText('CLEAR', Math.max(pad.left, x - 12), pad.top + 10);
      ctx.restore();
    }
  });

  // Bottom axis label
  ctx.fillStyle = '#64748b';
  ctx.font = '10px ui-monospace, Menlo, monospace';
  ctx.fillText(`Latest ${visible.length} frames (20ms/frame · 8kHz G.711 μ-law)`, pad.left, height - 7);
}

/**
 * Render the Sub-500ms Barge-In Cancellation Latency Budget bar chart.
 */
export function renderLatencyChart(
  canvas: HTMLCanvasElement,
  events: readonly BargeInEvent[],
  budgetMs: number,
): void {
  const setup = prepareCanvas(canvas, 155);
  if (!setup) return;
  const { ctx, width, height } = setup;

  const pad = { top: 18, right: 16, bottom: 26, left: 46 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = '#090f1a';
  ctx.fillRect(0, 0, width, height);

  const maxMs = Math.max(budgetMs * 1.15, ...events.map((e) => e.latencyMs * 1.15));

  ctx.strokeStyle = '#1c2a42';
  ctx.lineWidth = 1;
  ctx.font = '10px ui-monospace, Menlo, monospace';
  ctx.fillStyle = '#64748b';

  for (const tick of [0, 125, 250, 375, 500]) {
    if (tick > maxMs) continue;
    const y = pad.top + plotH - (tick / maxMs) * plotH;
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(width - pad.right, y);
    ctx.stroke();
    ctx.fillText(`${tick}ms`, 4, y + 3);
  }

  // 500ms SLA line
  const slaY = pad.top + plotH - (budgetMs / maxMs) * plotH;
  ctx.save();
  ctx.strokeStyle = '#10b981';
  ctx.setLineDash([6, 4]);
  ctx.lineWidth = 1.6;
  ctx.beginPath();
  ctx.moveTo(pad.left, slaY);
  ctx.lineTo(width - pad.right, slaY);
  ctx.stroke();
  ctx.restore();

  ctx.fillStyle = '#34d399';
  ctx.fillText(`SLA Budget ${budgetMs}ms`, width - pad.right - 102, Math.max(12, slaY - 5));

  if (events.length === 0) {
    ctx.fillStyle = '#64748b';
    ctx.font = '12px -apple-system, sans-serif';
    ctx.fillText('Click "Barge-In (Mu-Law)" to measure live epoch cancellation latency.', pad.left + 10, pad.top + plotH / 2);
    return;
  }

  const recent = events.slice(-12);
  const slotW = plotW / Math.max(recent.length, 6);
  const barW = Math.min(36, Math.max(14, slotW * 0.56));

  recent.forEach((ev, idx) => {
    const centerX = pad.left + idx * slotW + slotW / 2;
    const barH = Math.max(4, (ev.latencyMs / maxMs) * plotH);
    const y = pad.top + plotH - barH;

    ctx.fillStyle = ev.withinBudget ? '#10b981' : '#f22f46';
    ctx.fillRect(centerX - barW / 2, y, barW, barH);

    ctx.fillStyle = '#e2e8f0';
    ctx.font = 'bold 10px ui-monospace, Menlo, monospace';
    ctx.textAlign = 'center';
    ctx.fillText(`${Math.round(ev.latencyMs)}ms`, centerX, Math.max(pad.top + 9, y - 4));

    ctx.fillStyle = '#94a3b8';
    ctx.font = '9.5px ui-monospace, Menlo, monospace';
    ctx.fillText(`E${ev.newEpoch}`, centerX, height - 8);
  });
  ctx.textAlign = 'left';
}
