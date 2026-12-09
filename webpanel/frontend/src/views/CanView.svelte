<script lang="ts">
  import { slide } from 'svelte/transition';
  import { api, shortSha } from '../lib/api';
  import { bench } from '../lib/store.svelte';
  import type {
    CanCaptureResult,
    CanFrameSpec,
    CanLogDiffResponse,
    CanLogPageResponse,
    CanWriteResult,
    UdsDidSweepResult,
    UdsRequestResult,
  } from '../lib/types';

  const CAN_BITRATES = [5000, 10000, 20000, 50000, 100000, 125000, 200000, 250000, 400000, 500000, 800000, 1000000];

  // Listen state
  let device = $state('waveshare_can_a');
  let bitrate = $state(500000);
  let frameMode = $state<'variable' | 'fixed20'>('variable');
  let durationSec = $state(5.0);
  let dbcPath = $state('');
  let maxPreviewFrames = $state(100);
  let listening = $state(false);
  let captureRes = $state<CanCaptureResult | null>(null);

  // Offline / historical log inspection
  const LOG_PAGE_SIZE = 250;
  let loadedLog = $state<CanLogPageResponse | null>(null);
  let loadedLogPath = $state<string | null>(null);
  let logLoading = $state(false);
  let logReqSeq = 0;
  let filterReloadTimer: ReturnType<typeof setTimeout> | null = null;

  // Filter & expand state
  let arbFilter = $state('');
  let expandedRow = $state<number | null>(null);

  // Gated TX batch builder (1..16 frames)
  let nextTxUid = 1;
  type TxFrameRow = CanFrameSpec & { _uid: number };
  let txGapMs = $state(10);
  let txFrames = $state<TxFrameRow[]>([{ _uid: nextTxUid++, id: '0x123', extended: false, rtr: false, data_hex: '11 22 33 44' }]);
  let sending = $state(false);
  let txRes = $state<CanWriteResult | null>(null);

  // Gated UDS / ISO-TP Diagnostic Console
  const UDS_PRESETS: Array<{ label: string; sid: string; data: string }> = [
    { label: '0x22 Read VIN (F190)', sid: '0x22', data: 'F1 90' },
    { label: '0x10 Ext Session', sid: '0x10', data: '03' },
    { label: '0x3E TesterPresent', sid: '0x3E', data: '00' },
    { label: '0x19 Read DTCs', sid: '0x19', data: '02 FF' },
    { label: '0x27 Seed Req', sid: '0x27', data: '01' },
  ];
  let udsTxId = $state('0x7E0');
  let udsRxId = $state('');
  let udsExtended = $state(false);
  let udsServiceId = $state('0x22');
  let udsDataHex = $state('F1 90');
  let udsTimeoutSec = $state(2.0);
  let udsMaxPending = $state(5);
  let sendingUds = $state(false);
  let udsRes = $state<UdsRequestResult | null>(null);

  // Offline CAN Log A/B Differential Analyzer
  let diffBaseLog = $state('');
  let diffActLog = $state('');
  let diffingCan = $state(false);
  let canDiffRes = $state<CanLogDiffResponse | null>(null);

  // Guided 0x22 UDS DID Sweep (gated on can_tx + HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1)
  let sweepStartDid = $state('0xF180');
  let sweepEndDid = $state('0xF19F');
  let sweepGapMs = $state(50);
  let sweepTimeoutSec = $state(0.5);
  let sweepingUds = $state(false);
  let udsSweepRes = $state<UdsDidSweepResult | null>(null);

  const dbcOptions = $derived(bench.artifacts?.dbc_files ?? []);
  const canLogs = $derived((bench.artifacts?.artifacts ?? []).filter((a) => a.kind === 'can_log'));
  const canTxAllowed = $derived(
    bench.canInvokeWrite('send_can_frames') && Boolean(bench.inventory?.allow_unconfirmed_can_tx),
  );
  const udsAllowed = $derived(
    bench.canInvokeWrite('uds_request') && Boolean(bench.inventory?.allow_unconfirmed_can_tx),
  );
  const udsSweepAllowed = $derived(
    bench.canInvokeWrite('uds_sweep_dids') && Boolean(bench.inventory?.allow_unconfirmed_can_tx),
  );

  $effect(() => {
    if (bench.selectedCanLogFile) {
      const target = bench.selectedCanLogFile;
      bench.selectedCanLogFile = null;
      void openSavedCanLog(target);
    }
  });

  const activeFrames = $derived.by(() => {
    if (loadedLog) return loadedLog.frames;
    return captureRes?.decoded_preview ?? [];
  });

  const filteredFrames = $derived.by(() => {
    const q = arbFilter.trim().toLowerCase();
    const list = q
      ? activeFrames.filter((f) => f.arbitration_id.toLowerCase().includes(q) || f.data_hex.toLowerCase().includes(q))
      : activeFrames;

    // Annotate changed bytes vs previous frame with the same arbitration_id for instant diff visibility
    const lastBytesById = new Map<string, string[]>();
    return list.map((f, idx) => {
      const key = `${f.arbitration_id}:${f.extended ? 'ext' : 'std'}`;
      const curBytes = f.data_hex ? f.data_hex.trim().split(/\s+/).filter(Boolean) : [];
      const prevBytes = lastBytesById.get(key);
      const changed = curBytes.map((b, bi) => Boolean(prevBytes && prevBytes[bi] !== b));
      lastBytesById.set(key, curBytes);
      return { frame: f, idx, bytes: curBytes, changed };
    });
  });

  const uniqueIds = $derived.by(() => {
    const raw = loadedLog ? loadedLog.unique_arbitration_ids : (captureRes?.unique_arbitration_ids ?? []);
    return Array.from(new Set(raw));
  });

  function validateFrame(f: CanFrameSpec): string | null {
    const cleanId = f.id.trim().replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]{1,8}$/.test(cleanId)) return 'Invalid hex ID';
    const num = Number.parseInt(cleanId, 16);
    if (!f.extended && num > 0x7ff) return 'Standard ID must be ≤ 0x7FF';
    if (f.extended && num > 0x1fffffff) return 'Extended ID must be ≤ 0x1FFFFFFF';
    const hexTokens = f.data_hex.trim();
    if (f.rtr && hexTokens.length > 0) return 'RTR frame must have empty data';
    if (hexTokens.length > 0) {
      const compact = hexTokens.replace(/\s+/g, '');
      if (!/^[0-9a-fA-F]+$/.test(compact) || compact.length % 2 !== 0) return 'Hex bytes must be even hex digits';
      if (compact.length / 2 > 8) return 'Classic CAN max 8 bytes';
    }
    return null;
  }

  const txErrors = $derived(txFrames.map(validateFrame));
  const txValid = $derived(txFrames.length >= 1 && txFrames.length <= 16 && txErrors.every((e) => e === null));

  const udsError = $derived.by((): string | null => {
    const cleanTx = udsTxId.trim().replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]{1,8}$/.test(cleanTx)) return 'Invalid TX hex ID';
    const txNum = Number.parseInt(cleanTx, 16);
    if (!udsExtended && txNum > 0x7ff) return 'TX ID must be ≤ 0x7FF (11-bit)';
    if (udsExtended && txNum > 0x1fffffff) return 'TX ID must be ≤ 0x1FFFFFFF';

    if (udsRxId.trim()) {
      const cleanRx = udsRxId.trim().replace(/^0x/i, '');
      if (!/^[0-9a-fA-F]{1,8}$/.test(cleanRx)) return 'Invalid RX hex ID';
      const rxNum = Number.parseInt(cleanRx, 16);
      if (!udsExtended && rxNum > 0x7ff) return 'RX ID must be ≤ 0x7FF (11-bit)';
      if (udsExtended && rxNum > 0x1fffffff) return 'RX ID must be ≤ 0x1FFFFFFF';
    }

    const cleanSid = udsServiceId.trim().replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]{1,2}$/.test(cleanSid)) return 'Service ID must be 1 hex byte (0x00–0xFF)';

    const rawData = udsDataHex.trim();
    if (rawData) {
      const compact = rawData.replace(/\s+/g, '');
      if (!/^[0-9a-fA-F]+$/.test(compact) || compact.length % 2 !== 0) {
        return 'Payload must be even hex digits';
      }
      if (compact.length / 2 > 4094) return 'ISO-TP payload exceeds 4094 bytes';
    }

    const to = Number(udsTimeoutSec);
    if (!Number.isFinite(to) || to < 0.1 || to > 10.0) return 'Timeout must be 0.1–10.0 s';
    return null;
  });

  async function runListen(): Promise<void> {
    listening = true;
    loadedLog = null;
    loadedLogPath = null;
    try {
      const args: Record<string, unknown> = {
        device_alias_or_port: device,
        can_bitrate: Number(bitrate),
        frame_mode: frameMode,
        duration_sec: Number(durationSec),
        max_preview_frames: Number(maxPreviewFrames),
      };
      if (dbcPath) args.dbc_path = dbcPath;
      const res = await bench.callTool<CanCaptureResult>('listen_can', args);
      if (res.ok && res.result) {
        captureRes = res.result;
        void bench.refreshArtifacts();
      }
    } finally {
      listening = false;
    }
  }

  async function openSavedCanLog(relPath: string, offset = 0): Promise<void> {
    const reqId = ++logReqSeq;
    loadedLogPath = relPath;
    logLoading = true;
    const trimmed = arbFilter.trim();
    const isArbQuery =
      trimmed.toLowerCase().startsWith('0x') ||
      uniqueIds.some((uid) => uid.toLowerCase().includes(trimmed.toLowerCase()));
    try {
      const page = await api.getCanLog(relPath, {
        offset,
        limit: LOG_PAGE_SIZE,
        arb_id: trimmed && isArbQuery ? trimmed : undefined,
        data_q: trimmed && !isArbQuery ? trimmed : undefined,
        dbc: dbcPath || undefined,
      });
      if (reqId !== logReqSeq) return;
      loadedLog = page;
      expandedRow = null;
    } catch (e) {
      if (reqId !== logReqSeq) return;
      bench.reportException(e, 'read_can_log');
    } finally {
      if (reqId === logReqSeq) logLoading = false;
    }
  }

  async function runSend(): Promise<void> {
    if (!txValid) return;
    sending = true;
    try {
      const res = await bench.callTool<CanWriteResult>('send_can_frames', {
        device_alias_or_port: device,
        can_bitrate: Number(bitrate),
        frame_mode: frameMode,
        frames: txFrames.map((f) => ({
          id: f.id.trim(),
          extended: f.extended,
          rtr: f.rtr,
          data_hex: f.rtr ? '' : f.data_hex.trim(),
        })),
        inter_frame_gap_ms: Number(txGapMs),
      });
      if (res.ok && res.result) {
        txRes = res.result;
        void bench.refreshArtifacts();
      }
    } finally {
      sending = false;
    }
  }

  $effect(() => {
    return () => {
      if (filterReloadTimer) {
        clearTimeout(filterReloadTimer);
        filterReloadTimer = null;
      }
    };
  });

  function setArbFilter(next: string, immediate = false): void {
    arbFilter = next;
    if (!loadedLogPath) return;
    if (filterReloadTimer) {
      clearTimeout(filterReloadTimer);
      filterReloadTimer = null;
    }
    const target = loadedLogPath;
    if (immediate) {
      void openSavedCanLog(target, 0);
    } else {
      filterReloadTimer = setTimeout(() => {
        filterReloadTimer = null;
        if (loadedLogPath === target) {
          void openSavedCanLog(target, 0);
        }
      }, 220);
    }
  }
  function addTxFrame(): void {
    if (txFrames.length >= 16) return;
    txFrames = [...txFrames, { _uid: nextTxUid++, id: '0x124', extended: false, rtr: false, data_hex: '' }];
  }

  function removeTxFrame(uid: number): void {
    if (txFrames.length <= 1) return;
    txFrames = txFrames.filter((f) => f._uid !== uid);
  }

  function hexToAscii(hexStr: string): string {
    const compact = hexStr.replace(/\s+/g, '');
    let out = '';
    for (let i = 0; i + 1 < compact.length; i += 2) {
      const v = Number.parseInt(compact.slice(i, i + 2), 16);
      out += Number.isFinite(v) && v >= 0x20 && v <= 0x7e ? String.fromCharCode(v) : '.';
    }
    return out;
  }

  async function runUdsRequest(): Promise<void> {
    if (udsError) return;
    sendingUds = true;
    try {
      const args: Record<string, unknown> = {
        device_alias_or_port: device,
        can_bitrate: Number(bitrate),
        frame_mode: frameMode,
        tx_id: udsTxId.trim(),
        extended: udsExtended,
        service_id: udsServiceId.trim(),
        data_hex: udsDataHex.trim(),
        timeout_sec: Number(udsTimeoutSec),
        max_response_pending: Number(udsMaxPending),
      };
      if (udsRxId.trim()) args.rx_id = udsRxId.trim();
      const res = await bench.callTool<UdsRequestResult>('uds_request', args);
      if (res.ok && res.result) {
        udsRes = res.result;
        void bench.refreshArtifacts();
      }
    } finally {
      sendingUds = false;
    }
  }

  async function runCanDiff(): Promise<void> {
    if (!diffBaseLog || !diffActLog) return;
    diffingCan = true;
    try {
      canDiffRes = await api.diffCanLogs(diffBaseLog, diffActLog);
    } catch (e) {
      bench.reportException(e, 'diff_can_logs');
    } finally {
      diffingCan = false;
    }
  }

  async function runUdsSweep(): Promise<void> {
    sweepingUds = true;
    try {
      const args: Record<string, unknown> = {
        device_alias_or_port: device,
        can_bitrate: Number(bitrate),
        frame_mode: frameMode,
        tx_id: udsTxId.trim(),
        extended: udsExtended,
        start_did: sweepStartDid.trim(),
        end_did: sweepEndDid.trim(),
        timeout_sec: Number(sweepTimeoutSec),
        inter_request_gap_ms: Number(sweepGapMs),
        max_response_pending: Number(udsMaxPending),
      };
      if (udsRxId.trim()) args.rx_id = udsRxId.trim();
      const res = await bench.callTool<UdsDidSweepResult>('uds_sweep_dids', args);
      if (res.ok && res.result) {
        udsSweepRes = res.result;
        void bench.refreshArtifacts();
      }
    } finally {
      sweepingUds = false;
    }
  }
</script>

<div class="view-stack">
  <section class="card">
    <div class="card-header">
      <div class="card-title">
        <span>CAN BUS MONITOR (USB-CAN-A)</span>
        <span class="pill amber" title="USB-CAN-A protocol has no acknowledgement for silent mode commands">
          SILENT MODE · UNCONFIRMED
        </span>
      </div>
      {#if canLogs.length > 0}
        <select
          class="mono"
          style="max-width: 240px"
          value={loadedLogPath ?? ''}
          onchange={(e) => {
            const v = (e.currentTarget as HTMLSelectElement).value;
            if (v) void openSavedCanLog(v);
          }}
        >
          <option value="">Inspect saved .jsonl log…</option>
          {#each canLogs as log (log.path)}
            <option value={log.path}>{log.path}</option>
          {/each}
        </select>
      {/if}
    </div>

    <div class="field-grid">
      <div class="field" style="width: 150px">
        <label for="can-dev">Adapter Alias</label>
        <input id="can-dev" class="mono" type="text" bind:value={device} />
      </div>

      <div class="field" style="width: 118px">
        <label for="can-rate">CAN Bitrate</label>
        <select id="can-rate" class="mono" bind:value={bitrate}>
          {#each CAN_BITRATES as r}
            <option value={r}>{r >= 1000 ? `${r / 1000} kbps` : `${r} bps`}</option>
          {/each}
        </select>
      </div>

      <div class="field" style="width: 110px">
        <label for="can-fm">Framing</label>
        <select id="can-fm" bind:value={frameMode}>
          <option value="variable">Variable</option>
          <option value="fixed20">Fixed-20 (LE)</option>
        </select>
      </div>

      <div class="field" style="width: 92px">
        <label for="can-dur">Duration (s)</label>
        <input id="can-dur" class="mono" type="number" min="1" max="60" step="1" bind:value={durationSec} />
      </div>

      <div class="field" style="min-width: 165px">
        <label for="can-dbc">Workspace DBC (optional)</label>
        <select
          id="can-dbc"
          class="mono"
          bind:value={dbcPath}
          onchange={() => {
            if (loadedLogPath) void openSavedCanLog(loadedLogPath, loadedLog?.offset ?? 0);
          }}
        >
          <option value="">(raw hex only)</option>
          {#each dbcOptions as d}
            <option value={d}>{d}</option>
          {/each}
        </select>
      </div>

      <button class="primary" disabled={!bench.canInvokeRead || listening} onclick={() => void runListen()}>
        {listening ? 'Listening…' : 'Listen CAN'}
      </button>
    </div>

    {#if captureRes || loadedLog}
      <div class="meta-bar" transition:slide={{ duration: 160 }}>
        {#if loadedLog}
          <span class="pill violet mono">LOG · {loadedLog.path}</span>
          <span class="pill mono">
            {loadedLog.frames.length > 0 ? `${loadedLog.offset + 1}–${loadedLog.offset + loadedLog.frames.length}` : '0'} of {loadedLog.total_matched} ({loadedLog.total_frames} total)
          </span>
          {#if loadedLog.dbc_applied}
            <span class="pill emerald mono">DBC: {loadedLog.dbc_applied}</span>
          {/if}
          {#if loadedLog.total_matched > loadedLog.limit}
            <button
              class="chip mono"
              disabled={logLoading || loadedLog.offset <= 0}
              onclick={() => loadedLogPath && void openSavedCanLog(loadedLogPath, Math.max(0, (loadedLog?.offset ?? 0) - LOG_PAGE_SIZE))}
            >
              ◀ Prev
            </button>
            <button
              class="chip mono"
              disabled={logLoading || loadedLog.offset + loadedLog.limit >= loadedLog.total_matched}
              onclick={() => loadedLogPath && void openSavedCanLog(loadedLogPath, (loadedLog?.offset ?? 0) + LOG_PAGE_SIZE)}
            >
              Next ▶
            </button>
          {/if}
        {:else if captureRes}
          <span class="pill cyan mono">{captureRes.bitrate / 1000} kbps · {captureRes.device_mode}</span>
          <span class="pill mono">{captureRes.total_frames} frames</span>
          <span class="pill mono">{captureRes.unique_arbitration_ids.length} IDs{captureRes.ids_truncated ? '+' : ''}</span>
          <span class="pill mono">trailing {captureRes.trailing_candidate_bytes} B</span>
          <span class="pill mono" title={captureRes.log_sha256}>sha {shortSha(captureRes.log_sha256)}</span>
        {/if}

        <input
          class="mono filter-input"
          type="text"
          value={arbFilter}
          oninput={(e) => setArbFilter((e.currentTarget as HTMLInputElement).value, false)}
          placeholder="Filter Arb ID / hex…"
        />
      </div>

      {#if uniqueIds.length > 0}
        <div class="id-chips">
          <button class="chip mono" class:sel={!arbFilter} onclick={() => setArbFilter('', true)}>ALL</button>
          {#each uniqueIds.slice(0, 28) as uid (uid)}
            <button
              class="chip mono"
              class:sel={arbFilter.toLowerCase() === uid.toLowerCase()}
              onclick={() => setArbFilter(arbFilter.toLowerCase() === uid.toLowerCase() ? '' : uid, true)}
            >
              {uid}
            </button>
          {/each}
        </div>
      {/if}

      {#if !loadedLog && (captureRes?.id_summaries?.length ?? 0) > 0}
        {@const summaries = captureRes?.id_summaries ?? []}
        <div class="table-wrap summary-wrap" transition:slide={{ duration: 160 }}>
          <table class="can-table mono">
            <thead>
              <tr>
                <th>Arb ID</th>
                <th>Count</th>
                <th>Freq (Hz)</th>
                <th>Avg Period (ms)</th>
                <th>DLC</th>
                <th>Sample Data</th>
                <th>Changing Byte Mask</th>
              </tr>
            </thead>
            <tbody>
              {#each summaries as sum (`${sum.arbitration_id}:${sum.extended ? 'ext' : 'std'}`)}
                {@const maskBytes = sum.changing_byte_mask ? sum.changing_byte_mask.trim().split(/\s+/).filter(Boolean) : []}
                <tr
                  class:sel-row={arbFilter.toLowerCase() === sum.arbitration_id.toLowerCase()}
                  onclick={() =>
                    setArbFilter(
                      arbFilter.toLowerCase() === sum.arbitration_id.toLowerCase() ? '' : sum.arbitration_id,
                      true,
                    )}
                >
                  <td class="arb">
                    {sum.arbitration_id}
                    {#if sum.extended}<span class="mini-tag cyan">EXT</span>{/if}
                  </td>
                  <td>{sum.count}</td>
                  <td class="emerald">{sum.frequency_hz !== null ? sum.frequency_hz.toFixed(1) : '—'}</td>
                  <td>{sum.avg_period_ms !== null ? sum.avg_period_ms.toFixed(1) : '—'}</td>
                  <td>{sum.dlc_values.join(', ')}</td>
                  <td class="muted">{sum.sample_data_hex || '—'}</td>
                  <td class="data-cell">
                    {#each maskBytes as mb}
                      <span class="byte" class:changed={mb !== '00'}>{mb}</span>
                    {:else}
                      <span class="muted">—</span>
                    {/each}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}

      <div class="table-wrap">
        <table class="can-table mono">
          <thead>
            <tr>
              <th>Time</th>
              <th>Arb ID</th>
              <th>Flags</th>
              <th>DLC</th>
              <th>Data Bytes (changed highlighted)</th>
              <th>DBC Decoded</th>
            </tr>
          </thead>
          <tbody>
            {#each filteredFrames as row (row.idx)}
              <tr
                tabindex="0"
                onclick={() => (expandedRow = expandedRow === row.idx ? null : row.idx)}
                onkeydown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    expandedRow = expandedRow === row.idx ? null : row.idx;
                  }
                }}
              >
                <td class="muted">{typeof row.frame.timestamp === 'number' ? row.frame.timestamp.toFixed(4) : '—'}</td>
                <td class="arb">{row.frame.arbitration_id}</td>
                <td>
                  {#if row.frame.extended}<span class="mini-tag cyan">EXT</span>{/if}
                  {#if row.frame.rtr}<span class="mini-tag amber">RTR</span>{/if}
                  {#if !row.frame.extended && !row.frame.rtr}<span class="muted">STD</span>{/if}
                </td>
                <td>{row.frame.dlc}</td>
                <td class="data-cell">
                  {#each row.bytes as b, bi}
                    <span class="byte" class:changed={row.changed[bi]}>{b}</span>
                  {:else}
                    <span class="muted">—</span>
                  {/each}
                </td>
                <td class="dbc-cell">
                  {#if row.frame.decoded}
                    <span class="emerald">{Object.entries(row.frame.decoded).slice(0, 3).map(([k, v]) => `${k}=${v}`).join(' · ')}</span>
                  {:else}
                    <span class="muted">—</span>
                  {/if}
                </td>
              </tr>
              {#if expandedRow === row.idx && row.frame.decoded}
                <tr class="expand-row">
                  <td colspan="6">
                    <pre class="code-box" style="margin:0">{JSON.stringify(row.frame.decoded, null, 2)}</pre>
                  </td>
                </tr>
              {/if}
            {:else}
              <tr>
                <td colspan="6" class="muted" style="text-align:center; padding:14px">
                  {logLoading ? 'Loading log…' : 'No CAN frames matched.'}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </section>

  <!-- Gated CAN TX Batch Builder -->
  <section class="card">
    <div class="card-header">
      <div class="card-title">
        <span>CAN BATCH TRANSMIT (1–16 FRAMES)</span>
        <span class="pill {bench.hasTool('send_can_frames') ? 'amber' : ''}">capability: can_tx</span>
        {#if bench.hasTool('send_can_frames') && !bench.inventory?.allow_unconfirmed_can_tx}
          <span class="pill crimson">HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=0</span>
        {/if}
      </div>
    </div>

    {#if !bench.hasTool('send_can_frames')}
      <div class="gated-lock">
        <span><code>send_can_frames</code> is not registered.</span>
        <span class="mono">Requires --allow-writes --write-capabilities can_tx + HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1</span>
      </div>
    {:else}
      {#if !bench.inventory?.allow_unconfirmed_can_tx}
        <div class="notice crimson" style="margin-bottom: 8px">
          <code>can_tx</code> is registered, but <code>HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1</code> is not set at startup — transmissions will be refused.
        </div>
      {/if}

      <div class="tx-rows">
        {#each txFrames as frame, idx (frame._uid)}
          <div class="tx-row">
            <span class="mono muted" style="width:20px">#{idx + 1}</span>
            <input class="mono" style="width:110px" type="text" bind:value={frame.id} placeholder="0x123" />
            <label class="chk"><input type="checkbox" bind:checked={frame.extended} />EXT</label>
            <label class="chk"><input type="checkbox" bind:checked={frame.rtr} />RTR</label>
            <input
              class="mono"
              style="flex:1"
              type="text"
              bind:value={frame.data_hex}
              disabled={frame.rtr}
              placeholder="00 11 22 33 44 55 66 77"
            />
            {#if txErrors[idx]}
              <span class="pill crimson">{txErrors[idx]}</span>
            {/if}
            <button class="ghost" disabled={txFrames.length <= 1} onclick={() => removeTxFrame(frame._uid)}>✕</button>
          </div>
        {/each}
      </div>

      <div class="tx-footer">
        <button onclick={addTxFrame} disabled={txFrames.length >= 16}>+ Add Frame ({txFrames.length}/16)</button>
        <div class="field" style="width: 115px">
          <label for="can-gap">Gap (ms)</label>
          <input id="can-gap" class="mono" type="number" min="1" max="1000" bind:value={txGapMs} />
        </div>
        <button
          class="danger"
          style="margin-left:auto"
          disabled={!canTxAllowed || !txValid || sending}
          onclick={() => void runSend()}
        >
          {sending ? 'Submitting…' : `Submit ${txFrames.length} Frame${txFrames.length > 1 ? 's' : ''}`}
        </button>
      </div>

      {#if txRes}
        <div class="meta-bar" transition:slide={{ duration: 160 }}>
          <span class="pill emerald mono">{txRes.frames_submitted} submitted to adapter</span>
          <span class="pill {txRes.adapter_restored_silent ? 'cyan' : 'crimson'}">
            silent restore: {txRes.adapter_restored_silent ? 'queued' : 'FAILED'}
          </span>
          <button style="margin-left:auto" onclick={() => txRes && bench.jumpToAudit(txRes.audit_id)}>
            Audit {txRes.audit_id.slice(0, 8)}
          </button>
        </div>
      {/if}
    {/if}
  </section>

  <!-- Gated UDS / ISO-TP Diagnostic Console -->
  <section class="card">
    <div class="card-header">
      <div class="card-title">
        <span>UDS / ISO-TP DIAGNOSTIC CONSOLE (ISO 14229)</span>
        <span class="pill {bench.hasTool('uds_request') ? 'amber' : ''}">capability: can_tx</span>
        {#if bench.hasTool('uds_request') && !bench.inventory?.allow_unconfirmed_can_tx}
          <span class="pill crimson">HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=0</span>
        {/if}
      </div>
      {#if bench.hasTool('uds_request')}
        <div class="uds-presets">
          {#each UDS_PRESETS as p (p.label)}
            <button
              class="chip mono"
              onclick={() => {
                udsServiceId = p.sid;
                udsDataHex = p.data;
              }}
            >
              {p.label}
            </button>
          {/each}
        </div>
      {/if}
    </div>

    {#if !bench.hasTool('uds_request')}
      <div class="gated-lock">
        <span><code>uds_request</code> is not registered.</span>
        <span class="mono">Requires --allow-writes --write-capabilities can_tx + HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1</span>
      </div>
    {:else}
      <div class="field-grid">
        <div class="field" style="width: 112px">
          <label for="uds-tx">TX ID</label>
          <input id="uds-tx" class="mono" type="text" bind:value={udsTxId} placeholder="0x7E0" />
        </div>

        <div class="field" style="width: 120px">
          <label for="uds-rx">RX ID (optional)</label>
          <input id="uds-rx" class="mono" type="text" bind:value={udsRxId} placeholder="auto (tx+8)" />
        </div>

        <label class="chk" style="padding-bottom: 6px">
          <input type="checkbox" bind:checked={udsExtended} />
          29-bit EXT
        </label>

        <div class="field" style="width: 92px">
          <label for="uds-sid">Service ID</label>
          <input id="uds-sid" class="mono" type="text" bind:value={udsServiceId} placeholder="0x22" />
        </div>

        <div class="field" style="flex: 1; min-width: 180px">
          <label for="uds-data">Request Payload Hex (DID / Subfunction)</label>
          <input id="uds-data" class="mono" type="text" bind:value={udsDataHex} placeholder="F1 90" />
        </div>

        <div class="field" style="width: 82px">
          <label for="uds-to">Timeout (s)</label>
          <input id="uds-to" class="mono" type="number" min="0.1" max="10" step="0.1" bind:value={udsTimeoutSec} />
        </div>

        <div class="field" style="width: 82px">
          <label for="uds-pend">Max 0x78</label>
          <input id="uds-pend" class="mono" type="number" min="0" max="20" step="1" bind:value={udsMaxPending} />
        </div>

        <button
          class="amber"
          disabled={!udsAllowed || sendingUds || Boolean(udsError)}
          onclick={() => void runUdsRequest()}
        >
          {sendingUds ? 'Exchanging…' : 'Send UDS Request'}
        </button>
        {#if udsError}
          <span class="pill crimson">{udsError}</span>
        {/if}
      </div>

      {#if udsRes}
        <div class="uds-result" transition:slide={{ duration: 160 }}>
          <div class="meta-bar" style="margin-top:0">
            <span class="pill cyan mono">{udsRes.tx_id} → {udsRes.rx_id}</span>
            <span class="pill mono">SID {udsRes.service_id}</span>
            {#if udsRes.positive_response}
              <span class="pill emerald">POSITIVE RESPONSE</span>
            {:else}
              <span class="pill crimson mono">NRC {udsRes.nrc_code} ({udsRes.nrc_name})</span>
            {/if}
            <span class="pill mono">{udsRes.frames_tx} TX / {udsRes.frames_rx} RX</span>
            <span class="pill {udsRes.adapter_restored_silent ? 'cyan' : 'crimson'}">
              silent restore: {udsRes.adapter_restored_silent ? 'OK' : 'FAILED'}
            </span>
            <button style="margin-left:auto" onclick={() => udsRes && bench.jumpToAudit(udsRes.audit_id)}>
              Audit {udsRes.audit_id.slice(0, 8)}
            </button>
          </div>

          {#if udsRes.payload_hex}
            <div class="uds-payload">
              <pre class="code-box" style="margin:0; flex: 2">HEX:   {udsRes.payload_hex}&#10;ASCII: {hexToAscii(udsRes.payload_hex)}</pre>
            </div>
          {/if}
        </div>
      {/if}

      <!-- Guided 0x22 ReadDataByIdentifier DID Sweep -->
      <div class="uds-sweep-box">
        <div class="meta-bar" style="margin-top:0">
          <span class="pill cyan mono">GUIDED 0x22 DID SWEEP (≤32 DIDs)</span>
          <button
            class="chip mono"
            onclick={() => {
              sweepStartDid = '0xF180';
              sweepEndDid = '0xF19F';
            }}
          >
            Preset: Standard ECU IDs (0xF180–0xF19F)
          </button>
        </div>
        <div class="field-grid" style="margin-top:6px">
          <div class="field" style="width: 110px">
            <label for="uds-sw-start">Start DID</label>
            <input id="uds-sw-start" class="mono" type="text" bind:value={sweepStartDid} placeholder="0xF180" />
          </div>
          <div class="field" style="width: 110px">
            <label for="uds-sw-end">End DID</label>
            <input id="uds-sw-end" class="mono" type="text" bind:value={sweepEndDid} placeholder="0xF19F" />
          </div>
          <div class="field" style="width: 90px">
            <label for="uds-sw-gap">Gap (ms)</label>
            <input id="uds-sw-gap" class="mono" type="number" min="10" max="1000" bind:value={sweepGapMs} />
          </div>
          <div class="field" style="width: 90px">
            <label for="uds-sw-to">Timeout (s)</label>
            <input id="uds-sw-to" class="mono" type="number" min="0.1" max="5" step="0.1" bind:value={sweepTimeoutSec} />
          </div>
          <button
            class="amber"
            disabled={!udsSweepAllowed || sweepingUds}
            onclick={() => void runUdsSweep()}
          >
            {sweepingUds ? 'Sweeping 0x22…' : 'Sweep 0x22 DIDs'}
          </button>
        </div>

        {#if udsSweepRes}
          <div class="meta-bar" transition:slide={{ duration: 150 }}>
            <span class="pill emerald mono">{udsSweepRes.positive_count} positive</span>
            <span class="pill amber mono">{udsSweepRes.nrc_count} NRC</span>
            <span class="pill mono">{udsSweepRes.timeout_count} timeout</span>
            {#if udsSweepRes.aborted_early}
              <span class="pill crimson">{udsSweepRes.abort_reason}</span>
            {/if}
            <button style="margin-left:auto" onclick={() => udsSweepRes && bench.jumpToAudit(udsSweepRes.audit_id)}>
              Audit {udsSweepRes.audit_id.slice(0, 8)}
            </button>
          </div>
          <div class="table-wrap" style="max-height: 220px; margin-top:6px">
            <table class="data-table mono">
              <thead>
                <tr><th>DID</th><th>Status</th><th>RX ID</th><th>Payload Hex / NRC</th><th>ASCII</th></tr>
              </thead>
              <tbody>
                {#each udsSweepRes.entries as row (row.did)}
                  <tr>
                    <td class="c-cyan">{row.did}</td>
                    <td>
                      <span class="pill {row.status === 'positive' ? 'emerald' : row.status === 'nrc' ? 'amber' : ''}">
                        {row.status}
                      </span>
                    </td>
                    <td>{row.rx_id || '—'}</td>
                    <td>{row.status === 'nrc' ? `${row.nrc_code} (${row.nrc_name})` : row.payload_hex || '—'}</td>
                    <td class="muted">{row.ascii_preview || '—'}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>
    {/if}
  </section>

  <!-- Offline CAN Log A/B Differential Analyzer -->
  <section class="card">
    <div class="card-header">
      <div class="card-title">
        <span>CAN LOG A/B DIFFERENTIAL ANALYZER</span>
        <span class="pill emerald">OFFLINE · READ-ONLY</span>
      </div>
    </div>
    <div class="field-grid">
      <div class="field" style="flex:1; min-width:190px">
        <label for="can-diff-a">Baseline Capture (Idle .jsonl)</label>
        <select id="can-diff-a" bind:value={diffBaseLog}>
          <option value="">Select baseline CAN log…</option>
          {#each canLogs as lg (lg.path)}
            <option value={lg.path}>{lg.path}</option>
          {/each}
        </select>
      </div>
      <div class="field" style="flex:1; min-width:190px">
        <label for="can-diff-b">Action Capture (Trigger .jsonl)</label>
        <select id="can-diff-b" bind:value={diffActLog}>
          <option value="">Select action CAN log…</option>
          {#each canLogs as lg (lg.path)}
            <option value={lg.path}>{lg.path}</option>
          {/each}
        </select>
      </div>
      <button
        class="primary"
        disabled={!diffBaseLog || !diffActLog || diffingCan}
        onclick={() => void runCanDiff()}
      >
        {diffingCan ? 'Analyzing…' : 'Compare Captures'}
      </button>
    </div>

    {#if canDiffRes}
      <div class="meta-bar" transition:slide={{ duration: 150 }}>
        <span class="pill cyan mono">{canDiffRes.only_in_action.length} new in action</span>
        <span class="pill amber mono">{canDiffRes.changed_candidates.length} changed candidates</span>
        <span class="pill mono">{canDiffRes.only_in_baseline.length} only in baseline</span>
        <span class="pill emerald mono">{canDiffRes.unchanged_count} unchanged</span>
      </div>

      {#if canDiffRes.only_in_action.length > 0 || canDiffRes.changed_candidates.length > 0}
        <div class="table-wrap" style="max-height: 240px; margin-top:6px">
          <table class="data-table mono">
            <thead>
              <tr>
                <th>Arb ID</th>
                <th>Status</th>
                <th>Novel Bit Mask</th>
                <th>Baseline → Action Sample</th>
                <th>Counters / Hz</th>
              </tr>
            </thead>
            <tbody>
              {#each canDiffRes.only_in_action as row (`new-${row.arbitration_id}`)}
                <tr>
                  <td class="c-cyan">{row.arbitration_id}</td>
                  <td><span class="pill emerald">NEW</span></td>
                  <td>—</td>
                  <td>{row.action_sample_hex || '—'}</td>
                  <td>{row.action_hz ? `${row.action_hz} Hz` : `${row.action_count}f`}</td>
                </tr>
              {/each}
              {#each canDiffRes.changed_candidates as row (`chg-${row.arbitration_id}`)}
                <tr>
                  <td class="c-cyan">{row.arbitration_id}</td>
                  <td><span class="pill amber">CHANGED</span></td>
                  <td class="c-amber">{row.novel_bit_mask || '—'}</td>
                  <td>{row.baseline_sample_hex || '—'} → {row.action_sample_hex || '—'}</td>
                  <td>
                    {#if row.counters && row.counters.length > 0}
                      {row.counters.map((c) => `B${c.byte}:${c.kind}`).join(', ')}
                    {:else if row.hz_delta !== null && row.hz_delta !== undefined}
                      Δ{row.hz_delta >= 0 ? '+' : ''}{row.hz_delta} Hz
                    {:else}
                      —
                    {/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    {/if}
  </section>
</div>

<style>
  .uds-sweep-box {
    margin-top: 12px;
    padding-top: 10px;
    border-top: 1px solid var(--border);
  }
  .c-amber {
    color: var(--amber);
  }
  .view-stack {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .meta-bar {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    margin-top: 10px;
  }
  .filter-input {
    margin-left: auto;
    width: 190px;
  }
  .id-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    margin-top: 8px;
  }
  .chip {
    padding: 2px 7px;
    font-size: 11px;
    border-radius: 99px;
    background: var(--bg-0);
  }
  .chip.sel {
    background: var(--cyan-dim);
    border-color: var(--cyan);
    color: var(--cyan);
  }
  .table-wrap {
    margin-top: 8px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    max-height: 300px;
    overflow: auto;
    background: var(--bg-0);
  }
  .can-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 11.5px;
  }
  .can-table th {
    position: sticky;
    top: 0;
    background: var(--bg-2);
    text-align: left;
    padding: 5px 8px;
    border-bottom: 1px solid var(--border);
    color: var(--text-2);
    font-weight: 600;
  }
  .can-table td {
    padding: 4px 8px;
    border-bottom: 1px solid rgba(35, 44, 59, 0.55);
  }
  .can-table tbody tr:hover {
    background: var(--bg-hover);
    cursor: pointer;
  }
  .summary-wrap {
    max-height: 210px;
  }
  .can-table tbody tr.sel-row {
    background: var(--cyan-dim);
  }
  .arb {
    color: var(--cyan);
    font-weight: 600;
  }
  .data-cell {
    display: flex;
    gap: 4px;
    flex-wrap: nowrap;
  }
  .byte {
    padding: 0 3px;
    border-radius: 2px;
  }
  .byte.changed {
    background: var(--amber-dim);
    color: var(--amber);
    font-weight: 700;
  }
  .mini-tag {
    font-size: 9.5px;
    padding: 1px 4px;
    border-radius: 3px;
    font-weight: 700;
  }
  .mini-tag.cyan { background: var(--cyan-dim); color: var(--cyan); }
  .mini-tag.amber { background: var(--amber-dim); color: var(--amber); }
  .emerald { color: var(--emerald); }
  .muted { color: var(--text-2); }
  .dbc-cell {
    max-width: 280px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .tx-rows {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .tx-row {
    display: flex;
    align-items: center;
    gap: 7px;
  }
  .chk {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 11.5px;
    color: var(--text-1);
  }
  .tx-footer {
    margin-top: 10px;
    display: flex;
    align-items: flex-end;
    gap: 10px;
    flex-wrap: wrap;
  }
  .uds-presets {
    display: flex;
    gap: 4px;
    flex-wrap: wrap;
  }
  .uds-result {
    margin-top: 10px;
    padding-top: 10px;
    border-top: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .uds-payload {
    display: flex;
  }
</style>
