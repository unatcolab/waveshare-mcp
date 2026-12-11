<script lang="ts">
  import { untrack } from 'svelte';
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
  const MAX_PREVIEW_FRAMES = 100;
  const LOG_PAGE_SIZE = 250;

  function inRange(value: unknown, min: number, max: number): value is number {
    return typeof value === 'number' && Number.isFinite(value) && value >= min && value <= max;
  }

  function parseHexBytes(text: string): string | null {
    const compact = text.replace(/\s+/g, '');
    return compact.length % 2 === 0 && /^[0-9a-fA-F]*$/.test(compact) ? compact.toUpperCase() : null;
  }

  function parseHexInt(text: string, maxDigits: number): number {
    const hex = text.trim().replace(/^0x/i, '');
    return hex.length <= maxDigits && /^[0-9a-fA-F]+$/.test(hex) ? Number.parseInt(hex, 16) : NaN;
  }

  // Listen state
  let device = $state('waveshare_can_a');
  let bitrate = $state(500000);
  let frameMode = $state<'variable' | 'fixed20'>('variable');
  let durationSec = $state(5.0);
  let dbcPath = $state('');
  let listening = $state(false);
  let captureRes = $state<CanCaptureResult | null>(null);

  // Offline / historical log inspection
  let loadedLog = $state<CanLogPageResponse | null>(null);
  let loadedLogPath = $state<string | null>(null);
  let loadedLogSeenInCatalog = false;
  let logLoading = $state(false);
  let logChanged = $state(false);
  let loadedLogFilter = $state<{ text: string; field: 'arb_id' | 'data_q'; arb_id?: string; data_q?: string } | null>(null);
  let logReqSeq = 0;
  let logAbort: AbortController | null = null;
  let filterReloadTimer: ReturnType<typeof setTimeout> | null = null;

  // Filter & expand state
  let arbFilter = $state('');
  let filterField = $state<'arb_id' | 'data_q'>('arb_id');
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
  let canDiffSeq = 0;
  let canDiffAbort: AbortController | null = null;

  // Guided 0x22 UDS DID Sweep (gated on can_tx + HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1)
  let sweepStartDid = $state('0xF180');
  let sweepEndDid = $state('0xF19F');
  let sweepGapMs = $state(50);
  let sweepTimeoutSec = $state(0.5);
  let sweepingUds = $state(false);
  let udsSweepRes = $state<UdsDidSweepResult | null>(null);

  const dbcOptions = $derived(bench.artifacts?.dbc_files ?? []);
  const canLogs = $derived((bench.artifacts?.artifacts ?? []).filter((a) => a.kind === 'can_log'));
  const passiveCanLogs = $derived(canLogs.filter((log) => !/^(?:can_tx_|uds_)/i.test(log.name)));
  const deviceInput = $derived(device.trim());
  const canBusy = $derived(listening || sending || sendingUds || sweepingUds);
  const listenValid = $derived(bench.canInvokeRead && !canBusy && Boolean(deviceInput) && inRange(durationSec, 1, 60));
  const filterText = $derived(arbFilter.trim());
  const filterPending = $derived(
    Boolean(loadedLog && (filterText !== loadedLogFilter?.text || (filterText && filterField !== loadedLogFilter?.field))),
  );
  const filterTooLong = $derived(filterField === 'arb_id' && filterText.length > 32);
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
    const preferred = bench.preferredCanAlias;
    if (!preferred) return;
    untrack(() => {
      device = preferred;
      bench.preferredCanAlias = '';
    });
  });

  $effect(() => {
    const target = bench.selectedCanLogFile;
    if (!target) return;
    untrack(() => {
      bench.selectedCanLogFile = null;
      void openSavedCanLog(target);
    });
  });

  $effect(() => {
    if (!bench.artifacts) return;
    const logs = canLogs;
    const captures = passiveCanLogs;
    const dbcs = dbcOptions;
    untrack(() => {
      if (loadedLogPath) {
        if (logs.some((log) => log.path === loadedLogPath)) {
          loadedLogSeenInCatalog = true;
        } else if (loadedLogSeenInCatalog) {
          clearLoadedCanLog();
        }
      }
      if (dbcPath && !dbcs.includes(dbcPath)) {
        dbcPath = '';
        if (loadedLogPath) void openSavedCanLog(loadedLogPath);
      }
      setDiffLogs(
        captures.some((log) => log.path === diffBaseLog) ? diffBaseLog : '',
        captures.some((log) => log.path === diffActLog) ? diffActLog : '',
      );
    });
  });

  const filteredFrames = $derived.by(() => {
    // Saved-log pages are already filtered and normalized by the backend.
    const q = filterText.toLowerCase();
    const preview = !loadedLogPath ? captureRes?.decoded_preview ?? [] : [];
    const list = loadedLog ? loadedLog.frames : q
      ? preview.filter((f) => f.arbitration_id.toLowerCase().includes(q) || f.data_hex.toLowerCase().includes(q))
      : preview;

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

  function validateFrame(f: CanFrameSpec): { frame: CanFrameSpec; error: string | null } {
    const id = f.id.trim();
    const num = parseHexInt(id, 8);
    const data = f.rtr ? '' : parseHexBytes(f.data_hex);
    const error = Number.isNaN(num) ? 'Invalid hex ID'
      : !f.extended && num > 0x7ff ? 'Standard ID must be ≤ 0x7FF'
      : f.extended && num > 0x1fffffff ? 'Extended ID must be ≤ 0x1FFFFFFF'
      : data === null ? 'Payload must be even hex digits'
      : data.length > 16 ? 'Classic CAN max 8 bytes'
      : null;
    return { frame: { id, extended: f.extended, rtr: f.rtr, data_hex: data ?? '' }, error };
  }

  const validatedFrames = $derived(txFrames.map(validateFrame));
  const txValid = $derived(
    canTxAllowed && !canBusy && Boolean(deviceInput) && txFrames.length >= 1 && txFrames.length <= 16
      && inRange(txGapMs, 1, 1000) && Number.isInteger(txGapMs) && validatedFrames.every((entry) => !entry.error),
  );

  const udsTxNum = $derived(parseHexInt(udsTxId, 8));
  const udsFunctional = $derived(!udsExtended && udsTxNum === 0x7df);
  const udsAddressError = $derived.by(() => {
    const maxId = udsExtended ? 0x1fffffff : 0x7ff;
    if (Number.isNaN(udsTxNum)) return 'Invalid TX hex ID';
    if (udsTxNum > maxId) return `TX ID must be ≤ 0x${maxId.toString(16).toUpperCase()}`;
    if (!udsRxId.trim()) {
      if (!udsExtended && (udsFunctional || (udsTxNum >= 0x7e0 && udsTxNum <= 0x7e7))) return null;
      return 'Enter an RX ID for this TX address.';
    }
    const rxNum = parseHexInt(udsRxId, 8);
    if (Number.isNaN(rxNum)) return 'Invalid RX hex ID';
    if (rxNum > maxId) return `RX ID must be ≤ 0x${maxId.toString(16).toUpperCase()}`;
    return null;
  });
  const pendingValid = $derived(inRange(udsMaxPending, 0, 20) && Number.isInteger(udsMaxPending));
  const udsData = $derived(parseHexBytes(udsDataHex));
  const udsError = $derived.by(() => {
    if (udsAddressError) return udsAddressError;
    if (Number.isNaN(parseHexInt(udsServiceId, 2))) return 'Service ID must be 1 hex byte (0x00–0xFF)';
    if (udsData === null) return 'Payload must be even hex digits';
    if (udsFunctional && udsData.length > 12) return 'Standard 0x7DF functional requests allow at most 6 data bytes.';
    if (udsData.length > 8188) return 'ISO-TP payload exceeds 4094 bytes';
    if (!inRange(udsTimeoutSec, 0.1, 10)) return 'Timeout must be 0.1–10 s';
    if (!pendingValid) return 'Max 0x78 must be a whole number from 0–20';
    return null;
  });
  const sweepError = $derived.by(() => {
    if (udsAddressError) return udsAddressError;
    if (!pendingValid) return 'Max 0x78 above must be a whole number from 0–20';
    const start = parseHexInt(sweepStartDid, 4);
    const end = parseHexInt(sweepEndDid, 4);
    if (Number.isNaN(start) || Number.isNaN(end) || end < start || end - start >= 32) {
      return 'Enter an ascending 16-bit hex range of at most 32 DIDs.';
    }
    if (!inRange(sweepGapMs, 10, 1000) || !Number.isInteger(sweepGapMs)) return 'Gap must be a whole number from 10–1000 ms';
    if (!inRange(sweepTimeoutSec, 0.1, 5)) return 'Timeout must be 0.1–5 s';
    return null;
  });
  const udsValid = $derived(udsAllowed && !canBusy && Boolean(deviceInput) && !udsError);
  const sweepValid = $derived(udsSweepAllowed && !canBusy && Boolean(deviceInput) && !sweepError);

  async function runListen(): Promise<void> {
    if (!listenValid) return;
    clearLoadedCanLog();
    listening = true;
    try {
      const args: Record<string, unknown> = {
        device_alias_or_port: deviceInput,
        can_bitrate: bitrate,
        frame_mode: frameMode,
        duration_sec: durationSec,
        max_preview_frames: MAX_PREVIEW_FRAMES,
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

  function cancelLogLoad(): void {
    if (filterReloadTimer !== null) {
      clearTimeout(filterReloadTimer);
      filterReloadTimer = null;
    }
    ++logReqSeq;
    logAbort?.abort();
    logAbort = null;
    logLoading = false;
  }

  function clearLoadedCanLog(): void {
    cancelLogLoad();
    loadedLog = null;
    loadedLogPath = null;
    loadedLogSeenInCatalog = false;
    logChanged = false;
    expandedRow = null;
    loadedLogFilter = null;
  }

  async function openSavedCanLog(relPath: string, offset = 0, revision?: string): Promise<void> {
    if (revision && (filterPending || logChanged || logLoading)) return;
    cancelLogLoad();
    if (loadedLogPath !== relPath || (loadedLog && loadedLog.dbc_applied !== (dbcPath || null))) {
      loadedLog = null;
      loadedLogFilter = null;
      expandedRow = null;
      logChanged = false;
    }
    if (loadedLogPath !== relPath) {
      loadedLogSeenInCatalog = canLogs.some((log) => log.path === relPath);
    }
    loadedLogPath = relPath;
    if (filterTooLong) return;

    const reqId = logReqSeq;
    const abort = new AbortController();
    const gen = bench.authSessionGen;
    logAbort = abort;
    logLoading = true;
    const field = filterField;
    const { text, field: appliedField, ...filter } = (revision && loadedLogFilter) || {
      text: filterText,
      field,
      arb_id: filterText && field === 'arb_id' ? filterText : undefined,
      data_q: filterText && field === 'data_q' ? filterText : undefined,
    };
    try {
      const page = await api.getCanLog(relPath, {
        offset,
        limit: LOG_PAGE_SIZE,
        ...filter,
        revision,
        dbc: dbcPath || undefined,
        signal: abort.signal,
      });
      if (reqId !== logReqSeq || gen !== bench.authSessionGen) return;
      loadedLog = page;
      loadedLogFilter = { text, field: appliedField, ...filter };
      logChanged = false;
      expandedRow = null;
    } catch (e) {
      if (reqId !== logReqSeq || gen !== bench.authSessionGen || bench.handleUnauthorized(e, gen)) return;
      if (e instanceof Error && 'status' in e) {
        if (e.status === 409) {
          logChanged = true;
          return;
        }
        if (!revision && e.status === 404) clearLoadedCanLog();
      }
      bench.reportException(e, 'read_can_log', gen);
    } finally {
      if (reqId === logReqSeq) {
        logAbort = null;
        logLoading = false;
      }
    }
  }

  async function runSend(): Promise<void> {
    if (!txValid) return;
    sending = true;
    try {
      const res = await bench.callTool<CanWriteResult>('send_can_frames', {
        device_alias_or_port: deviceInput,
        can_bitrate: bitrate,
        frame_mode: frameMode,
        frames: validatedFrames.map(({ frame }) => frame),
        inter_frame_gap_ms: txGapMs,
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
      cancelLogLoad();
      invalidateCanDiff();
    };
  });

  function setArbFilter(next: string, immediate = false): void {
    const previous = filterText;
    arbFilter = next;
    if (!loadedLogPath || (!immediate && filterText === previous)) return;
    const target = loadedLogPath;
    if (immediate) {
      void openSavedCanLog(target);
      return;
    }
    cancelLogLoad();
    if (filterTooLong) return;
    filterReloadTimer = setTimeout(() => {
      filterReloadTimer = null;
      void openSavedCanLog(target);
    }, 220);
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
    if (!udsValid) return;
    sendingUds = true;
    try {
      const args: Record<string, unknown> = {
        device_alias_or_port: deviceInput,
        can_bitrate: bitrate,
        frame_mode: frameMode,
        tx_id: udsTxId.trim(),
        extended: udsExtended,
        service_id: udsServiceId.trim(),
        data_hex: udsData,
        timeout_sec: udsTimeoutSec,
        max_response_pending: udsMaxPending,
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

  function invalidateCanDiff(): void {
    ++canDiffSeq;
    canDiffAbort?.abort();
    canDiffAbort = null;
    canDiffRes = null;
    diffingCan = false;
  }

  function setDiffLogs(baseline: string, action: string): void {
    if (baseline === diffBaseLog && action === diffActLog) return;
    invalidateCanDiff();
    diffBaseLog = baseline;
    diffActLog = action;
  }

  async function runCanDiff(): Promise<void> {
    invalidateCanDiff();
    if (!diffBaseLog || !diffActLog) return;
    const reqId = canDiffSeq;
    const abort = new AbortController();
    const gen = bench.authSessionGen;
    canDiffAbort = abort;
    diffingCan = true;
    try {
      const result = await api.diffCanLogs(diffBaseLog, diffActLog, abort.signal);
      if (reqId === canDiffSeq && gen === bench.authSessionGen) canDiffRes = result;
    } catch (e) {
      if (reqId === canDiffSeq && gen === bench.authSessionGen && !bench.handleUnauthorized(e, gen)) {
        bench.reportException(e, 'diff_can_logs', gen);
      }
    } finally {
      if (reqId === canDiffSeq) {
        canDiffAbort = null;
        diffingCan = false;
      }
    }
  }

  async function runUdsSweep(): Promise<void> {
    if (!sweepValid) return;
    sweepingUds = true;
    try {
      const args: Record<string, unknown> = {
        device_alias_or_port: deviceInput,
        can_bitrate: bitrate,
        frame_mode: frameMode,
        tx_id: udsTxId.trim(),
        extended: udsExtended,
        start_did: sweepStartDid.trim(),
        end_did: sweepEndDid.trim(),
        timeout_sec: sweepTimeoutSec,
        inter_request_gap_ms: sweepGapMs,
        max_response_pending: udsMaxPending,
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
      {#if canLogs.length > 0 || loadedLogPath}
        <select
          class="mono"
          style="max-width: 240px"
          value={loadedLogPath ?? ''}
          aria-label="Saved CAN log"
          onchange={(e) => {
            const v = e.currentTarget.value;
            if (v) void openSavedCanLog(v);
            else clearLoadedCanLog();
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
          value={dbcPath}
          onchange={(e) => {
            dbcPath = e.currentTarget.value;
            setArbFilter(arbFilter, true);
          }}
        >
          <option value="">(raw hex only)</option>
          {#each dbcOptions as d}
            <option value={d}>{d}</option>
          {/each}
        </select>
      </div>

      <button class="primary" disabled={!listenValid} onclick={() => void runListen()}>
        {listening ? 'Listening…' : 'Listen CAN'}
      </button>
    </div>

    {#if logChanged && loadedLogPath}
      <div class="notice crimson">
        <span role="status">The CAN log or DBC changed. Reload to use the current files.</span>
        <button class="chip" disabled={logLoading} onclick={() => loadedLogPath && void openSavedCanLog(loadedLogPath)}>
          Reload from first page
        </button>
      </div>
    {/if}

    {#if captureRes || loadedLogPath}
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
              disabled={logLoading || logChanged || filterPending || loadedLog.offset <= 0}
              onclick={() => loadedLog && void openSavedCanLog(
                loadedLog.path, Math.max(0, loadedLog.offset - LOG_PAGE_SIZE), loadedLog.revision,
              )}
            >
              ◀ Prev
            </button>
            <button
              class="chip mono"
              disabled={logLoading || logChanged || filterPending || loadedLog.offset + loadedLog.limit >= loadedLog.total_matched}
              onclick={() => loadedLog && void openSavedCanLog(
                loadedLog.path, loadedLog.offset + LOG_PAGE_SIZE, loadedLog.revision,
              )}
            >
              Next ▶
            </button>
          {/if}
        {:else if !loadedLogPath && captureRes}
          <span class="pill cyan mono">{captureRes.bitrate / 1000} kbps · {captureRes.device_mode}</span>
          <span class="pill mono">{captureRes.total_frames} frames</span>
          <span class="pill mono">{captureRes.unique_arbitration_ids.length} IDs{captureRes.ids_truncated ? '+' : ''}</span>
          <span class="pill mono">trailing {captureRes.trailing_candidate_bytes} B</span>
          <span class="pill mono" title={captureRes.log_sha256}>sha {shortSha(captureRes.log_sha256)}</span>
        {/if}

        {#if loadedLogPath}
          <select
            class="mono"
            style="width:auto; min-width:96px"
            aria-label="Saved CAN log filter field"
            bind:value={filterField}
            onchange={() => {
              if (loadedLogPath && filterText) setArbFilter(arbFilter, true);
            }}
          >
            <option value="arb_id">Arb ID</option>
            <option value="data_q">Data hex</option>
          </select>
        {/if}
        <input
          class="mono filter-input"
          type="text"
          maxlength={loadedLogPath && filterField === 'arb_id' ? 32 : 64}
          aria-label="Filter CAN frames by arbitration ID or hex data"
          aria-invalid={Boolean(loadedLogPath && filterTooLong)}
          value={arbFilter}
          oninput={(e) => setArbFilter((e.currentTarget as HTMLInputElement).value, false)}
          onkeydown={(e) => { if (e.key === 'Enter') setArbFilter(arbFilter, true); }}
          placeholder={loadedLogPath ? (filterField === 'arb_id' ? 'Filter Arb ID (e.g. 0x123)…' : 'Filter payload hex (e.g. AABB)…') : 'Filter Arb ID / hex…'}
        />
      </div>
      {#if loadedLogPath && filterTooLong}
        <div class="notice amber">Arbitration ID filters can be at most 32 characters.</div>
      {:else if filterPending}
        <div class="notice amber" role="status">The displayed page uses the previous filter. Press Enter to apply the new filter now.</div>
      {/if}
      {#if !loadedLogPath && captureRes && (captureRes.total_frames > captureRes.decoded_preview.length || captureRes.capture_truncated || captureRes.preview_truncated)}
        <div class="notice amber" role="status">
          <span>
            Preview: {captureRes.decoded_preview.length} of {captureRes.total_frames} recorded frames.
            {captureRes.capture_truncated ? 'Capture was truncated; the saved log contains only recorded frames.' : ''}
          </span>
          {#if captureRes.log_path}
            <button class="chip" onclick={() => captureRes?.log_path && bench.openCanLog(captureRes.log_path)}>Open Saved Log</button>
          {/if}
        </div>
      {/if}

      {#if uniqueIds.length > 0}
        <div class="id-chips">
          <button class="chip mono" class:sel={!arbFilter} onclick={() => setArbFilter('', true)}>ALL</button>
          {#each uniqueIds.slice(0, 28) as uid (uid)}
            {@const chipActive = arbFilter.toLowerCase() === uid.toLowerCase() && (!loadedLogPath || filterField === 'arb_id')}
            <button
              class="chip mono"
              class:sel={chipActive}
              onclick={() => {
                filterField = 'arb_id';
                setArbFilter(chipActive ? '' : uid, true);
              }}
            >
              {uid}
            </button>
          {/each}
        </div>
      {/if}

      {#if !loadedLogPath && (captureRes?.id_summaries?.length ?? 0) > 0}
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
            {#if validatedFrames[idx]?.error}
              <span class="pill crimson">{validatedFrames[idx].error}</span>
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
          disabled={!txValid}
          onclick={() => void runSend()}
        >
          {sending ? 'Submitting…' : `Submit ${txFrames.length} Frame${txFrames.length > 1 ? 's' : ''}`}
        </button>
      </div>

      {#if txRes}
        <div class="meta-bar" transition:slide={{ duration: 160 }}>
          <span class="pill emerald mono">{txRes.frames_submitted} submitted to adapter</span>
          <span class="pill {txRes.adapter_restored_silent ? 'cyan' : 'crimson'}">
            {txRes.adapter_restored_silent ? 'Restore command queued; mode unconfirmed' : 'Silent restore failed'}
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

        <div class="field" style="min-width: 148px">
          <label for="uds-rx">RX ID</label>
          <input id="uds-rx" class="mono" type="text" bind:value={udsRxId} placeholder="Auto for 7DF / 7E0–7E7" aria-describedby="uds-rx-hint" />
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
          disabled={!udsValid}
          onclick={() => void runUdsRequest()}
        >
          {sendingUds ? 'Exchanging…' : 'Send UDS Request'}
        </button>
        {#if udsError}
          <span class="pill crimson">{udsError}</span>
        {/if}
      </div>
      <div id="uds-rx-hint" class="muted">
        Leave RX blank for standard TX 0x7E0–0x7E7 (TX + 8) or 0x7DF (responders 0x7E8–0x7EF). Other TX IDs require an RX ID.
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
              {udsRes.adapter_restored_silent ? 'Restore command queued; mode unconfirmed' : 'Silent restore failed'}
            </span>
            {#if udsRes.host_submission_complete === false}
              <span class="pill crimson">Host submission incomplete</span>
            {/if}
            {#if udsRes.transcript_truncated}
              <span class="pill amber">Transcript truncated</span>
            {/if}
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
            disabled={!sweepValid}
            onclick={() => void runUdsSweep()}
          >
            {sweepingUds ? 'Sweeping 0x22…' : 'Sweep 0x22 DIDs'}
          </button>
          {#if sweepError}
            <span class="pill crimson">{sweepError}</span>
          {/if}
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
        <select id="can-diff-a" value={diffBaseLog} onchange={(e) => setDiffLogs(e.currentTarget.value, diffActLog)}>
          <option value="">Select baseline CAN log…</option>
          {#each passiveCanLogs as lg (lg.path)}
            <option value={lg.path}>{lg.path}</option>
          {/each}
        </select>
      </div>
      <div class="field" style="flex:1; min-width:190px">
        <label for="can-diff-b">Action Capture (Trigger .jsonl)</label>
        <select id="can-diff-b" value={diffActLog} onchange={(e) => setDiffLogs(diffBaseLog, e.currentTarget.value)}>
          <option value="">Select action CAN log…</option>
          {#each passiveCanLogs as lg (lg.path)}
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
      <div class="meta-bar">
        <span>Baseline: <code>{canDiffRes.baseline_path}</code></span>
        <span>Action: <code>{canDiffRes.action_path}</code></span>
      </div>
      {#if canDiffRes.truncated}
        <div class="notice amber" role="status">
          Partial evidence: comparison limits were reached. Counts below describe observed results only; absence is not conclusive.
        </div>
      {/if}
      <div class="meta-bar" transition:slide={{ duration: 150 }}>
        <span class="pill cyan mono">{canDiffRes.only_in_action.length} new in action</span>
        <span class="pill amber mono">{canDiffRes.changed_candidates.length} changed candidates</span>
        <span class="pill mono">{canDiffRes.only_in_baseline.length} only in baseline</span>
        <span class="pill emerald mono">{canDiffRes.unchanged_count} unchanged</span>
      </div>

      {#if canDiffRes.only_in_action.length > 0 || canDiffRes.changed_candidates.length > 0 || canDiffRes.only_in_baseline.length > 0}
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
              {#each canDiffRes.only_in_action as row (`new-${row.arbitration_id}:${row.extended ? 'ext' : 'std'}`)}
                <tr>
                  <td class="c-cyan">{row.arbitration_id}{#if row.extended} <span class="pill">EXT</span>{/if}</td>
                  <td><span class="pill emerald">NEW</span></td>
                  <td>—</td>
                  <td>{row.action_sample_hex || '—'}</td>
                  <td>{row.action_hz ? `${row.action_hz} Hz` : `${row.action_count}f`}</td>
                </tr>
              {/each}
              {#each canDiffRes.changed_candidates as row (`chg-${row.arbitration_id}:${row.extended ? 'ext' : 'std'}`)}
                <tr>
                  <td class="c-cyan">{row.arbitration_id}{#if row.extended} <span class="pill">EXT</span>{/if}</td>
                  <td>
                    <span class="pill amber">CHANGED</span>
                    {#if row.rtr_changed}<span class="pill amber">RTR</span>{/if}
                  </td>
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
              {#each canDiffRes.only_in_baseline as row (`base-${row.arbitration_id}:${row.extended ? 'ext' : 'std'}`)}
                <tr>
                  <td class="c-cyan">{row.arbitration_id}{#if row.extended} <span class="pill">EXT</span>{/if}</td>
                  <td><span class="pill">ONLY BASELINE</span></td>
                  <td>—</td>
                  <td>{row.baseline_sample_hex || '—'} → —</td>
                  <td>{row.baseline_hz ? `${row.baseline_hz} Hz` : `${row.baseline_count}f`}</td>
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
