<script lang="ts">
  import { untrack } from 'svelte';
  import { api, formatBytes, formatTime, shortSha } from '../lib/api';
  import { bench } from '../lib/store.svelte';
  import type { BinaryDiffResponse, HexDiffSliceResponse } from '../lib/types';
  import HexViewer from '../components/HexViewer.svelte';
  let kindFilter = $state<string>('all');
  let searchQuery = $state('');
  let uploading = $state(false);
  let uploadResult = $state.raw<{ path: string; message: string } | null>(null);
  let uploadWarning = $state<string | null>(null);
  let fileInput: HTMLInputElement;
  let dragOver = $state(false);

  // Side-by-side Binary Diff & Patch Verifier state
  const HEX_DIFF_PAGE_SIZE = 512;
  let viewerMode = $state<'hex' | 'diff'>('hex');
  let diffPathA = $state('');
  let diffPathB = $state('');
  let diffPadByte = $state<number | null>(null);
  let diffLoading = $state(false);
  let diffRes = $state.raw<BinaryDiffResponse | null>(null);
  let diffError = $state<string | null>(null);
  let hexDiffSlice = $state.raw<HexDiffSliceResponse | null>(null);
  let hexDiffLoading = $state(false);
  let diffOffsetInput = $state('0x0');
  let diffOffsetError = $state<string | null>(null);
  let diffAbort: AbortController | null = null;
  let hexDiffAbort: AbortController | null = null;
  let pendingDiffResume = false;
  let pendingHexDiffOffset: number | null = null;
  let lastHexFile: string | null = null;
  let lastHexOpenSeq: number | undefined;
  let navigationSeq = 0;

  const artifacts = $derived(bench.artifacts?.artifacts ?? []);
  const diffMaxSize = $derived(diffRes ? Math.max(diffRes.size_a, diffRes.size_b) : 0);
  const diffVisible = $derived(viewerMode === 'diff' && bench.activeTab === 'artifacts');

  const filtered = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return artifacts.filter((a) => {
      if (kindFilter === 'dumps' && a.directory !== 'dumps') return false;
      if (kindFilter === 'can' && a.kind !== 'can_log' && a.kind !== 'dbc') return false;
      if (kindFilter === 'serial' && !a.kind.startsWith('serial_')) return false;
      if (q && !a.path.toLowerCase().includes(q) && !a.kind.toLowerCase().includes(q)) return false;
      return true;
    });
  });

  $effect(() => {
    if (viewerMode === 'hex' && !uploading && !bench.selectedHexFile && artifacts.length > 0) {
      bench.selectedHexFile = artifacts[0].path;
    }
  });

  $effect(() => {
    const selected = bench.selectedHexFile;
    const seq = bench.hexOpenSeq;
    if (selected && (selected !== lastHexFile || seq !== lastHexOpenSeq)) {
      ++navigationSeq;
      untrack(() => setViewerMode('hex'));
    }
    lastHexFile = selected;
    lastHexOpenSeq = seq;
  });

  $effect(() => {
    const handoff = bench.pendingBinaryDiff;
    if (!handoff || bench.activeTab !== 'artifacts') return;
    untrack(() => {
      bench.pendingBinaryDiff = null;
      ++navigationSeq;
      setViewerMode('diff');
      diffPathA = handoff.pathA;
      diffPathB = handoff.pathB;
      diffPadByte =
        typeof handoff.padByte === 'number' && Number.isInteger(handoff.padByte) && handoff.padByte >= 0 && handoff.padByte <= 255
          ? handoff.padByte
          : null;
      void runBinaryDiff();
    });
  });

  $effect(() => {
    const isDiffVisible = diffVisible;
    untrack(() => {
      if (!isDiffVisible) {
        if (diffAbort) pendingDiffResume = true;
        if (hexDiffAbort && pendingHexDiffOffset === null) {
          pendingHexDiffOffset = hexDiffSlice?.offset ?? diffRes?.regions[0]?.offset ?? 0;
        }
        abortDiffRequests();
      } else if (pendingDiffResume && diffPathA && diffPathB) {
        pendingDiffResume = false;
        void runBinaryDiff();
      } else if (pendingHexDiffOffset !== null && diffRes && diffMaxSize > 0) {
        const offset = pendingHexDiffOffset;
        pendingHexDiffOffset = null;
        void loadHexDiffSlice(offset);
      }
    });
  });
  $effect(() => () => {
    pendingDiffResume = false;
    pendingHexDiffOffset = null;
    abortDiffRequests();
  });

  function setViewerMode(mode: 'hex' | 'diff'): void {
    if (viewerMode === mode) return;
    ++navigationSeq;
    viewerMode = mode;
  }

  function inspect(path: string): void {
    if (bench.selectedHexFile !== path) ++navigationSeq;
    bench.selectedHexFile = path;
    setViewerMode('hex');
  }

  async function handleFileUpload(file: File | null): Promise<void> {
    if (!file || uploading) return;
    const gen = bench.authSessionGen;
    const startSubView = viewerMode;
    const startHexFile = bench.selectedHexFile;
    const startHexOpenSeq = bench.hexOpenSeq;
    const startNavigation = navigationSeq;
    uploading = true;
    dragOver = false;
    uploadResult = null;
    uploadWarning = null;
    try {
      const { artifact } = await api.uploadArtifact(file);
      if (gen !== bench.authSessionGen) return;
      uploadResult = {
        path: artifact.path,
        message: `Saved ${artifact.path} (${formatBytes(artifact.size_bytes)}, sha256 ${shortSha(artifact.sha256)})`,
      };
      await bench.refreshArtifacts();
      if (gen === bench.authSessionGen && bench.activeTab === 'artifacts' && !bench.pendingBinaryDiff &&
          navigationSeq === startNavigation && viewerMode === startSubView &&
          bench.selectedHexFile === startHexFile && bench.hexOpenSeq === startHexOpenSeq) {
        inspect(artifact.path);
      }
    } catch (e) {
      if (!bench.handleUnauthorized(e, gen)) bench.reportException(e, 'upload_artifact', gen);
    } finally {
      uploading = false;
    }
  }

  function onDragOver(e: DragEvent): void {
    e.preventDefault();
    if (!uploading) dragOver = true;
  }

  function onDrop(e: DragEvent): void {
    e.preventDefault();
    if (uploading) return;
    dragOver = false;
    const files = e.dataTransfer?.files;
    if (files && files.length > 1) {
      uploadWarning = 'Drop one file at a time';
      return;
    }
    void handleFileUpload(files?.[0] ?? null);
  }

  function abortDiffRequests(): void {
    diffAbort?.abort();
    diffAbort = null;
    hexDiffAbort?.abort();
    hexDiffAbort = null;
    diffLoading = false;
    hexDiffLoading = false;
  }

  function clearDiff(markIntent = false): void {
    if (markIntent) ++navigationSeq;
    pendingDiffResume = false;
    pendingHexDiffOffset = null;
    abortDiffRequests();
    diffRes = null;
    hexDiffSlice = null;
    diffError = null;
    diffOffsetInput = '0x0';
    diffOffsetError = null;
  }

  function ownsDiffRequest(controller: AbortController, gen: number): boolean {
    return !controller.signal.aborted && gen === bench.authSessionGen && diffVisible;
  }

  async function runBinaryDiff(): Promise<void> {
    clearDiff(true);
    if (!diffPathA || !diffPathB || !diffVisible) return;
    const gen = bench.authSessionGen;
    const controller = new AbortController();
    diffAbort = controller;
    diffLoading = true;
    try {
      const res = await api.diffBinaries(diffPathA, diffPathB, {
        max_regions: 256,
        pad_byte: diffPadByte,
        signal: controller.signal,
      });
      if (!ownsDiffRequest(controller, gen)) return;
      diffRes = res;
      if (diffMaxSize > 0) void loadHexDiffSlice(res.regions[0]?.offset ?? 0);
    } catch (e) {
      if (!ownsDiffRequest(controller, gen) || bench.handleUnauthorized(e, gen)) return;
      bench.reportException(e, 'diff_binaries', gen);
      diffError = e instanceof Error ? e.message : String(e);
    } finally {
      if (diffAbort === controller) {
        diffAbort = null;
        diffLoading = false;
      }
    }
  }

  function jumpToDiffOffset(): void {
    const raw = diffOffsetInput.trim();
    const offset = /^(?:0x)?[0-9a-f]+$/i.test(raw) ? Number.parseInt(raw, 16) : NaN;
    if (!Number.isSafeInteger(offset)) {
      diffOffsetError = 'Enter a valid hexadecimal byte offset.';
      return;
    }
    void loadHexDiffSlice(offset, true);
  }

  async function loadHexDiffSlice(offset: number, userAction = false): Promise<void> {
    if (userAction) ++navigationSeq;
    const summary = diffRes;
    if (!summary || !diffMaxSize || !diffVisible) return;
    const aligned = Math.floor(Math.max(0, Math.min(offset, diffMaxSize - 1)) / 16) * 16;
    pendingHexDiffOffset = aligned;
    const gen = bench.authSessionGen;
    hexDiffAbort?.abort();
    const controller = new AbortController();
    hexDiffAbort = controller;
    hexDiffLoading = true;
    diffError = null;
    diffOffsetError = null;
    try {
      const sl = await api.getHexDiffSlice(summary.path_a, summary.path_b, {
        offset: aligned,
        length: HEX_DIFF_PAGE_SIZE,
        pad_byte: summary.pad_byte,
        revision: summary.revision,
        signal: controller.signal,
      });
      if (!ownsDiffRequest(controller, gen)) return;
      pendingHexDiffOffset = null;
      hexDiffSlice = sl;
      diffOffsetInput = '0x' + sl.offset.toString(16);
    } catch (e) {
      if (!ownsDiffRequest(controller, gen) || bench.handleUnauthorized(e, gen)) return;
      pendingHexDiffOffset = null;
      if (e instanceof Error && 'status' in e && (e.status === 409 || e.status === 404)) {
        clearDiff();
        diffError = e.status === 409
          ? 'A file changed. Compare the binaries again.'
          : 'A file is no longer available. Select the files and compare again.';
      } else {
        bench.reportException(e, 'get_hex_diff_slice', gen);
        diffError = e instanceof Error ? e.message : String(e);
      }
    } finally {
      if (hexDiffAbort === controller) {
        hexDiffAbort = null;
        hexDiffLoading = false;
      }
    }
  }
  const hexDiffRows = $derived.by(() => {
    const sl = hexDiffSlice;
    if (!sl) return [];
    const diffSet = new Set(sl.diff_indices);
    const rows: Array<{
      addr: string;
      cells: Array<{ a: string; b: string; diff: boolean }>;
    }> = [];
    for (let row = 0; row < sl.length; row += 16) {
      const cells: Array<{ a: string; b: string; diff: boolean }> = [];
      for (let col = 0; col < 16; col++) {
        const idx = row + col;
        if (idx >= sl.length) break;
        const va = idx < sl.bytes_a.length ? sl.bytes_a[idx] : sl.pad_byte;
        const vb = idx < sl.bytes_b.length ? sl.bytes_b[idx] : sl.pad_byte;
        cells.push({
          a: va !== null && va !== undefined ? va.toString(16).padStart(2, '0') : '--',
          b: vb !== null && vb !== undefined ? vb.toString(16).padStart(2, '0') : '--',
          diff: diffSet.has(idx),
        });
      }
      rows.push({
        addr: (sl.offset + row).toString(16).padStart(8, '0'),
        cells,
      });
    }
    return rows;
  });
</script>

<div class="art-layout">
  <section class="art-list-pane card">
    <div class="card-header">
      <div class="card-title">
        <span>WORKSPACE ARTIFACTS</span>
        <span class="pill mono">{artifacts.length}</span>
      </div>
      <button class="tiny" onclick={() => void bench.refreshArtifacts()}>Refresh</button>
    </div>

    {#if bench.artifactsError}
      <div class="notice amber action-notice" role="status">
        <span>Could not refresh artifacts. {bench.artifactsError}</span>
        <button class="tiny" onclick={() => void bench.refreshArtifacts()}>Retry</button>
      </div>
    {/if}

    <div class="filter-row">
      <input type="text" bind:value={searchQuery} placeholder="Filter files…" style="flex:1" />
      <div class="chips">
        {#each [['all', 'All'], ['dumps', 'Dumps'], ['serial', 'UART'], ['can', 'CAN/DBC']] as [k, lbl]}
          <button class="chip" class:sel={kindFilter === k} onclick={() => (kindFilter = k)}>{lbl}</button>
        {/each}
      </div>
    </div>

    <div role="group" aria-label="Artifact upload" ondragover={onDragOver}
      ondragleave={() => (dragOver = false)} ondrop={onDrop}>
      <input
        bind:this={fileInput}
        type="file"
        accept=".dbc,.bin"
        hidden
        onchange={(e) => {
          void handleFileUpload(e.currentTarget.files?.[0] ?? null);
          e.currentTarget.value = '';
        }}
      />
      <button type="button" class="dropzone" class:over={!uploading && dragOver} disabled={uploading}
        onclick={() => fileInput.click()}>
        {uploading ? 'Uploading…' : 'Drop or choose a .dbc (≤1 MiB) or .bin (≤64 MiB) file'}
      </button>
    </div>

    {#if uploadWarning}
      <div class="notice amber" role="status">{uploadWarning}</div>
    {/if}
    {#if uploadResult}
      <div class="notice cyan action-notice" role="status">
        <span class="mono">{uploadResult.message}</span>
        <button class="tiny" onclick={() => uploadResult && inspect(uploadResult.path)}>Inspect</button>
      </div>
    {/if}

    <div class="file-scroll">
      {#each filtered as art (art.path)}
        <div class="file-row" class:active={bench.selectedHexFile === art.path}>
          <button
            type="button"
            class="file-hit"
            aria-pressed={bench.selectedHexFile === art.path}
            onclick={() => inspect(art.path)}
          >
            <div class="f-top">
              <span class="mono f-path">{art.path}</span>
              {#if art.verification}
                <span class="pill emerald" title="Paired with .verified.json dual-read sidecar">VERIFIED</span>
              {/if}
            </div>
            {#if art.verification && typeof art.verification.sha256 === 'string'}
              <div class="f-sha mono">
                {art.verification.chip_name || art.verification.model || 'dump'} · sha {shortSha(String(art.verification.sha256))}
              </div>
            {/if}
          </button>
          <div class="f-meta mono">
            <span class="kind">{art.kind}</span>
            <span>{formatBytes(art.size_bytes)}</span>
            <span>{formatTime(art.mtime)}</span>
            {#if art.kind === 'can_log'}
              <button
                type="button"
                class="tiny-link"
                onclick={() => bench.openCanLog(art.path)}
              >
                CAN View
              </button>
            {:else if bench.analysisConnected}
              <button
                type="button"
                class="tiny-link violet-link"
                onclick={() => bench.openInAnalysis(art.path)}
              >
                Analyze
              </button>
            {/if}
          </div>
        </div>
      {:else}
        <div class="empty">
          No artifacts in <code class="mono">{bench.artifacts?.workspace_dir || 'workspace'}</code> yet.
        </div>
      {/each}
    </div>
  </section>

  <section class="hex-pane">
    <div class="pane-tabs">
      <button class="chip" class:sel={viewerMode === 'hex'} onclick={() => setViewerMode('hex')}>
        Hex Inspector
      </button>
      <button
        class="chip"
        class:sel={viewerMode === 'diff'}
        onclick={() => {
          setViewerMode('diff');
          if (!diffPathA && bench.selectedHexFile) diffPathA = bench.selectedHexFile;
          if (!diffPathB && artifacts.length > 1) diffPathB = artifacts.find((a) => a.path !== diffPathA)?.path ?? '';
        }}
      >
        Binary &amp; Hex Diff
      </button>
    </div>

    {#if viewerMode === 'hex'}
      {#if bench.selectedHexFile}
        <HexViewer path={bench.selectedHexFile} />
      {:else}
        <div class="card empty-hex">Select any workspace capture or dump to inspect bytes & ASCII strings.</div>
      {/if}
    {:else}
      <div class="card diff-pane">
        <div class="diff-controls">
          <label class="diff-sel">
            <span>File A (Baseline / Dump)</span>
            <select bind:value={diffPathA} onchange={() => clearDiff(true)}>
              <option value="">Select artifact…</option>
              {#if diffPathA && !artifacts.some((a) => a.path === diffPathA)}
                <option value={diffPathA}>{diffPathA}</option>
              {/if}
              {#each artifacts as a (a.path)}
                <option value={a.path}>{a.path} ({formatBytes(a.size_bytes)})</option>
              {/each}
            </select>
          </label>
          <label class="diff-sel">
            <span>File B (Patched / After)</span>
            <select bind:value={diffPathB} onchange={() => clearDiff(true)}>
              <option value="">Select artifact…</option>
              {#if diffPathB && !artifacts.some((a) => a.path === diffPathB)}
                <option value={diffPathB}>{diffPathB}</option>
              {/if}
              {#each artifacts as a (a.path)}
                <option value={a.path}>{a.path} ({formatBytes(a.size_bytes)})</option>
              {/each}
            </select>
          </label>
          <label class="diff-sel" style="min-width: 150px">
            <span>Tail Pad Byte</span>
            <select
              aria-label="Tail pad byte"
              value={diffPadByte === null ? '' : String(diffPadByte)}
              onchange={(e) => {
                const raw = (e.currentTarget as HTMLSelectElement).value;
                diffPadByte = raw === '' ? null : Number.parseInt(raw, 10);
                clearDiff(true);
              }}
            >
              <option value="">None (exact length)</option>
              <option value="255">0xFF (SPI NOR erased)</option>
              <option value="0">0x00 (zero-padded)</option>
              {#if diffPadByte !== null && diffPadByte !== 0 && diffPadByte !== 255}
                <option value={String(diffPadByte)}>0x{diffPadByte.toString(16).toUpperCase().padStart(2, '0')} (custom)</option>
              {/if}
            </select>
          </label>
          <button
            class="primary small-btn"
            disabled={!diffPathA || !diffPathB || diffLoading}
            onclick={() => void runBinaryDiff()}
          >
            {diffLoading ? 'Comparing…' : 'Compare Binaries'}
          </button>
        </div>

        {#if diffError}
          <div class="notice crimson" role="status">{diffError}</div>
        {/if}

        {#if diffRes}
          <div class="diff-summary mono">
            <span class="pill {diffRes.identical ? 'emerald' : 'amber'}">
              {diffRes.identical ? (diffRes.exact_same_bytes ? 'IDENTICAL' : 'IDENTICAL (PADDED)') : `${formatBytes(diffRes.total_differing_bytes)} differ (${diffRes.total_regions} regions)`}
            </span>
            <span>SHA A: <code>{shortSha(diffRes.sha256_a)}</code></span>
            <span>SHA B: <code>{shortSha(diffRes.sha256_b)}</code></span>
            <span>
              Entropy: {diffRes.entropy_a.toFixed(3)} → {diffRes.entropy_b.toFixed(3)}
              ({diffRes.entropy_delta >= 0 ? '+' : ''}{diffRes.entropy_delta.toFixed(3)})
            </span>
          </div>

          {#if diffRes.total_regions > diffRes.regions.length}
            <div class="diff-count">Showing {diffRes.regions.length} of {diffRes.total_regions} differing regions</div>
          {/if}
          {#if diffRes.regions.length > 0}
            <div class="diff-regions">
              {#each diffRes.regions as reg (reg.offset)}
                <button
                  type="button"
                  class="reg-chip mono"
                  disabled={hexDiffLoading}
                  onclick={() => void loadHexDiffSlice(reg.offset, true)}
                >
                  {reg.offset_hex} (+{reg.length}B · {reg.kind})
                </button>
              {/each}
            </div>
          {/if}

          {#if diffMaxSize === 0}
            <div class="empty">Both files are empty (0 bytes)</div>
          {:else}
            <form class="diff-offset" onsubmit={(e) => { e.preventDefault(); jumpToDiffOffset(); }}>
              <label for="diff-offset">Hex offset</label>
              <input id="diff-offset" class="mono" type="text" bind:value={diffOffsetInput}
                oninput={() => (diffOffsetError = null)} aria-invalid={diffOffsetError !== null}
                aria-describedby={diffOffsetError ? 'diff-offset-error' : undefined} />
              <button class="tiny" type="submit" disabled={hexDiffLoading}>Jump</button>
              {#if diffOffsetError}
                <span class="notice amber" id="diff-offset-error" role="status">{diffOffsetError}</span>
              {/if}
            </form>
          {/if}

          {#if hexDiffSlice}
            {@const page = hexDiffSlice}
            <div class="hex-diff-nav mono">
              <button
                class="tiny"
                disabled={hexDiffLoading || page.offset <= 0}
                onclick={() => void loadHexDiffSlice(page.offset - HEX_DIFF_PAGE_SIZE, true)}
              >
                ← Prev 512 B
              </button>
              <span>
                Offset 0x{page.offset.toString(16).padStart(8, '0')} · {page.diff_count} diff bytes in slice
              </span>
              <button
                class="tiny"
                disabled={hexDiffLoading || page.offset + HEX_DIFF_PAGE_SIZE >= diffMaxSize}
                onclick={() => void loadHexDiffSlice(page.offset + HEX_DIFF_PAGE_SIZE, true)}
              >
                Next 512 B →
              </button>
            </div>
            <div class="hex-diff-grid mono">
              {#each hexDiffRows as row (row.addr)}
                <div class="hd-row">
                  <span class="hd-addr">{row.addr}</span>
                  <span class="hd-side">
                    {#each row.cells as c, ci (ci)}
                      <span class="hd-byte" class:changed={c.diff}>{c.a}</span>
                    {/each}
                  </span>
                  <span class="hd-sep">│</span>
                  <span class="hd-side">
                    {#each row.cells as c, ci (ci)}
                      <span class="hd-byte" class:changed-b={c.diff}>{c.b}</span>
                    {/each}
                  </span>
                </div>
              {/each}
            </div>
          {/if}
        {/if}
      </div>
    {/if}
  </section>
</div>

<style>
  .art-layout {
    display: grid;
    grid-template-columns: 340px 1fr;
    gap: 10px;
    height: calc(100vh - 122px);
    min-height: 400px;
  }
  .art-list-pane {
    display: flex;
    flex-direction: column;
    gap: 8px;
    min-height: 0;
    overflow: hidden;
  }
  .hex-pane {
    min-height: 0;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .pane-tabs {
    display: flex;
    gap: 6px;
  }
  .diff-pane {
    display: flex;
    flex-direction: column;
    gap: 10px;
    flex: 1 1 auto;
    min-height: 0;
    overflow: hidden;
  }
  .diff-controls {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: flex-end;
  }
  .diff-sel {
    display: flex;
    flex-direction: column;
    gap: 3px;
    font-size: 11px;
    color: var(--text-2);
    flex: 1 1 200px;
  }
  .diff-summary {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    font-size: 11.5px;
    color: var(--text-1);
  }
  .diff-count,
  .diff-offset {
    color: var(--text-1);
    font-size: 11px;
  }
  .diff-offset,
  .action-notice {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }
  .diff-offset input {
    width: 110px;
  }
  .action-notice span {
    overflow-wrap: anywhere;
  }
  .diff-regions {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    flex: 0 0 auto;
    max-height: 76px;
    overflow-y: auto;
  }
  .reg-chip {
    font-size: 10.5px;
    padding: 2px 6px;
    background: var(--bg-0);
  }
  .hex-diff-nav {
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 6px;
    align-items: center;
    font-size: 11px;
    color: var(--text-2);
  }
  .hex-diff-grid {
    flex: 1 1 auto;
    min-height: 0;
    overflow: auto;
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 6px 8px;
    font-size: 11px;
  }
  .hd-row {
    display: flex;
    gap: 8px;
    line-height: 1.5;
    white-space: nowrap;
  }
  .hd-addr {
    color: var(--text-2);
  }
  .hd-side {
    display: flex;
    gap: 4px;
  }
  .hd-sep {
    color: var(--border-strong);
  }
  .hd-byte.changed {
    background: rgba(244, 63, 94, 0.25);
    color: var(--crimson);
    border-radius: 2px;
  }
  .hd-byte.changed-b {
    background: rgba(16, 185, 129, 0.25);
    color: var(--emerald);
    border-radius: 2px;
  }
  .filter-row {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .chips {
    display: flex;
    gap: 4px;
  }
  .chip {
    padding: 2px 8px;
    font-size: 11px;
    background: var(--bg-0);
  }
  .chip.sel {
    background: var(--cyan-dim);
    border-color: var(--cyan);
    color: var(--cyan);
  }
  .dropzone {
    display: block;
    width: 100%;
    text-align: center;
    padding: 7px 8px;
    border: 1px dashed var(--border-strong);
    border-radius: var(--radius-sm);
    font-size: 11px;
    color: var(--text-2);
    cursor: pointer;
    transition: border-color var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease);
  }
  .dropzone:not(:disabled):hover,
  .dropzone.over {
    border-color: var(--cyan);
    background: var(--cyan-dim);
    color: var(--cyan);
  }
  .file-scroll {
    flex: 1 1 auto;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .file-row {
    padding: 7px 8px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg-0);
    cursor: pointer;
    display: flex;
    flex-direction: column;
    gap: 3px;
    transition: border-color var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease);
  }
  .file-row:hover {
    border-color: var(--border-strong);
    background: var(--bg-2);
  }
  .file-row.active {
    border-color: var(--cyan);
    background: var(--cyan-dim);
  }
  .file-hit {
    width: 100%;
    padding: 0;
    border: none;
    background: transparent;
    display: flex;
    flex-direction: column;
    align-items: stretch;
    gap: 3px;
    text-align: left;
    font-weight: 400;
  }
  .file-hit:hover {
    background: transparent;
    border: none;
  }
  .f-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }
  .f-path {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text-0);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .f-meta {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 10.5px;
    color: var(--text-2);
  }
  .kind {
    color: var(--cyan);
  }
  .f-sha {
    font-size: 10.5px;
    color: var(--emerald);
  }
  .tiny {
    padding: 2px 7px;
    font-size: 11px;
  }
  .tiny-link {
    margin-left: auto;
    padding: 1px 6px;
    font-size: 10px;
    color: var(--cyan);
    border-color: rgba(56, 189, 248, 0.35);
  }
  .violet-link {
    color: var(--violet);
    border-color: rgba(167, 139, 250, 0.4);
  }
  .empty,
  .empty-hex {
    color: var(--text-2);
    font-size: 12px;
    padding: 20px;
    text-align: center;
  }
  @media (max-width: 900px) {
    .art-layout {
      grid-template-columns: 1fr;
      height: auto;
    }
  }
</style>
