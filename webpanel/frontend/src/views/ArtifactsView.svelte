<script lang="ts">
  import { api, formatBytes, formatTime, shortSha } from '../lib/api';
  import { bench } from '../lib/store.svelte';
  import type { BinaryDiffResponse, HexDiffSliceResponse } from '../lib/types';
  import HexViewer from '../components/HexViewer.svelte';

  let kindFilter = $state<string>('all');
  let searchQuery = $state('');
  let uploading = $state(false);
  let uploadMsg = $state<string | null>(null);
  let dragOver = $state(false);

  // Side-by-side Binary Diff & Patch Verifier state
  let viewerMode = $state<'hex' | 'diff'>('hex');
  let diffPathA = $state('');
  let diffPathB = $state('');
  let diffSpiPad = $state(false);
  let diffLoading = $state(false);
  let diffRes = $state<BinaryDiffResponse | null>(null);
  let hexDiffOffset = $state(0);
  let hexDiffSlice = $state<HexDiffSliceResponse | null>(null);
  let hexDiffLoading = $state(false);
  let diffSeq = 0;
  let hexDiffSeq = 0;

  const artifacts = $derived(bench.artifacts?.artifacts ?? []);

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
    if (!bench.selectedHexFile && artifacts.length > 0) {
      bench.selectedHexFile = artifacts[0].path;
    }
  });

  async function handleFileUpload(file: File | null): Promise<void> {
    if (!file) return;
    uploading = true;
    uploadMsg = null;
    try {
      const res = await api.uploadArtifact(file);
      uploadMsg = `Saved ${res.artifact.path} (${formatBytes(res.artifact.size_bytes)}, sha256 ${shortSha(res.artifact.sha256)})`;
      await bench.refreshArtifacts();
      bench.selectedHexFile = res.artifact.path;
    } catch (e) {
      bench.reportException(e, 'upload_artifact');
    } finally {
      uploading = false;
    }
  }

  function onDrop(e: DragEvent): void {
    e.preventDefault();
    dragOver = false;
    const file = e.dataTransfer?.files?.[0] ?? null;
    void handleFileUpload(file);
  }

  async function runBinaryDiff(): Promise<void> {
    if (!diffPathA || !diffPathB) return;
    const seq = ++diffSeq;
    diffLoading = true;
    try {
      const pad = diffSpiPad ? 0xff : null;
      const res = await api.diffBinaries(diffPathA, diffPathB, { max_regions: 256, pad_byte: pad });
      if (seq !== diffSeq) return;
      diffRes = res;
      const firstOff = res.regions[0]?.offset ?? 0;
      await loadHexDiffSlice(Math.floor(firstOff / 16) * 16);
    } catch (e) {
      if (seq === diffSeq) bench.reportException(e, 'diff_workspace_binaries');
    } finally {
      if (seq === diffSeq) diffLoading = false;
    }
  }

  async function loadHexDiffSlice(offset: number): Promise<void> {
    if (!diffPathA || !diffPathB) return;
    const seq = ++hexDiffSeq;
    const clamped = Math.max(0, offset);
    hexDiffOffset = clamped;
    hexDiffLoading = true;
    try {
      const pad = diffSpiPad ? 0xff : null;
      const sl = await api.getHexDiffSlice(diffPathA, diffPathB, {
        offset: clamped,
        length: 512,
        pad_byte: pad,
      });
      if (seq !== hexDiffSeq) return;
      hexDiffSlice = sl;
    } catch (e) {
      if (seq === hexDiffSeq) bench.reportException(e, 'hex_diff');
    } finally {
      if (seq === hexDiffSeq) hexDiffLoading = false;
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

    <div class="filter-row">
      <input type="text" bind:value={searchQuery} placeholder="Filter files…" style="flex:1" />
      <div class="chips">
        {#each [['all', 'All'], ['dumps', 'Dumps'], ['serial', 'UART'], ['can', 'CAN/DBC']] as [k, lbl]}
          <button class="chip" class:sel={kindFilter === k} onclick={() => (kindFilter = k)}>{lbl}</button>
        {/each}
      </div>
    </div>

    <!-- Safe Upload Dropzone (.dbc / .bin) -->
    <label
      class="dropzone"
      class:over={dragOver}
      ondragover={(e) => { e.preventDefault(); dragOver = true; }}
      ondragleave={() => (dragOver = false)}
      ondrop={onDrop}
    >
      <input
        type="file"
        accept=".dbc,.bin"
        style="display:none"
        disabled={uploading}
        onchange={(e) => {
          const f = (e.currentTarget as HTMLInputElement).files?.[0] ?? null;
          void handleFileUpload(f);
          (e.currentTarget as HTMLInputElement).value = '';
        }}
      />
      <span>{uploading ? 'Uploading…' : 'Drop or click to upload .dbc (≤1 MiB) or .bin (≤64 MiB) · exclusive 0600'}</span>
    </label>

    {#if uploadMsg}
      <div class="notice cyan mono" style="font-size:11px">{uploadMsg}</div>
    {/if}

    <div class="file-scroll">
      {#each filtered as art (art.path)}
        <div class="file-row" class:active={bench.selectedHexFile === art.path}>
          <button
            type="button"
            class="file-hit"
            aria-pressed={bench.selectedHexFile === art.path}
            onclick={() => (bench.selectedHexFile = art.path)}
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
      <button class="chip" class:sel={viewerMode === 'hex'} onclick={() => (viewerMode = 'hex')}>
        Hex Inspector
      </button>
      <button
        class="chip"
        class:sel={viewerMode === 'diff'}
        onclick={() => {
          viewerMode = 'diff';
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
            <select bind:value={diffPathA}>
              <option value="">Select artifact…</option>
              {#each artifacts as a (a.path)}
                <option value={a.path}>{a.path} ({formatBytes(a.size_bytes)})</option>
              {/each}
            </select>
          </label>
          <label class="diff-sel">
            <span>File B (Patched / After)</span>
            <select bind:value={diffPathB}>
              <option value="">Select artifact…</option>
              {#each artifacts as a (a.path)}
                <option value={a.path}>{a.path} ({formatBytes(a.size_bytes)})</option>
              {/each}
            </select>
          </label>
          <label class="diff-check">
            <input type="checkbox" bind:checked={diffSpiPad} />
            <span>0xFF SPI tail pad</span>
          </label>
          <button
            class="primary small-btn"
            disabled={!diffPathA || !diffPathB || diffLoading}
            onclick={() => void runBinaryDiff()}
          >
            {diffLoading ? 'Comparing…' : 'Compare Binaries'}
          </button>
        </div>

        {#if diffRes}
          <div class="diff-summary mono">
            <span class="pill {diffRes.identical ? 'emerald' : 'amber'}">
              {diffRes.identical ? 'IDENTICAL' : `${diffRes.total_differing_bytes} B differ (${diffRes.total_regions} regions)`}
            </span>
            <span>SHA A: <code>{shortSha(diffRes.sha256_a)}</code></span>
            <span>SHA B: <code>{shortSha(diffRes.sha256_b)}</code></span>
            <span>
              Entropy: {diffRes.entropy_a.toFixed(3)} → {diffRes.entropy_b.toFixed(3)}
              ({diffRes.entropy_delta >= 0 ? '+' : ''}{diffRes.entropy_delta.toFixed(3)})
            </span>
          </div>

          {#if diffRes.regions.length > 0}
            <div class="diff-regions">
              {#each diffRes.regions.slice(0, 64) as reg (reg.offset)}
                <button
                  type="button"
                  class="reg-chip mono"
                  onclick={() => void loadHexDiffSlice(Math.floor(reg.offset / 16) * 16)}
                >
                  {reg.offset_hex} (+{reg.length}B · {reg.kind})
                </button>
              {/each}
            </div>
          {/if}

          {#if hexDiffSlice}
            <div class="hex-diff-nav mono">
              <button
                class="tiny"
                disabled={hexDiffLoading || hexDiffOffset <= 0}
                onclick={() => void loadHexDiffSlice(Math.max(0, hexDiffOffset - 512))}
              >
                ← Prev 512 B
              </button>
              <span>
                Offset 0x{hexDiffSlice.offset.toString(16).padStart(8, '0')} · {hexDiffSlice.diff_count} diff bytes in slice
              </span>
              <button
                class="tiny"
                disabled={hexDiffLoading || hexDiffOffset + 512 >= Math.max(hexDiffSlice.size_a, hexDiffSlice.size_b)}
                onclick={() => void loadHexDiffSlice(hexDiffOffset + 512)}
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
  .diff-check {
    display: flex;
    align-items: center;
    gap: 5px;
    font-size: 11.5px;
    color: var(--text-1);
  }
  .diff-summary {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    font-size: 11.5px;
    color: var(--text-1);
  }
  .diff-regions {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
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
    align-items: center;
    font-size: 11px;
    color: var(--text-2);
  }
  .hex-diff-grid {
    flex: 1 1 auto;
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
    text-align: center;
    padding: 7px 8px;
    border: 1px dashed var(--border-strong);
    border-radius: var(--radius-sm);
    font-size: 11px;
    color: var(--text-2);
    cursor: pointer;
    transition: border-color var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease);
  }
  .dropzone:hover,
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
