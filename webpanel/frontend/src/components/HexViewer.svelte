<script lang="ts">
  import { untrack } from 'svelte';
  import { slide } from 'svelte/transition';
  import { api, formatBytes, shortSha } from '../lib/api';
  import { bench } from '../lib/store.svelte';
  import type { HexSliceResponse, StringsResponse } from '../lib/types';

  interface Props {
    path: string;
  }

  let { path }: Props = $props();

  const PAGE_SIZE = 2048; // 128 rows × 16 bytes — instant render, silky scroll
  let offset = $state(0);
  let slice = $state<HexSliceResponse | null>(null);
  let loading = $state(false);
  let error = $state<string | null>(null);
  let hoverIndex = $state<number | null>(null);
  let jumpInput = $state('0x0');

  let stringsOpen = $state(false);
  let stringsQuery = $state('');
  let stringsMinLen = $state(5);
  let stringsData = $state<StringsResponse | null>(null);
  let stringsLoading = $state(false);

  let sliceReqSeq = 0;
  let stringsReqSeq = 0;

  async function loadSlice(targetPath: string, targetOffset: number): Promise<void> {
    const reqId = ++sliceReqSeq;
    loading = true;
    error = null;
    try {
      const res = await api.getHexSlice(targetPath, targetOffset, PAGE_SIZE);
      if (reqId !== sliceReqSeq) return;
      slice = res;
      offset = res.offset;
      jumpInput = '0x' + res.offset.toString(16);
    } catch (e) {
      if (reqId !== sliceReqSeq) return;
      error = e instanceof Error ? e.message : String(e);
      slice = null;
    } finally {
      if (reqId === sliceReqSeq) loading = false;
    }
  }

  $effect(() => {
    const p = path;
    // Why untrack: toggling Strings or editing stringsQuery/stringsMinLen must never re-run
    // the file-change effect and reset offset back to 0 or spam 16 MiB server scans.
    untrack(() => {
      offset = 0;
      stringsData = null;
      hoverIndex = null;
      if (p) {
        void loadSlice(p, 0);
        if (stringsOpen) {
          void runStrings(p);
        }
      }
    });
  });

  const rows = $derived.by(() => {
    if (!slice) return [];
    const bytes = slice.bytes;
    const out: Array<{ rowOffset: number; cells: Array<{ idx: number; val: number; hex: string; ch: string; printable: boolean }> }> = [];
    for (let i = 0; i < bytes.length; i += 16) {
      const cells = [];
      for (let j = 0; j < 16 && i + j < bytes.length; j++) {
        const val = bytes[i + j];
        const printable = val >= 0x20 && val <= 0x7e;
        cells.push({
          idx: i + j,
          val,
          hex: val.toString(16).padStart(2, '0'),
          ch: printable ? String.fromCharCode(val) : '·',
          printable,
        });
      }
      out.push({ rowOffset: slice.offset + i, cells });
    }
    return out;
  });

  function jumpToOffset(): void {
    const raw = jumpInput.trim().toLowerCase();
    const isHex = raw.startsWith('0x') || (/[a-f]/.test(raw) && /^[0-9a-f]+$/.test(raw));
    const parsed = isHex ? Number.parseInt(raw.replace(/^0x/, ''), 16) : Number.parseInt(raw, 10);
    if (!Number.isFinite(parsed) || parsed < 0) return;
    const aligned = Math.floor(parsed / 16) * 16;
    const maxOff = slice ? Math.floor(Math.max(0, slice.total_size - 1) / 16) * 16 : aligned;
    void loadSlice(path, Math.min(aligned, maxOff));
  }

  function prevPage(): void {
    void loadSlice(path, Math.max(0, offset - PAGE_SIZE));
  }

  function nextPage(): void {
    if (!slice) return;
    const next = offset + PAGE_SIZE;
    if (next < slice.total_size) {
      void loadSlice(path, next);
    }
  }

  async function runStrings(targetPath = path): Promise<void> {
    const reqId = ++stringsReqSeq;
    stringsLoading = true;
    try {
      const res = await api.searchStrings(targetPath, stringsQuery, stringsMinLen, 200);
      if (reqId !== stringsReqSeq) return;
      stringsData = res;
    } catch (e) {
      if (reqId !== stringsReqSeq) return;
      error = e instanceof Error ? e.message : String(e);
    } finally {
      if (reqId === stringsReqSeq) stringsLoading = false;
    }
  }

  function jumpToString(absOffset: number): void {
    const aligned = Math.floor(absOffset / 16) * 16;
    void loadSlice(path, aligned);
  }
</script>

<div class="hex-shell">
  <div class="hex-toolbar">
    <div class="hex-title">
      <span class="mono fname">{path}</span>
      {#if slice}
        <span class="pill mono">{formatBytes(slice.total_size)}</span>
        <span class="pill mono" title="SHA-256 of displayed slice">slice {shortSha(slice.slice_sha256)}</span>
      {/if}
    </div>

    <div class="hex-controls">
      <form
        class="jump-form"
        onsubmit={(e) => {
          e.preventDefault();
          jumpToOffset();
        }}
      >
        <input class="mono jump-input" type="text" bind:value={jumpInput} placeholder="0x0000" aria-label="Hex offset" />
        <button type="submit">Jump</button>
      </form>

      <button onclick={prevPage} disabled={loading || offset <= 0}>◀ Prev</button>
      <button onclick={nextPage} disabled={loading || !slice || offset + PAGE_SIZE >= slice.total_size}>Next ▶</button>
      <button
        class:primary={stringsOpen}
        onclick={() => {
          stringsOpen = !stringsOpen;
          if (stringsOpen && !stringsData) void runStrings();
        }}
      >
        Strings
      </button>
      {#if bench.analysisConnected}
        <button onclick={() => bench.openInAnalysis(path)}>Analyze</button>
      {/if}
      <a class="dl-link" href={api.downloadUrl(path)} download>Download</a>
    </div>
  </div>

  {#if stringsOpen}
    <div class="strings-drawer" transition:slide={{ duration: 180 }}>
      <form
        class="strings-bar"
        onsubmit={(e) => {
          e.preventDefault();
          void runStrings();
        }}
      >
        <input type="text" bind:value={stringsQuery} placeholder="Filter ASCII strings…" />
        <label class="min-lbl">
          min
          <input type="number" min="3" max="64" bind:value={stringsMinLen} style="width:54px" />
        </label>
        <button class="primary" type="submit" disabled={stringsLoading}>
          {stringsLoading ? 'Scanning…' : 'Scan'}
        </button>
        {#if stringsData}
          <span class="mono muted">{stringsData.matches.length} hits{stringsData.truncated ? ' (capped)' : ''}</span>
        {/if}
      </form>
      {#if stringsData && stringsData.matches.length > 0}
        <div class="strings-list">
          {#each stringsData.matches as hit (hit.offset)}
            <button class="str-hit mono" onclick={() => jumpToString(hit.offset)}>
              <span class="str-off">0x{hit.offset.toString(16).padStart(6, '0')}</span>
              <span class="str-txt">{hit.text}</span>
            </button>
          {/each}
        </div>
      {:else if stringsData}
        <div class="muted" style="font-size:11.5px; padding:4px 0;">No ASCII strings matched.</div>
      {/if}
    </div>
  {/if}

  {#if error}
    <div class="notice crimson">{error}</div>
  {:else if loading && !slice}
    <div class="muted" style="padding:16px">Loading bytes…</div>
  {:else if slice && slice.length === 0}
    <div class="muted" style="padding:16px">Empty file (0 bytes).</div>
  {:else if slice}
    <div class="hex-grid mono" role="region" aria-label="Hex dump" onmouseleave={() => (hoverIndex = null)}>
      {#each rows as row (row.rowOffset)}
        <div class="hex-row">
          <span class="off">{row.rowOffset.toString(16).padStart(8, '0')}</span>
          <span class="bytes">
            {#each row.cells as cell, cIdx (cell.idx)}
              <span
                class="b"
                role="presentation"
                class:gap={cIdx === 8}
                class:zero={cell.val === 0}
                class:ff={cell.val === 0xff}
                class:hi={hoverIndex === cell.idx}
                onmouseenter={() => (hoverIndex = cell.idx)}
              >
                {cell.hex}
              </span>
            {/each}
          </span>
          <span class="ascii">
            {#each row.cells as cell (cell.idx)}
              <span
                class="a"
                role="presentation"
                class:np={!cell.printable}
                class:hi={hoverIndex === cell.idx}
                onmouseenter={() => (hoverIndex = cell.idx)}
              >
                {cell.ch}
              </span>
            {/each}
          </span>
        </div>
      {/each}
    </div>
    <div class="hex-footer mono">
      <span>
        Showing 0x{slice.offset.toString(16)}–0x{(slice.offset + Math.max(0, slice.length - 1)).toString(16)}
        ({slice.length} of {slice.total_size} bytes)
      </span>
      {#if hoverIndex !== null && slice.bytes[hoverIndex] !== undefined}
        <span>
          Cursor: 0x{(slice.offset + hoverIndex).toString(16).padStart(8, '0')} ·
          0x{slice.bytes[hoverIndex].toString(16).padStart(2, '0')} ({slice.bytes[hoverIndex]})
        </span>
      {/if}
    </div>
  {/if}
</div>

<style>
  .hex-shell {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
    background: var(--bg-1);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    overflow: hidden;
  }
  .hex-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 10px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-2);
    flex-wrap: wrap;
  }
  .hex-title {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
  }
  .fname {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-0);
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .hex-controls {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .jump-form {
    display: flex;
    gap: 4px;
  }
  .jump-input {
    width: 96px;
    padding: 4px 6px;
  }
  .dl-link {
    display: inline-flex;
    align-items: center;
    padding: 5px 9px;
    font-size: 12px;
    color: var(--cyan);
    text-decoration: none;
    border: 1px solid rgba(56, 189, 248, 0.35);
    border-radius: var(--radius-sm);
    background: var(--cyan-dim);
  }
  .strings-drawer {
    padding: 8px 10px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-0);
    max-height: 185px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .strings-bar {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
  }
  .min-lbl {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 11px;
    color: var(--text-2);
  }
  .strings-list {
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .str-hit {
    justify-content: flex-start;
    padding: 3px 6px;
    background: transparent;
    border-color: transparent;
    font-size: 11px;
    text-align: left;
  }
  .str-hit:hover {
    background: var(--bg-2);
  }
  .str-off {
    color: var(--cyan);
    flex-shrink: 0;
  }
  .str-txt {
    color: var(--text-0);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .hex-grid {
    flex: 1 1 auto;
    overflow: auto;
    padding: 8px 10px;
    background: var(--bg-0);
    font-size: 12px;
    line-height: 1.55;
  }
  .hex-row {
    display: flex;
    align-items: center;
    gap: 14px;
    white-space: nowrap;
  }
  .off {
    color: var(--text-2);
    user-select: none;
  }
  .bytes {
    display: inline-flex;
    gap: 4px;
  }
  .b {
    padding: 0 2px;
    border-radius: 2px;
    color: var(--text-0);
  }
  .b.gap {
    margin-left: 7px;
  }
  .b.zero {
    color: #465367;
  }
  .b.ff {
    color: #7c6244;
  }
  .ascii {
    display: inline-flex;
    border-left: 1px solid var(--border);
    padding-left: 10px;
  }
  .a {
    width: 8.2px;
    text-align: center;
    border-radius: 2px;
    color: var(--emerald);
  }
  .a.np {
    color: #3d485b;
  }
  .b.hi,
  .a.hi {
    background: var(--cyan);
    color: #06101a !important;
    font-weight: 700;
  }
  .hex-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 5px 10px;
    font-size: 11px;
    color: var(--text-2);
    border-top: 1px solid var(--border);
    background: var(--bg-2);
  }
  .muted {
    color: var(--text-2);
  }
</style>
