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

  const PAGE_SIZE = 2048;
  let offset = $state(0);
  let slice = $state.raw<HexSliceResponse | null>(null);
  let lastKnownSize = $state<number | null>(null);
  let loading = $state(false);
  let error = $state<string | null>(null);
  let stale = $state(false);
  let revision = $state<string | undefined>(undefined);
  let hoveredIdx: number | null = null;
  let gridEl = $state<HTMLDivElement>();
  let cursorEl = $state<HTMLSpanElement>();
  let jumpInput = $state('0x0');
  let jumpError = $state<string | null>(null);

  let stringsOpen = $state(false);
  let stringsQuery = $state('');
  let stringsMinLen = $state(5);
  let stringsRes = $state.raw<StringsResponse | null>(null);
  let stringsLoading = $state(false);
  let stringsError = $state<string | null>(null);

  const visible = $derived(bench.activeTab === 'artifacts');
  const matchingStrings = $derived(stringsRes?.query === stringsQuery && stringsRes.min_len === stringsMinLen ? stringsRes : null);
  let sliceAbort: AbortController | null = null;
  let stringsAbort: AbortController | null = null;
  let pendingSliceOffset: number | null = null;
  let activeStringsParams: { query: string; minLen: number } | null = null;
  let pendingStringsParams: { query: string; minLen: number } | null = null;

  function abortInFlight(): void {
    sliceAbort?.abort();
    sliceAbort = null;
    loading = false;
    abortStrings();
  }

  function abortStrings(): void {
    stringsAbort?.abort();
    stringsAbort = null;
    activeStringsParams = null;
    stringsLoading = false;
  }

  function invalidateStringsDraft(): void {
    pendingStringsParams = null;
    stringsError = null;
    abortStrings();
  }

  function handleRevisionConflict(cause: unknown): boolean {
    if (!(cause instanceof Error && 'status' in cause)) return false;
    if (cause.status !== 409 && !(revision && cause.status === 404)) return false;
    setHoveredIndex(null);
    pendingSliceOffset = null;
    pendingStringsParams = null;
    abortInFlight();
    slice = null;
    stringsRes = null;
    stringsError = null;
    stale = true;
    error = 'File changed. Reload to inspect the current bytes.';
    return true;
  }

  function ownsRequest(controller: AbortController, targetPath: string, gen: number): boolean {
    return !controller.signal.aborted && visible && targetPath === path && gen === bench.authSessionGen;
  }

  async function loadSlice(targetPath: string, targetOffset: number): Promise<void> {
    if (!visible || stale) return;
    pendingSliceOffset = targetOffset;
    const pinnedRevision = revision;
    const gen = bench.authSessionGen;
    sliceAbort?.abort();
    const controller = new AbortController();
    sliceAbort = controller;
    loading = true;
    error = null;
    jumpError = null;
    try {
      const res = await api.getHexSlice(targetPath, targetOffset, PAGE_SIZE, pinnedRevision, controller.signal);
      if (!ownsRequest(controller, targetPath, gen)) return;
      pendingSliceOffset = null;
      setHoveredIndex(null);
      revision = res.revision;
      lastKnownSize = res.total_size;
      slice = res;
      offset = res.offset;
      jumpInput = '0x' + res.offset.toString(16);
      if (pinnedRevision === undefined && stringsOpen) void runStrings(targetPath);
    } catch (e) {
      if (!ownsRequest(controller, targetPath, gen)) return;
      pendingSliceOffset = null;
      setHoveredIndex(null);
      if (bench.handleUnauthorized(e, gen) || handleRevisionConflict(e)) return;
      bench.reportException(e, 'get_hex_slice', gen);
      error = e instanceof Error ? e.message : String(e);
    } finally {
      if (sliceAbort === controller) {
        sliceAbort = null;
        loading = false;
      }
    }
  }

  function loadFile(targetPath: string): void {
    pendingSliceOffset = null;
    activeStringsParams = null;
    pendingStringsParams = null;
    abortInFlight();
    setHoveredIndex(null);
    revision = undefined;
    stale = false;
    offset = 0;
    jumpInput = '0x0';
    jumpError = null;
    slice = null;
    lastKnownSize = null;
    error = null;
    stringsRes = null;
    stringsError = null;
    if (targetPath) void loadSlice(targetPath, 0);
  }

  $effect(() => {
    const targetPath = path;
    // The file selection, not the string query or paging controls, starts a new revision.
    untrack(() => loadFile(targetPath));
    return () => abortInFlight();
  });

  $effect(() => {
    const isVisible = visible;
    untrack(() => {
      if (!isVisible) {
        if (sliceAbort && pendingSliceOffset === null) pendingSliceOffset = offset;
        if (stringsAbort && activeStringsParams) pendingStringsParams = activeStringsParams;
        abortInFlight();
        setHoveredIndex(null);
      } else if (path && !stale) {
        if (pendingSliceOffset !== null) {
          const target = pendingSliceOffset;
          pendingSliceOffset = null;
          void loadSlice(path, target);
        } else if (!slice && !sliceAbort && !error) {
          void loadSlice(path, offset);
        }
        if (pendingStringsParams && stringsOpen && revision && !stringsAbort) {
          const params = pendingStringsParams;
          pendingStringsParams = null;
          void runStrings(path, params);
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
    const parsed = /^[0-9]+$/.test(raw) ? Number.parseInt(raw, 10)
      : /^(?:0x)?[0-9a-f]+$/.test(raw) ? Number.parseInt(raw, 16) : NaN;
    if (!Number.isSafeInteger(parsed)) {
      jumpError = 'Enter a valid decimal or hexadecimal byte offset.';
      return;
    }
    if (lastKnownSize === null && parsed !== 0) {
      jumpError = 'Load the file size before jumping to an offset.';
      return;
    }
    const maxByte = Math.max(0, (lastKnownSize ?? 0) - 1);
    void loadSlice(path, Math.floor(Math.min(parsed, maxByte) / 16) * 16);
  }

  function prevPage(): void {
    void loadSlice(path, Math.max(0, offset - PAGE_SIZE));
  }

  function nextPage(): void {
    if (lastKnownSize !== null && offset + PAGE_SIZE < lastKnownSize) {
      void loadSlice(path, offset + PAGE_SIZE);
    }
  }

  async function runStrings(
    targetPath = path,
    override?: { query: string; minLen: number },
  ): Promise<void> {
    if (!visible || !stringsOpen || stale || !revision) return;
    pendingStringsParams = null;
    const minLen = override
      ? override.minLen
      : Math.min(64, Math.max(3, Math.trunc(Number(stringsMinLen) || 4)));
    const query = override ? override.query : stringsQuery;
    if (!override) stringsMinLen = minLen;
    const params = { query, minLen };
    activeStringsParams = params;
    const gen = bench.authSessionGen;
    stringsAbort?.abort();
    const controller = new AbortController();
    stringsAbort = controller;
    stringsLoading = true;
    stringsError = null;
    try {
      const res = await api.searchStrings(targetPath, query, minLen, 200, revision, controller.signal);
      if (!ownsRequest(controller, targetPath, gen) || !stringsOpen) return;
      stringsRes = res;
    } catch (e) {
      if (!ownsRequest(controller, targetPath, gen) || !stringsOpen) return;
      if (bench.handleUnauthorized(e, gen) || handleRevisionConflict(e)) return;
      bench.reportException(e, 'search_strings', gen);
      stringsError = e instanceof Error ? e.message : String(e);
    } finally {
      if (stringsAbort === controller) {
        stringsAbort = null;
        activeStringsParams = null;
        stringsLoading = false;
      }
    }
  }

  function jumpToString(absOffset: number): void {
    const aligned = Math.floor(absOffset / 16) * 16;
    void loadSlice(path, aligned);
  }

  function markHoveredPair(index: number, active: boolean): void {
    // Look up the pair within its 16-byte row, not across the visible page.
    const row = gridEl?.children[Math.floor(index / 16)];
    if (row) {
      for (const el of row.querySelectorAll(`[data-idx="${index}"]`)) {
        el.classList.toggle('hovered', active);
      }
    }
  }

  function setHoveredIndex(idx: number | null): void {
    if (idx === hoveredIdx) return;
    if (hoveredIdx !== null) markHoveredPair(hoveredIdx, false);
    hoveredIdx = idx;
    if (idx !== null) markHoveredPair(idx, true);
    if (cursorEl) {
      cursorEl.textContent = idx !== null && slice
        ? `Cursor: 0x${(slice.offset + idx).toString(16).padStart(8, '0')} · 0x${slice.bytes[idx].toString(16).padStart(2, '0')} (${slice.bytes[idx]})`
        : '';
    }
  }

  function onGridPointerOver(e: PointerEvent): void {
    const idx = e.target instanceof HTMLElement ? e.target.dataset.idx : undefined;
    setHoveredIndex(idx === undefined ? null : Number(idx));
  }
</script>

<div class="hex-shell">
  <div class="hex-toolbar">
    <div class="hex-title">
      <span class="mono fname">{path}</span>
      {#if lastKnownSize !== null}
        <span class="pill mono">{formatBytes(lastKnownSize)}</span>
      {/if}
      {#if slice && !error}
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
        <input class="mono jump-input" type="text" bind:value={jumpInput} placeholder="0x0000" aria-label="Hex offset"
          oninput={() => (jumpError = null)} aria-invalid={jumpError !== null}
          aria-describedby={jumpError ? 'hex-jump-error' : undefined} />
        <button type="submit" disabled={loading || stale}>Jump</button>
      </form>

      <button onclick={prevPage} disabled={loading || stale || offset <= 0}>◀ Prev</button>
      <button onclick={nextPage} disabled={loading || stale || lastKnownSize === null || offset + PAGE_SIZE >= lastKnownSize}>Next ▶</button>
      {#if error}
        <button onclick={() => loadFile(path)}>Reload file</button>
      {/if}
      <button
        class:primary={stringsOpen}
        aria-expanded={stringsOpen}
        onclick={() => {
          stringsOpen = !stringsOpen;
          if (!stringsOpen) {
            activeStringsParams = null;
            pendingStringsParams = null;
            abortStrings();
          } else if (!matchingStrings) {
            void runStrings();
          }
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
  {#if jumpError}
    <div class="notice amber" id="hex-jump-error" role="status">{jumpError}</div>
  {/if}

  {#if stringsOpen}
    <div class="strings-drawer" transition:slide={{ duration: 180 }}>
      <form
        class="strings-bar"
        onsubmit={(e) => {
          e.preventDefault();
          void runStrings();
        }}
      >
        <input type="text" bind:value={stringsQuery} oninput={invalidateStringsDraft} maxlength={128} aria-label="Filter ASCII strings" placeholder="Filter ASCII strings…" />
        <label class="min-lbl">
          min
          <input type="number" min="3" max="64" bind:value={stringsMinLen} oninput={invalidateStringsDraft} style="width:54px" />
        </label>
        <button class="primary" type="submit" disabled={stringsLoading || stale || !revision}>
          {stringsLoading ? 'Scanning…' : 'Scan'}
        </button>
        {#if !stringsLoading && matchingStrings?.matches.length}
          <span class="mono muted">
            {matchingStrings.matches.length}{matchingStrings.truncated ? '+' : ''} hits
            {#if matchingStrings.truncated}
              · Truncated after {formatBytes(matchingStrings.scanned_bytes)} of {formatBytes(matchingStrings.total_size)} (result or scan limit reached)
            {/if}
          </span>
        {/if}
      </form>
      {#if stringsError}
        <div class="notice crimson" role="status">{stringsError}</div>
      {:else if !stringsLoading && matchingStrings}
        {#if matchingStrings.matches.length}
          <div class="strings-list">
            {#each matchingStrings.matches as hit (hit.offset)}
              <button class="str-hit mono" onclick={() => jumpToString(hit.offset)}>
                <span class="str-off">0x{hit.offset.toString(16).padStart(6, '0')}</span>
                <span class="str-txt">{hit.text}</span>
              </button>
            {/each}
          </div>
        {:else}
          <div class="muted" role="status">
            {#if matchingStrings.truncated}
              No ASCII strings matched in first {formatBytes(matchingStrings.scanned_bytes)} of {formatBytes(matchingStrings.total_size)} (scan capped)
            {:else}
              No ASCII strings matched.
            {/if}
          </div>
        {/if}
      {/if}
    </div>
  {/if}

  {#if error}
    <div class="notice crimson" role="status">{error}</div>
  {:else if loading && !slice}
    <div class="muted" style="padding:16px">Loading bytes…</div>
  {:else if slice && slice.bytes.length === 0}
    <div class="hex-empty muted" role="status">
      {#if slice.total_size === 0}
        Empty file (0 bytes)
      {:else}
        No bytes at offset 0x{slice.offset.toString(16)} (EOF is 0x{slice.total_size.toString(16)})
        <button disabled={loading} onclick={() => slice && void loadSlice(path, Math.floor((slice.total_size - 1) / PAGE_SIZE) * PAGE_SIZE)}>
          Last page
        </button>
      {/if}
    </div>
  {:else if slice}
    <div
      bind:this={gridEl}
      class="hex-grid mono"
      role="region"
      aria-label="Hex dump"
      onpointerover={onGridPointerOver}
      onpointerleave={() => setHoveredIndex(null)}
    >
      {#each rows as row (row.rowOffset)}
        <div class="hex-row">
          <span class="off">{row.rowOffset.toString(16).padStart(8, '0')}</span>
          <span class="bytes">
            {#each row.cells as cell, cIdx (cell.idx)}
              <span
                class="b"
                role="presentation"
                data-idx={cell.idx}
                class:gap={cIdx === 8}
                class:zero={cell.val === 0}
                class:ff={cell.val === 0xff}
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
                data-idx={cell.idx}
                class:np={!cell.printable}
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
      <span bind:this={cursorEl}></span>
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
  .b:global(.hovered),
  .a:global(.hovered) {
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
  .hex-empty {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
    padding: 16px;
  }
  .muted {
    color: var(--text-2);
  }
</style>
