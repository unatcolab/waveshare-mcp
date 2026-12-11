<script lang="ts">
  import { untrack } from 'svelte';
  import { slide } from 'svelte/transition';
  import { api, formatTime, shortSha } from '../lib/api';
  import { bench } from '../lib/store.svelte';
  import type { AuditSnapshot, AuditTransaction, AuditTransactionDetail } from '../lib/types';

  let phaseFilter = $state('');
  let search = $state('');
  let expanded = $state<string | null>(null);
  let loadedDetail = $state.raw<{ value: AuditTransactionDetail; gen: number; rowTxRevision?: number } | null>(null);
  let detailError = $state<string | null>(null);
  let missingDetailId = $state<string | null>(null);
  let highlightedAuditId = $state<string | null>(null);
  let pendingScrollId = $state<string | null>(null);
  let txList = $state<HTMLDivElement>();
  let displayedFilters = $state.raw({ phase: '', q: '' });
  let requestedFilters = $state.raw({ phase: '', q: '' });
  let displayedPage: AuditSnapshot | null = null;

  const audit = $derived(bench.audit);
  const summary = $derived(bench.auditSummary);
  const txs = $derived(audit?.transactions ?? []);
  const detail = $derived(loadedDetail && loadedDetail.gen === bench.authSessionGen ? loadedDetail.value : null);
  const malformed = $derived(summary?.malformed_lines ?? audit?.malformed_lines ?? 0);
  const currentPage = $derived(audit && audit.epoch === summary?.epoch && audit.revision === summary.revision ? audit : null);
  const previousResults = $derived(phaseFilter !== displayedFilters.phase || search.trim() !== displayedFilters.q);
  const pagerLocked = $derived(previousResults || bench.auditLoading ||
    requestedFilters.phase !== displayedFilters.phase || requestedFilters.q !== displayedFilters.q);
  const expandedRow = $derived(txs.find((tx) => tx.audit_id === expanded));
  const detailKey = $derived.by(() => {
    if (!audit || !expandedRow) return null;
    const { audit_id, tx_revision } = expandedRow;
    const legacyDetail = detail?.audit_id === audit_id && detail.epoch === audit.epoch &&
      detail.tx_revision === undefined && loadedDetail?.rowTxRevision === tx_revision;
    return tx_revision === undefined || legacyDetail
      ? JSON.stringify([audit.epoch, audit_id, 'page', audit.revision])
      : JSON.stringify([audit.epoch, audit_id, 'transaction', tx_revision]);
  });

  function recordDisplayedFilters(page: AuditSnapshot | null): void {
    // The store only accepts responses for its latest requested query.
    if (displayedPage === page) return;
    displayedPage = page;
    if (page) displayedFilters = requestedFilters;
  }

  function browse(phase: string, q: string, offset?: number): void {
    recordDisplayedFilters(bench.audit);
    if (phase !== requestedFilters.phase || q !== requestedFilters.q) requestedFilters = { phase, q };
    bench.browseAudit(phase, q, offset);
  }

  function turnPage(offset: number): void {
    if (!pagerLocked) browse(displayedFilters.phase, displayedFilters.q, offset);
  }

  $effect(() => {
    const page = audit;
    untrack(() => recordDisplayedFilters(page));
  });

  $effect(() => {
    if (bench.activeTab !== 'audit') return;
    const phase = phaseFilter;
    const q = search.trim();
    const debounce = setTimeout(() => browse(phase, q), q ? 180 : 0);
    return () => clearTimeout(debounce);
  });

  $effect(() => {
    const targetId = bench.highlightAuditId;
    if (!targetId) return;
    // Consume one-shot jump target inside untrack so subsequent user filter edits are never reverted.
    untrack(() => {
      highlightedAuditId = targetId;
      pendingScrollId = targetId;
      phaseFilter = '';
      search = targetId;
      expanded = targetId;
      browse('', targetId, 0);
      bench.highlightAuditId = null;
    });
  });

  $effect(() => {
    const targetId = pendingScrollId;
    if (bench.activeTab !== 'audit' || !targetId || !txs.some((tx) => tx.audit_id === targetId)) return;
    const el = txList?.querySelector(`[data-audit-id="${CSS.escape(targetId)}"]`);
    if (!el?.getClientRects().length) return;
    el.scrollIntoView({ block: 'nearest' });
    pendingScrollId = null;
  });

  function matchesDetail(next: AuditTransactionDetail, page: AuditSnapshot, row: AuditTransaction): boolean {
    return next.audit_id === row.audit_id && next.epoch === page.epoch &&
      (next.tx_revision !== undefined && row.tx_revision !== undefined
        ? next.tx_revision === row.tx_revision
        : next.revision === page.revision);
  }

  function ownsDetailRequest(request: AbortController, key: string, gen: number): boolean {
    return !request.signal.aborted && gen === bench.authSessionGen && bench.activeTab === 'audit' && key === detailKey;
  }

  async function loadDetail(id: string, key: string, gen: number, request: AbortController): Promise<void> {
    // Reconcile and retry at most once for the same key. A changed key starts its own request.
    for (let reconciled = false; ; reconciled = true) {
      try {
        const next = await api.getAuditTransaction(id, request.signal);
        if (!ownsDetailRequest(request, key, gen)) return;
        if (audit && expandedRow && matchesDetail(next, audit, expandedRow)) {
          loadedDetail = { value: next, gen, rowTxRevision: expandedRow.tx_revision };
          missingDetailId = null;
          return;
        }
        if (reconciled) {
          missingDetailId = null;
          detailError = 'Ledger changed while loading evidence.';
          return;
        }
      } catch (error: unknown) {
        if (!ownsDetailRequest(request, key, gen) || bench.handleUnauthorized(error, gen)) return;
        if (!error || typeof error !== 'object' || !('status' in error) || error.status !== 404) {
          missingDetailId = null;
          detailError = error instanceof Error ? error.message : String(error);
          return;
        }
        missingDetailId = id;
        if (reconciled) {
          detailError = 'Transaction no longer present in current audit ledger';
          return;
        }
      }
      await bench.refreshAudit();
      if (!ownsDetailRequest(request, key, gen)) return;
    }
  }

  $effect(() => {
    const id = expanded;
    const key = detailKey;
    const gen = bench.authSessionGen;
    if (bench.activeTab !== 'audit') return;
    return untrack(() => {
      if (missingDetailId !== id) missingDetailId = null;
      if (detail && audit && expandedRow && matchesDetail(detail, audit, expandedRow)) return;
      detailError = null;
      if (!id || !key) return;
      const request = new AbortController();
      void loadDetail(id, key, gen, request);
      return () => request.abort();
    });
  });

  function phaseTone(phase: string): string {
    if (phase === 'completed' || phase === 'operator_cleared') return 'emerald';
    if (phase === 'started') return 'cyan';
    if (phase === 'denied') return 'amber';
    if (phase === 'latched' || phase === 'failed') return 'crimson';
    return '';
  }
</script>

<div class="view-stack">
  {#if bench.auditState === 'blocked'}
    <div class="notice crimson" role="status">
      {#if summary?.read_unavailable}
        <strong>AUDIT UNAVAILABLE:</strong> Writes remain blocked in the panel. Showing last known cached records until the ledger is readable again.
      {:else if summary?.malformed_lines}
        <strong>AUDIT HISTORY INVALID:</strong> The ledger contains malformed or out-of-order records. Review the history before restarting.
      {:else if summary?.latched_ids.length}
        <strong>AUDIT LEDGER LATCHED:</strong> Inspect the unresolved operations before attempting to clear the latch.
        {#if summary.unresolved_ids.length}
          <code class="mono audit-ids">{summary.unresolved_ids.join(', ')}</code>
        {/if}
      {:else}
        <strong>WRITER LATCHED:</strong> The hardware writer still reports its audit gate as latched.
      {/if}
    </div>
  {:else if bench.auditState === 'pending'}
    <div class="notice amber" role="status">
      <strong>AUDIT PENDING:</strong> An audit transaction or marker remains unresolved. It may belong to work still in progress. Writes remain blocked in the panel until the audit clears.
      <code class="mono audit-ids">{summary?.unresolved_ids.join(', ')}</code>
    </div>
  {/if}
  {#if summary?.incomplete_trailing_line}
    <div class="notice amber" role="status">
      <strong>INCOMPLETE AUDIT EVIDENCE:</strong> The last record has no line ending. If it remains incomplete, the hardware writer will refuse to restart. Review the ledger before restarting.
    </div>
  {/if}
  {#if bench.auditError}
    <div class="notice crimson" role="status">Could not load audit history. {bench.auditError}</div>
  {/if}

  <section class="card">
    <div class="card-header">
      <div class="card-title">
        <span>APPEND-ONLY AUDIT LEDGER</span>
        <span class="pill mono">{audit?.total_transactions ?? summary?.total_transactions ?? 0} tx{currentPage ? ` · ${currentPage.total_records} lines` : ''}{summary?.read_unavailable ? ' · last known' : ''}</span>
        {#if malformed}
          <span class="pill crimson">{malformed} malformed</span>
        {/if}
      </div>
      <div class="head-right">
        <span class="mono muted" title={audit?.ledger_path}>{audit?.ledger_path || 'workspace/.audit/write_audit.jsonl'}</span>
        <button class="tiny" disabled={bench.auditLoading} onclick={() => void bench.refreshAudit()}>
          {bench.auditLoading ? 'Loading…' : 'Reload'}
        </button>
      </div>
    </div>

    <div class="filter-bar">
      <input class="mono" type="search" bind:value={search} oninput={() => (pendingScrollId = null)} maxlength="200"
        aria-label="Search audit transactions" placeholder="Search audit ID, tool, or error…" />
      <div class="chips">
        {#each ['', 'started', 'completed', 'failed', 'denied', 'latched', 'operator_cleared'] as p}
          <button class="chip mono" class:sel={phaseFilter === p} aria-pressed={phaseFilter === p}
            onclick={() => { phaseFilter = p; pendingScrollId = null; }}>{p || 'all'}</button>
        {/each}
      </div>
    </div>

    {#if audit}
      <nav class="audit-pages" aria-label="Audit transaction pages">
        <span class="mono" role="status">
          {audit.transactions.length ? `${audit.offset + 1}–${audit.offset + audit.transactions.length}` : '0'}
          of {audit.total_matched} matching {audit.total_matched === 1 ? 'transaction' : 'transactions'}
          {#if previousResults} · Showing previous results{/if}
        </span>
        <div class="page-buttons">
          <button class="tiny" disabled={pagerLocked || audit.offset === 0}
            onclick={() => turnPage(Math.max(0, audit.offset - audit.limit))}>
            Newer
          </button>
          <button class="tiny" disabled={pagerLocked || audit.offset + audit.limit >= audit.total_matched}
            onclick={() => turnPage(audit.offset + audit.limit)}>
            Older
          </button>
        </div>
      </nav>
    {/if}

    {#if missingDetailId && missingDetailId === expanded && audit && !expandedRow}
      <div class="notice amber" role="status">Transaction no longer present in current audit ledger</div>
    {/if}

    <div class="tx-list" bind:this={txList}>
      {#each txs as tx (tx.audit_id)}
        <div
          class="tx-card flash-in"
          data-audit-id={tx.audit_id}
          class:highlight={highlightedAuditId === tx.audit_id}
        >
          <button class="tx-head" aria-expanded={expanded === tx.audit_id}
            onclick={() => (expanded = expanded === tx.audit_id ? null : tx.audit_id)}>
            <span class="pill {phaseTone(tx.status)} mono">{tx.status}</span>
            <span class="mono tx-tool">{tx.tool}</span>
            {#if tx.capability}
              <span class="pill mono">{tx.capability}</span>
            {/if}
            {#if tx.outstanding_marker}
              <span class="pill crimson">OUTSTANDING MARKER</span>
            {/if}
            <span class="mono tx-id">{tx.audit_id}</span>
            <span class="mono tx-ts">{formatTime(tx.updated_at || tx.started_at)}</span>
          </button>

          {#if expanded === tx.audit_id}
            <div class="tx-detail" transition:slide={{ duration: 160 }}>
              {#if detail && audit && matchesDetail(detail, audit, tx)}
                <div class="detail-meta mono">
                  {#if summary?.read_unavailable}
                    <span class="pill crimson">LAST KNOWN</span>
                  {/if}
                  <span>{detail.total_records > detail.phases.length ? 'Recent phases' : 'Phases'}:
                    {detail.phases.join(' → ')}</span>
                  {#if detail.input_sha256}
                    <span>input sha256: {shortSha(detail.input_sha256)}</span>
                  {/if}
                </div>
                {#if detail.error}
                  <div class="notice crimson mono">{detail.error}</div>
                {/if}
                {#if detail.note}
                  <div class="notice amber mono">Note: {detail.note}</div>
                {/if}
                {#if detail.target}
                  <div>
                    <div class="sub-lbl">Target</div>
                    <pre class="code-box">{JSON.stringify(detail.target, null, 2)}</pre>
                  </div>
                {/if}
                {#if detail.invocations.length}
                  <div>
                    <div class="sub-lbl">Observed Invocations ({detail.invocations.length})</div>
                    <pre class="code-box">{JSON.stringify(detail.invocations, null, 2)}</pre>
                  </div>
                {/if}
              {:else if detailError && missingDetailId === tx.audit_id}
                <div class="notice amber" role="status">{detailError}</div>
              {:else if detailError}
                <div class="notice crimson" role="status">Could not load transaction evidence. {detailError}</div>
              {:else}
                <div role="status">Loading transaction evidence…</div>
              {/if}
            </div>
          {/if}
        </div>
      {:else}
        <div class="empty">
          {#if bench.auditLoading}
            Loading audit history…
          {:else if !audit}
            No audit history loaded.
          {:else if !audit.ledger_exists && !audit.read_unavailable}
            No <code>write_audit.jsonl</code> exists in this workspace yet (read-only sessions do not create write records).
          {:else if audit.read_unavailable}
            No readable audit history is available.
          {:else}
            No audit transactions matched your filter.
          {/if}
        </div>
      {/each}
    </div>
  </section>
</div>

<style>
  .view-stack {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .audit-ids {
    overflow-wrap: anywhere;
  }
  .card-header,
  .card-title {
    flex-wrap: wrap;
    min-width: 0;
  }
  .head-right {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    max-width: 100%;
    margin-inline-start: auto;
  }
  .muted {
    color: var(--text-2);
    font-size: 11px;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .tiny {
    padding: 2px 8px;
    font-size: 11px;
    flex: none;
  }
  .filter-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 10px;
  }
  .filter-bar input {
    width: min(260px, 100%);
    min-width: 0;
  }
  .chips {
    display: flex;
    gap: 4px;
    flex-wrap: wrap;
  }
  .chip,
  .card-title .pill,
  .tx-head .pill {
    max-width: 100%;
    white-space: normal;
    overflow-wrap: anywhere;
  }
  .chip {
    padding: 2px 7px;
    font-size: 11px;
    background: var(--bg-0);
  }
  .chip.sel {
    background: var(--cyan-dim);
    border-color: var(--cyan);
    color: var(--cyan);
  }
  .audit-pages {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    margin-bottom: 10px;
    color: var(--text-1);
  }
  .audit-pages > span {
    margin-inline-end: auto;
  }
  .page-buttons {
    display: flex;
    gap: 8px;
  }
  .tx-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .tx-card {
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg-0);
    overflow: hidden;
  }
  .tx-card.highlight {
    border-color: var(--cyan);
    box-shadow: 0 0 0 1px rgba(56, 189, 248, 0.35);
  }
  .tx-head {
    width: 100%;
    flex-wrap: wrap;
    justify-content: flex-start;
    padding: 7px 10px;
    background: transparent;
    border: none;
    border-radius: 0;
    gap: 8px;
  }
  .tx-head:hover {
    background: var(--bg-2);
  }
  .tx-tool {
    font-weight: 600;
    color: var(--text-0);
    overflow-wrap: anywhere;
  }
  .tx-id {
    margin-left: auto;
    font-size: 11px;
    color: var(--text-2);
    overflow-wrap: anywhere;
  }
  .tx-ts {
    font-size: 11px;
    color: var(--text-2);
  }
  .tx-detail {
    padding: 8px 10px 10px;
    border-top: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 7px;
  }
  .detail-meta {
    display: flex;
    gap: 14px;
    flex-wrap: wrap;
    font-size: 11px;
    color: var(--text-1);
  }
  .sub-lbl {
    font-size: 10.5px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-2);
    margin-bottom: 3px;
  }
  .empty {
    text-align: center;
    padding: 20px;
    color: var(--text-2);
  }
</style>
