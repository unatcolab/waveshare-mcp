<script lang="ts">
  import { untrack } from 'svelte';
  import { slide } from 'svelte/transition';
  import { formatTime, shortSha } from '../lib/api';
  import { bench } from '../lib/store.svelte';

  let phaseFilter = $state<string>('all');
  let search = $state('');
  let expanded = $state<Record<string, boolean>>({});
  let highlightedAuditId = $state<string | null>(null);
  let pendingScrollId = $state<string | null>(null);

  const audit = $derived(bench.audit);
  const summary = $derived(bench.auditSummary);
  const txs = $derived(audit?.transactions ?? []);

  const filtered = $derived.by(() => {
    const q = search.trim().toLowerCase();
    const phase = phaseFilter;
    if (!q && phase === 'all') return txs;
    return txs.filter((tx) => {
      if (phase !== 'all' && tx.status !== phase) return false;
      if (
        q &&
        !tx.audit_id.toLowerCase().includes(q) &&
        !tx.tool.toLowerCase().includes(q) &&
        !(tx.error || '').toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  });

  $effect(() => {
    if (bench.activeTab !== 'audit') return;
    untrack(() => {
      if (!bench.auditHistoryCurrent) void bench.refreshAudit();
    });
  });

  $effect(() => {
    const targetId = bench.highlightAuditId;
    if (!targetId) return;
    // Consume one-shot jump target inside untrack so subsequent user filter edits are never reverted.
    untrack(() => {
      highlightedAuditId = targetId;
      pendingScrollId = targetId;
      if (phaseFilter !== 'all') phaseFilter = 'all';
      if (search) search = '';
      expanded = { ...expanded, [targetId]: true };
      bench.highlightAuditId = null;
    });
  });

  $effect(() => {
    const targetId = pendingScrollId;
    if (!targetId || !filtered.some((tx) => tx.audit_id === targetId)) return;
    const el = document.querySelector(`[data-audit-id="${CSS.escape(targetId)}"]`);
    if (el) {
      el.scrollIntoView({ block: 'nearest' });
      pendingScrollId = null;
    }
  });

  function phaseTone(phase: string): string {
    if (phase === 'completed' || phase === 'operator_cleared') return 'emerald';
    if (phase === 'started') return 'cyan';
    if (phase === 'denied') return 'amber';
    if (phase === 'latched' || phase === 'failed') return 'crimson';
    return '';
  }

  function toggle(id: string): void {
    expanded = { ...expanded, [id]: !expanded[id] };
  }
</script>

<div class="view-stack">
  {#if bench.auditState === 'blocked'}
    <div class="notice crimson" role="status">
      {#if summary?.read_unavailable}
        <strong>AUDIT UNAVAILABLE:</strong> Writes remain blocked in the panel. Only readable records are shown.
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
        <span class="pill mono">{audit?.total_transactions ?? 0} tx · {audit?.total_records ?? 0} lines</span>
        {#if audit?.malformed_lines}
          <span class="pill crimson">{audit.malformed_lines} malformed</span>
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
      <input class="mono" type="text" bind:value={search} aria-label="Search audit transactions" placeholder="Search audit ID, tool, or error…" />
      <div class="chips">
        {#each ['all', 'started', 'completed', 'failed', 'denied', 'latched', 'operator_cleared'] as p}
          <button class="chip mono" class:sel={phaseFilter === p} onclick={() => (phaseFilter = p)}>{p}</button>
        {/each}
      </div>
    </div>

    <div class="tx-list">
      {#each filtered as tx (tx.audit_id)}
        <div
          class="tx-card flash-in"
          data-audit-id={tx.audit_id}
          class:highlight={highlightedAuditId === tx.audit_id}
        >
          <button class="tx-head" onclick={() => toggle(tx.audit_id)}>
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

          {#if expanded[tx.audit_id]}
            <div class="tx-detail" transition:slide={{ duration: 160 }}>
              <div class="detail-meta mono">
                <span>Phases: {tx.phases.join(' → ')}</span>
                {#if tx.input_sha256}
                  <span>input sha256: {shortSha(tx.input_sha256)}</span>
                {/if}
              </div>
              {#if tx.error}
                <div class="notice crimson mono">{tx.error}</div>
              {/if}
              {#if tx.note}
                <div class="notice amber mono">Note: {tx.note}</div>
              {/if}
              {#if tx.target}
                <div>
                  <div class="sub-lbl">Target</div>
                  <pre class="code-box">{JSON.stringify(tx.target, null, 2)}</pre>
                </div>
              {/if}
              {#if tx.invocations.length > 0}
                <div>
                  <div class="sub-lbl">Observed Invocations ({tx.invocations.length})</div>
                  <pre class="code-box">{JSON.stringify(tx.invocations, null, 2)}</pre>
                </div>
              {/if}
            </div>
          {/if}
        </div>
      {:else}
        <div class="empty">
          {#if !audit}
            {bench.auditLoading ? 'Loading audit history…' : 'No audit history loaded.'}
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
