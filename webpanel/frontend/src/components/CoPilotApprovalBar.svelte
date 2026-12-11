<script lang="ts">
  import { untrack } from 'svelte';
  import { slide } from 'svelte/transition';
  import { api, formatBytes, httpStatus, shortSha } from '../lib/api';
  import { bench } from '../lib/store.svelte';
  import type { PendingApproval } from '../lib/types';

  let resolving = $state<Record<string, 'approve' | 'deny'>>({});
  let denyReasons = $state<Record<string, string>>({});
  let truncatedAck = $state<Record<string, boolean>>({});

  $effect(() => {
    const activeIds = new Set(bench.pendingApprovals.map((item) => item.approval_id));
    untrack(() => {
      for (const id of Object.keys(denyReasons)) {
        if (!activeIds.has(id)) delete denyReasons[id];
      }
      for (const id of Object.keys(truncatedAck)) {
        if (!activeIds.has(id)) delete truncatedAck[id];
      }
    });
  });

  function clearApproval(id: string): void {
    bench.removePendingApproval(id);
    delete denyReasons[id];
    delete truncatedAck[id];
  }

  async function decide(item: PendingApproval, decision: 'approve' | 'deny'): Promise<void> {
    const id = item.approval_id;
    if (resolving[id] || (decision === 'approve' && item.arguments_truncated && !truncatedAck[id])) return;
    const gen = bench.authSessionGen;
    const reason = decision === 'deny' ? denyReasons[id]?.trim() : undefined;
    resolving[id] = decision;
    try {
      await api.decideApproval(id, decision, reason || undefined);
      if (gen === bench.authSessionGen) clearApproval(id);
    } catch (e) {
      if (gen === bench.authSessionGen && httpStatus(e) === 409) clearApproval(id);
      bench.reportException(e, item.tool, gen);
    } finally {
      delete resolving[id];
    }
  }
</script>

{#if bench.pendingApprovals.length > 0}
  <section class="gate-stack" aria-label="Pending Co-Pilot approvals" transition:slide={{ duration: 160 }}>
    {#each bench.pendingApprovals as item (item.approval_id)}
      <div class="gate-card">
        <div class="gate-head">
          <div class="gate-title">
            <span class="dot amber pulse"></span>
            <strong>CO-PILOT GATE · APPROVAL REQUIRED</strong>
            <span class="pill amber mono">{item.tool}</span>
            <span class="pill crimson mono">{item.capability}</span>
          </div>
          <div class="gate-actions">
            {#if item.arguments_truncated}
              <div class="gate-preview-warning">
                <strong>Arguments preview truncated beyond display limit — verify carefully before approving.</strong>
                <label>
                  <input type="checkbox" bind:checked={truncatedAck[item.approval_id]} />
                  Approve despite truncated preview
                </label>
              </div>
            {/if}
            <input
              type="text"
              class="deny-reason"
              aria-label="Deny reason (optional)"
              maxlength={256}
              placeholder="Optional deny reason…"
              bind:value={denyReasons[item.approval_id]}
              disabled={Boolean(resolving[item.approval_id])}
            />
            <button
              class="small-btn danger"
              disabled={Boolean(resolving[item.approval_id])}
              onclick={() => void decide(item, 'deny')}
            >
              {resolving[item.approval_id] === 'deny' ? 'Denying…' : 'Deny'}
            </button>
            <button
              class="small-btn primary"
              disabled={Boolean(resolving[item.approval_id]) || (item.arguments_truncated && !truncatedAck[item.approval_id])}
              onclick={() => void decide(item, 'approve')}
            >
              {resolving[item.approval_id] === 'approve' ? 'Approving…' : 'Approve & Execute'}
            </button>
          </div>
        </div>

        {#if item.summary}
          <div class="gate-summary mono">{item.summary}</div>
        {/if}

        {#if item.image_preview}
          <div class="gate-img mono">
            <span>
              <strong>Image bound to SHA-256:</strong>
              {item.image_preview.path} ({formatBytes(item.image_preview.size_bytes)}) ·
              <code>{shortSha(item.image_preview.sha256)}</code>
            </span>
            {#if item.image_preview.head_hex}
              <div class="gate-hex">head: {item.image_preview.head_hex}</div>
            {/if}
          </div>
        {/if}

        <details class="gate-args">
          <summary class="mono">Arguments preview {item.arguments_truncated ? '(truncated)' : ''}</summary>
          <pre class="mono">{JSON.stringify(item.arguments, null, 2)}</pre>
        </details>
      </div>
    {/each}
  </section>
{/if}

<style>
  .gate-stack {
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin-bottom: 10px;
    max-height: min(38vh, 340px);
    overflow-y: auto;
    flex-shrink: 0;
  }
  .gate-card {
    background: rgba(245, 158, 11, 0.08);
    border: 1px solid rgba(245, 158, 11, 0.48);
    border-radius: var(--radius-md);
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .gate-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }
  .gate-title {
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: 12px;
    color: var(--amber);
    flex-wrap: wrap;
  }
  .gate-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .gate-preview-warning {
    flex-basis: 100%;
    font-size: 12px;
    color: var(--amber);
  }
  .gate-preview-warning label {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-top: 4px;
    color: var(--text-0);
  }
  .deny-reason {
    width: 170px;
    font-size: 11.5px;
    padding: 4px 7px;
  }
  .gate-summary {
    font-size: 12px;
    color: var(--text-0);
  }
  .gate-img {
    font-size: 11.5px;
    color: var(--text-1);
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 6px 8px;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  .gate-hex {
    font-size: 11px;
    color: var(--text-2);
    word-break: break-all;
  }
  .gate-args summary {
    font-size: 11px;
    color: var(--text-2);
    cursor: pointer;
  }
  .gate-args pre {
    margin: 6px 0 0;
    padding: 8px;
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    font-size: 11px;
    max-height: 180px;
    overflow: auto;
  }
</style>
