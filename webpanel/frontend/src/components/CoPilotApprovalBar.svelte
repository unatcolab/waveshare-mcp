<script lang="ts">
  import { slide } from 'svelte/transition';
  import { api, formatBytes, shortSha } from '../lib/api';
  import { bench } from '../lib/store.svelte';
  import type { PendingApproval } from '../lib/types';

  let resolving = $state<Record<string, boolean>>({});
  let denyReasons = $state<Record<string, string>>({});

  async function decide(item: PendingApproval, decision: 'approve' | 'deny'): Promise<void> {
    if (resolving[item.approval_id]) return;
    resolving = { ...resolving, [item.approval_id]: true };
    try {
      await api.decideApproval(item.approval_id, decision, denyReasons[item.approval_id]);
      const nextReasons = { ...denyReasons };
      delete nextReasons[item.approval_id];
      denyReasons = nextReasons;
    } catch (e) {
      bench.reportException(e, item.tool);
    } finally {
      const next = { ...resolving };
      delete next[item.approval_id];
      resolving = next;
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
            <input
              type="text"
              class="deny-reason"
              placeholder="Optional deny reason…"
              bind:value={denyReasons[item.approval_id]}
              disabled={Boolean(resolving[item.approval_id])}
            />
            <button
              class="small-btn danger"
              disabled={Boolean(resolving[item.approval_id])}
              onclick={() => void decide(item, 'deny')}
            >
              Deny
            </button>
            <button
              class="small-btn primary"
              disabled={Boolean(resolving[item.approval_id])}
              onclick={() => void decide(item, 'approve')}
            >
              {resolving[item.approval_id] ? 'Sending…' : 'Approve & Execute'}
            </button>
          </div>
        </div>

        {#if item.summary}
          <div class="gate-summary mono">{item.summary}</div>
        {/if}

        {#if item.image_preview}
          <div class="gate-img mono">
            {#if item.image_preview.ok}
              <span>
                <strong>Image bound to SHA-256:</strong>
                {item.image_preview.path} ({formatBytes(item.image_preview.size_bytes ?? 0)}) ·
                <code>{shortSha(item.image_preview.sha256)}</code>
              </span>
              {#if item.image_preview.head_hex}
                <div class="gate-hex">head: {item.image_preview.head_hex}</div>
              {/if}
            {:else}
              <span class="err">Preview warning: {item.image_preview.error}</span>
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
  .err {
    color: var(--crimson);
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
