<script lang="ts">
  import { fly } from 'svelte/transition';
  import { describeErrorCode } from '../lib/narrator';
  import { bench } from '../lib/store.svelte';
  import Ch347DipSvg from './Ch347DipSvg.svelte';

  const err = $derived(bench.bannerError);

  const severity = $derived.by(() => {
    if (!err) return 'amber';
    if (['wrong_adapter_mode', 'write_not_permitted', 'adapter_busy', 'observer_mode', 'spectator_locked', 'sandbox_unavailable', 'ghidra_unavailable'].includes(err.error_code)) {
      return 'amber';
    }
    return 'crimson';
  });

  const requiredDip = $derived.by(() => {
    if (!err || err.error_code !== 'wrong_adapter_mode') return null;
    const tool = err.tool?.toLowerCase() ?? '';
    if (tool.includes('spi')) return 'M1';
    if (tool.includes('jtag')) return 'M3';
    if (/uart|serial|modbus/.test(tool)) return 'M0';
    const requirement = /(?:\bSWITCH(?:\s+THE\s+DIP)?\s+TO|\bREQUIRES?|\bNEED(?:S|ED)?|\bSET\s+TO|\bEXPECT(?:S|ED)?)\s+[^\n]*?\b(M[0-3])\b/i;
    return requirement.exec(err.message)?.[1].toUpperCase() ?? null;
  });

  const errorCopy = $derived(err ? describeErrorCode(err.error_code) : null);
  const headline = $derived(errorCopy ? errorCopy.headline.toUpperCase() : '');
  const guidance = $derived(errorCopy?.guidance ?? null);
</script>

{#if err}
  <div class="err-banner {severity}" role="alert" transition:fly={{ y: -8, duration: 180 }}>
    <div class="err-body">
      <div class="err-top">
        <span class="pill {severity} mono">{err.error_code}</span>
        <strong class="err-title">{headline}</strong>
        {#if err.tool}
          <span class="err-tool mono">({err.tool})</span>
        {/if}
      </div>
      <div class="err-msg">{err.message}</div>
      {#if guidance}
        <div class="err-guide">{guidance}</div>
      {/if}
    </div>

    <div class="err-actions">
      {#if requiredDip}
        <div class="dip-hint">
          <span class="dip-cap">Target DIP:</span>
          <Ch347DipSvg mode={requiredDip} compact />
        </div>
      {/if}
      {#if err.error_code === 'spectator_locked'}
        <button class="amber" onclick={() => { bench.spectatorLocked = false; bench.clearError(); }}>Unlock</button>
      {/if}
      {#if err.error_code === 'wrong_adapter_mode'}
        <button class="amber" disabled={!bench.isBridge || bench.refreshingHardware || bench.spectatorLocked} onclick={() => void bench.refreshHardware()}>
          {bench.refreshingHardware ? 'Scanning…' : 'Re-scan USB'}
        </button>
      {/if}
      {#if err.error_code === 'analysis_error' && bench.canReconnectAnalysis}
        <button class="amber" disabled={bench.reconnectingAnalysis} onclick={() => void bench.reconnectAnalysis()}>
          {bench.reconnectingAnalysis ? 'Reconnecting…' : 'Reconnect Analysis'}
        </button>
      {/if}
      {#if err.audit_id || ['indeterminate_hardware', 'indeterminate_audit', 'can_restore_failed', 'post_transmit_error'].includes(err.error_code)}
        <button onclick={() => bench.jumpToAudit(err.audit_id)}>Inspect Audit</button>
      {/if}
      <button class="ghost" onclick={() => bench.clearError()} aria-label="Dismiss error">✕</button>
    </div>
  </div>
{/if}

<style>
  .err-banner {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    padding: 9px 12px;
    border-radius: var(--radius);
    border: 1px solid var(--border);
    margin-bottom: 10px;
  }
  .err-banner.crimson {
    background: var(--crimson-dim);
    border-color: rgba(248, 113, 113, 0.55);
  }
  .err-banner.amber {
    background: var(--amber-dim);
    border-color: rgba(251, 191, 36, 0.45);
  }
  .err-body {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }
  .err-top {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .err-title {
    font-size: 12px;
    letter-spacing: 0.04em;
    color: var(--text-0);
  }
  .err-tool {
    font-size: 11px;
    color: var(--text-2);
  }
  .err-msg {
    font-size: 12px;
    color: var(--text-0);
    word-break: break-word;
  }
  .err-guide {
    font-size: 11.5px;
    color: var(--text-1);
  }
  .err-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }
  .dip-hint {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 3px 8px;
    background: var(--bg-1);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }
  .dip-cap {
    font-size: 10.5px;
    color: var(--text-2);
  }
</style>
