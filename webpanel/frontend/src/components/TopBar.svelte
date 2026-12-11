<script lang="ts">
  import { fly } from 'svelte/transition';
  import { api, copyText, formatTime } from '../lib/api';
  import { narrateOperation } from '../lib/narrator';
  import { bench } from '../lib/store.svelte';

  const inv = $derived(bench.inventory);
  const mode = $derived(bench.mode);
  const activeOp = $derived(bench.activeOps[0] ?? null);
  const activeNarration = $derived(
    activeOp ? narrateOperation(activeOp, bench.status?.workspace_dir) : null,
  );

  const elapsedSec = $derived.by(() => {
    if (!activeOp) return '0.0';
    return (bench.activeElapsedMs(activeOp) / 1000).toFixed(1);
  });

  const policyCaps = $derived(inv?.write_capabilities ?? []);
  const writesArmed = $derived(Boolean(inv?.writes_enabled && inv.write_capabilities.length > 0));

  let infoOpen = $state(false);
  let copiedUrl = $state(false);
  let copyTimer: number | null = null;
  let infoTriggerEl = $state<HTMLButtonElement | null>(null);
  let infoCloseEl = $state<HTMLButtonElement | null>(null);
  let hadInfoOpen = false;

  $effect(() => {
    if ((bench.railOverlayOpen || bench.paletteOpen) && infoOpen) {
      infoOpen = false;
      return;
    }
    if (infoOpen) {
      hadInfoOpen = true;
      const timer = setTimeout(() => infoCloseEl?.focus(), 20);
      return () => clearTimeout(timer);
    }
    if (hadInfoOpen) {
      hadInfoOpen = false;
      infoTriggerEl?.focus();
    }
  });

  $effect(() => () => {
    if (copyTimer !== null) {
      clearTimeout(copyTimer);
      copyTimer = null;
    }
  });
  const mcpUrl = $derived.by(() => {
    if (typeof window === 'undefined') return 'http://127.0.0.1:8745/mcp';
    return `${window.location.origin}/mcp`;
  });

  const safetyLabel = $derived.by(() => {
    if (mode === 'observer') return 'Observer · Read-Only';
    if (mode !== 'bridge') return 'Starting…';
    if (!inv) return 'Bridge · Connecting';
    if (writesArmed && bench.auditState !== 'clear') return 'Bridge · Writes Blocked';
    if (writesArmed) {
      const capText = policyCaps.length <= 2 ? policyCaps.join(', ') : `${policyCaps.length} write caps`;
      return `Writes Armed · ${capText}`;
    }
    return 'Bridge · Read-Only';
  });

  const safetyTone = $derived.by(() => {
    if (mode === 'observer') return 'amber';
    if (mode !== 'bridge' || !inv) return '';
    if (writesArmed && bench.auditState === 'blocked') return 'crimson';
    if (writesArmed) return 'amber';
    return 'emerald';
  });

  async function copyMcpUrl(): Promise<void> {
    if (await copyText(mcpUrl)) {
      copiedUrl = true;
      if (copyTimer !== null) clearTimeout(copyTimer);
      copyTimer = window.setTimeout(() => {
        copiedUrl = false;
        copyTimer = null;
      }, 1500);
    }
  }

  function onWindowKeydown(e: KeyboardEvent): void {
    if (e.key === 'Escape' && !e.defaultPrevented && !bench.paletteOpen && infoOpen) {
      infoOpen = false;
    }
  }
</script>

<svelte:window onkeydown={onWindowKeydown} />

<header class="topbar" inert={bench.railOverlayOpen}>
  <!-- Zone 1: Bench Ownership & Safety Posture -->
  <div class="zone-left">
    <button
      class="ghost icon-btn"
      id="bench-rail-toggle"
      aria-controls="bench-rail"
      aria-expanded={!bench.railCollapsed}
      aria-label={bench.railCollapsed ? 'Expand bench rail' : 'Collapse bench rail'}
      title={bench.railCollapsed ? 'Expand bench rail' : 'Collapse bench rail'}
      onclick={() => (bench.railCollapsed = !bench.railCollapsed)}
    >
      <svg class="icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <rect x="2" y="2.5" width="12" height="11" rx="1.5" />
        <line x1="6" y1="2.5" x2="6" y2="13.5" />
      </svg>
    </button>

    <div class="brand">
      <span
        class="dot {bench.sseConnected ? (bench.isBridge ? 'cyan' : 'amber') : 'crimson'} {bench.sseConnected ? '' : 'pulse'}"
        title={bench.sseConnected ? 'SSE live telemetry connected' : 'SSE reconnecting'}
      ></span>
      <span class="brand-name">Waveshare Bench</span>
    </div>

    <span
      class="pill {safetyTone}"
      title={writesArmed
        ? `Startup write capabilities: ${policyCaps.join(', ')}`
        : 'Read-only startup policy; hardware write tools are unregistered'}
    >
      {safetyLabel}
    </span>

    {#if bench.canReconnectHardware}
      <button
        class="small-btn amber"
        disabled={bench.reconnecting}
        onclick={() => void bench.reconnectBridge()}
      >
        {bench.reconnecting ? 'Connecting…' : 'Reconnect'}
      </button>
    {/if}

    {#if bench.auditState === 'blocked'}
      <button
        class="pill crimson latch-btn pulse"
        onclick={() => bench.jumpToAudit(bench.auditSummary?.latched_ids[0] || bench.auditSummary?.unresolved_ids[0])}
        title="Audit blocks writes — open the ledger to see why"
      >
        Audit Blocked
      </button>
    {:else if bench.auditState === 'incomplete' || bench.auditState === 'pending'}
      <button
        class="pill amber latch-btn"
        onclick={() => bench.jumpToAudit(bench.auditSummary?.unresolved_ids[0])}
        title="Writes remain blocked until the audit evidence is complete"
      >
        {bench.auditState === 'incomplete' ? 'Audit Incomplete' : 'Audit Pending'}
      </button>
    {:else if bench.auditState === 'clear'}
      <button
        class="audit-link"
        onclick={() => (bench.activeTab = 'audit')}
        title="Audit ledger clear — click to view write history"
      >
        <span class="dot emerald"></span>
        <span>Audit Clear</span>
      </button>
    {/if}
  </div>

  <!-- Zone 2: Live Plain-English Now-Playing Status -->
  <div class="zone-center">
    {#if activeOp && activeNarration}
      <button
        class="now-playing"
        transition:fly={{ y: -5, duration: 160 }}
        onclick={() => bench.jumpToLiveOp(activeOp.op_id)}
        title="Inspect active operation in Live Feed"
      >
        <span class="dot {activeOp.source === 'mcp-client' ? 'violet' : 'cyan'} pulse"></span>
        <span class="np-actor">{activeOp.source === 'mcp-client' ? 'Agent' : 'Manual'}</span>
        <span class="np-text">{activeNarration.headline}</span>
        <span class="np-time mono">{elapsedSec}s</span>
        {#if bench.activeOps.length > 1}
          <span class="np-extra mono">+{bench.activeOps.length - 1}</span>
        {/if}
      </button>
    {/if}
  </div>

  <!-- Zone 3: Co-Pilot Mode, Bench Details Popover & Command Palette -->
  <div class="zone-right">
    {#if bench.copilotGateEnabled}
      <span
        class="pill {bench.pendingApprovals.length > 0 ? 'amber pulse' : 'violet'}"
        title="Startup-enforced Co-Pilot Gate: destructive /mcp agent calls require human approval"
      >
        Co-Pilot Gate{bench.pendingApprovals.length > 0 ? ` (${bench.pendingApprovals.length})` : ''}
      </span>
    {/if}

    <div class="mode-seg" role="group" aria-label="Control mode">
      <button
        class="seg-btn"
        class:active={!bench.spectatorLocked}
        aria-pressed={!bench.spectatorLocked}
        onclick={() => (bench.spectatorLocked = false)}
        title="Manual panel controls enabled alongside AI agents"
      >
        Manual
      </button>
      <button
        class="seg-btn"
        class:active-amber={bench.spectatorLocked}
        aria-pressed={bench.spectatorLocked}
        onclick={() => (bench.spectatorLocked = true)}
        title="Hands-off Spectator Lock: prevent accidental hardware calls from the web UI while watching the AI"
      >
        <svg class="icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <rect x="3.5" y="7" width="9" height="6.5" rx="1.2" />
          <path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" />
        </svg>
        Spectator
      </button>
    </div>

    <button
      bind:this={infoTriggerEl}
      class="small-btn"
      class:primary={infoOpen}
      aria-expanded={infoOpen}
      aria-haspopup="dialog"
      onclick={() => (infoOpen = !infoOpen)}
      title="MCP endpoint, connected AI clients, toolchains, and USB scan"
    >
      <span class="dot {bench.mcpSessions.length > 0 ? 'violet' : bench.analysisConnected ? 'emerald' : 'muted'}"></span>
      <span>Bench Info</span>
      {#if bench.mcpSessions.length > 0}
        <span class="info-cnt mono">{bench.mcpSessions.length}</span>
      {/if}
    </button>

    <button
      class="small-btn mono"
      aria-label="Open command palette"
      onclick={() => (bench.paletteOpen = true)}
      title="Open Command Palette (Ctrl+K)"
    >
      ⌘K
    </button>
  </div>
</header>

{#if infoOpen}
  <button
    type="button"
    class="popover-backdrop"
    aria-label="Close bench details"
    tabindex="-1"
    onclick={() => (infoOpen = false)}
  ></button>
  <div class="bench-popover" role="dialog" aria-label="Bench connection and toolchain details" transition:fly={{ y: -6, duration: 150 }}>
    <div class="pop-head">
      <h2 class="pop-title">Bench &amp; MCP Status</h2>
      <button bind:this={infoCloseEl} class="ghost tiny-close" aria-label="Close bench details" onclick={() => (infoOpen = false)}>
        <svg class="icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true">
          <line x1="4" y1="4" x2="12" y2="12" />
          <line x1="12" y1="4" x2="4" y2="12" />
        </svg>
      </button>
    </div>

    <div class="pop-group">
      <div class="pop-row-label">Unified MCP Streamable HTTP Endpoint</div>
      <div class="pop-copy-row">
        <code class="mono pop-url">{mcpUrl}</code>
        <button class="small-btn" onclick={() => void copyMcpUrl()}>
          {copiedUrl ? 'Copied' : 'Copy'}
        </button>
      </div>
    </div>

    <div class="pop-group">
      <div class="pop-row-label">Connected AI Clients ({bench.mcpSessions.length})</div>
      {#if bench.mcpSessions.length === 0}
        <div class="pop-muted">No active MCP client connected yet.</div>
      {:else}
        <div class="pop-clients">
          {#each bench.mcpSessions as sess (sess.session_id)}
            <div class="pop-client-row">
              <span class="dot violet"></span>
              <span class="mono pop-client-name">{sess.client_name || sess.session_id.slice(0, 8)}</span>
              <span class="pop-muted mono">{sess.call_count} calls · {formatTime(sess.last_seen_at)}</span>
            </div>
          {/each}
        </div>
      {/if}
    </div>

    <div class="pop-group">
      <div class="pop-row-label">Companion &amp; Host Toolchains</div>
      <div class="pop-metrics">
        <div class="pop-kv">
          <span>Analysis / Ghidra MCP</span>
          <span class="pill {bench.analysisConnected ? 'emerald' : 'amber'}">
            {bench.analysisConnected ? `Ready · ${bench.analysisTools.length} tools` : bench.status?.analysis?.status || 'Offline'}
          </span>
        </div>
        {#if inv}
          <div class="pop-kv">
            <span>flashrom (ch347_spi)</span>
            <span class="pill {inv.tools_available.flashrom ? 'emerald' : ''}" title={inv.tools_detail.flashrom_version || ''}>
              {inv.tools_available.flashrom ? 'Available' : 'Unavailable'}
            </span>
          </div>
          <div class="pop-kv">
            <span>openocd (ch347)</span>
            <span class="pill {inv.tools_available.openocd ? 'emerald' : ''}" title={inv.tools_detail.openocd_version || ''}>
              {inv.tools_available.openocd ? 'Available' : 'Unavailable'}
            </span>
          </div>
        {/if}
      </div>
    </div>

    {#if bench.status?.workspace_dir}
      <div class="pop-group">
        <div class="pop-row-label">Workspace Directory</div>
        <div class="mono pop-ws">{bench.status.workspace_dir}</div>
      </div>
    {/if}

    <div class="pop-actions">
      <a
        class="small-btn"
        href={api.sessionReportUrl(true)}
        download
        title="Download self-contained Markdown session lab report with timeline, SHA-256s, and audit IDs"
      >
        Export Lab Report (.md)
      </a>
      <button
        class="small-btn primary"
        disabled={!bench.isBridge || bench.refreshingHardware || bench.spectatorLocked}
        onclick={() => {
          void bench.refreshHardware();
          infoOpen = false;
        }}
      >
        {bench.refreshingHardware ? 'Scanning USB…' : 'Re-scan USB Hardware'}
      </button>
      {#if bench.canReconnectAnalysis}
        <button
          class="small-btn"
          disabled={bench.reconnectingAnalysis}
          onclick={() => void bench.reconnectAnalysis()}
        >
          {bench.reconnectingAnalysis ? 'Reconnecting…' : 'Reconnect Analysis'}
        </button>
      {/if}
    </div>
  </div>
{/if}

<style>
  .topbar {
    height: 44px;
    background: var(--bg-1);
    border-bottom: 1px solid var(--border);
    padding: 0 12px;
    display: grid;
    grid-template-columns: auto minmax(0, 1fr) auto;
    align-items: center;
    gap: 12px;
    flex-shrink: 0;
    user-select: none;
  }
  .zone-left,
  .zone-right {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }
  .zone-center {
    display: flex;
    justify-content: center;
    min-width: 0;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 7px;
    padding-right: 4px;
  }
  .brand-name {
    font-size: 13px;
    font-weight: 600;
    letter-spacing: -0.01em;
    color: var(--text-0);
    white-space: nowrap;
  }
  .icon-btn {
    padding: 4px 6px;
    color: var(--text-1);
  }
  .small-btn {
    padding: 4px 9px;
    font-size: 12px;
  }
  .latch-btn {
    cursor: pointer;
    font-family: inherit;
  }
  .audit-link {
    background: transparent;
    border-color: transparent;
    padding: 3px 7px;
    font-size: 12px;
    color: var(--text-1);
    gap: 6px;
  }
  .audit-link:hover {
    background: var(--bg-2);
    border-color: var(--border);
    color: var(--text-0);
  }
  .now-playing {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    max-width: 100%;
    padding: 4px 10px;
    border-radius: 99px;
    background: var(--bg-2);
    border: 1px solid rgba(56, 189, 248, 0.4);
    font-size: 12px;
    color: var(--text-0);
  }
  .now-playing:hover {
    border-color: var(--cyan);
    background: var(--bg-3);
  }
  .np-actor {
    font-size: 11px;
    font-weight: 600;
    color: var(--cyan);
    flex-shrink: 0;
  }
  .np-text {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    min-width: 0;
  }
  .np-time {
    font-size: 11.5px;
    color: var(--text-1);
    flex-shrink: 0;
  }
  .np-extra {
    font-size: 11px;
    padding: 0 5px;
    border-radius: 99px;
    background: var(--cyan-dim);
    color: var(--cyan);
    flex-shrink: 0;
  }
  .mode-seg {
    display: inline-flex;
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 2px;
    gap: 2px;
  }
  .seg-btn {
    background: transparent;
    border: none;
    border-radius: 3px;
    padding: 2px 8px;
    font-size: 11.5px;
    color: var(--text-2);
    gap: 4px;
  }
  .seg-btn:hover {
    background: var(--bg-2);
    color: var(--text-0);
  }
  .seg-btn.active {
    background: var(--bg-3);
    color: var(--text-0);
  }
  .seg-btn.active-amber {
    background: var(--amber-dim);
    color: var(--amber);
  }
  .info-cnt {
    font-size: 10.5px;
    padding: 0 5px;
    border-radius: 99px;
    background: var(--violet-dim);
    color: var(--violet);
  }

  /* Fixed popover escapes .shell overflow:hidden */
  .popover-backdrop {
    position: fixed;
    inset: 0;
    z-index: 60;
    background: transparent;
    border: none;
    padding: 0;
    border-radius: 0;
    cursor: default;
  }
  .popover-backdrop:hover {
    background: transparent;
    border-color: transparent;
  }
  .bench-popover {
    position: fixed;
    top: 48px;
    right: 12px;
    width: min(380px, calc(100vw - 24px));
    z-index: 61;
    background: var(--bg-1);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-lg);
    padding: 14px;
    box-shadow: 0 14px 34px rgba(0, 0, 0, 0.48);
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .pop-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .pop-title {
    margin: 0;
    font-size: 13.5px;
    font-weight: 600;
    color: var(--text-0);
  }
  .tiny-close {
    padding: 3px;
  }
  .pop-group {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }
  .pop-row-label {
    font-size: 11.5px;
    font-weight: 500;
    color: var(--text-2);
  }
  .pop-copy-row {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .pop-url {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    padding: 5px 8px;
    font-size: 11.5px;
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    color: var(--cyan);
  }
  .pop-clients,
  .pop-metrics {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .pop-client-row,
  .pop-kv {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: 12px;
    color: var(--text-1);
  }
  .pop-client-name {
    color: var(--text-0);
    margin-right: auto;
  }
  .pop-muted {
    font-size: 11.5px;
    color: var(--text-2);
  }
  .pop-ws {
    font-size: 11.5px;
    color: var(--text-1);
    word-break: break-all;
  }
  .pop-actions {
    display: flex;
    gap: 8px;
    padding-top: 6px;
    border-top: 1px solid var(--border);
  }

  @media (max-width: 960px) {
    .topbar {
      height: auto;
      min-height: 44px;
      padding: 6px 10px;
      grid-template-columns: minmax(0, 1fr) auto;
      gap: 8px;
    }
    .zone-left,
    .zone-right {
      flex-wrap: wrap;
      gap: 6px;
    }
    .zone-center {
      display: none;
    }
  }
  @media (max-width: 640px) {
    .topbar {
      grid-template-columns: minmax(0, 1fr);
    }
    .zone-right {
      justify-content: flex-start;
    }
  }
</style>
