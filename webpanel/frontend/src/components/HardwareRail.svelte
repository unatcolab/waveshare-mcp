<script lang="ts">
  import { copyText, formatTime } from '../lib/api';
  import {
    isDisplayError,
    matchDeviceActiveCue,
    narrateActivity,
    narrateOperation,
    type ActivityNarration,
  } from '../lib/narrator';
  import { bench } from '../lib/store.svelte';
  import type { HardwareDevice } from '../lib/types';
  import Ch347DipSvg from './Ch347DipSvg.svelte';

  const devices = $derived(bench.inventory?.devices ?? []);
  const ch347Usb = $derived(devices.filter((d) => d.device_class === 'ch347'));
  const uartDevs = $derived(devices.filter((d) => d.device_class === 'uart'));
  const canDevs = $derived(devices.filter((d) => d.device_class === 'can'));
  const flipperDevs = $derived(devices.filter((d) => d.device_class === 'flipper'));

  // On Live Feed the main dual-pane view owns the full Mission Timeline, so the left rail
  // stays dedicated to physical hardware. On manual tabs, the rail adapts into Co-Pilot Mode:
  // compact hardware bench above + persistent plain-English Agent Story stream below.
  const isManualTab = $derived(bench.activeTab !== 'live');

  const activeNarrations = $derived.by(() => {
    const ws = bench.status?.workspace_dir;
    return bench.activeOps.map((op) => ({ op, info: narrateOperation(op, ws) }));
  });

  const railStories = $derived.by(() => {
    const ws = bench.status?.workspace_dir;
    const items = bench.recentActivity.slice(0, 24);
    let lastEp = '';
    return items.map((entry) => {
      const info: ActivityNarration = narrateActivity(entry, ws);
      const showPhase = info.episodeKey !== lastEp;
      lastEp = info.episodeKey;
      return { entry, info, showPhase };
    });
  });

  let copiedCanKey = $state<string | null>(null);
  let copyCanTimer: number | null = null;
  let closeRailButton = $state<HTMLButtonElement>();
  let wasOverlayOpen = false;

  function deviceKey(dev: HardwareDevice, idx: number): string {
    return `${dev.device_class}:${dev.alias}:${dev.serial_port || ''}:${dev.usb_location || ''}:${idx}`;
  }

  $effect(() => {
    const overlayOpen = bench.railOverlayOpen;
    if (overlayOpen && !wasOverlayOpen && closeRailButton) {
      closeRailButton.focus();
      wasOverlayOpen = true;
    } else if (!overlayOpen && wasOverlayOpen) {
      wasOverlayOpen = false;
      if (bench.railCollapsed) document.getElementById('bench-rail-toggle')?.focus();
    }
  });

  $effect(() => () => {
    if (copyCanTimer !== null) {
      clearTimeout(copyCanTimer);
      copyCanTimer = null;
    }
  });
  function dismissOverlay(): void {
    if (bench.railOverlayOpen) bench.railCollapsed = true;
  }

  function openLive(opId?: string): void {
    bench.jumpToLiveOp(opId);
    dismissOverlay();
  }

  function statusTone(status: string): string {
    const s = status.toLowerCase();
    if (s === 'ready' || s === 'attached' || s === 'connected' || s === 'inventory_only') return 'emerald';
    if (s === 'unconfigured' || s === 'ambiguous') return 'amber';
    if (s === 'absent' || s === 'disconnected') return 'muted';
    return 'cyan';
  }

  function openDeviceTab(dev: HardwareDevice): void {
    if (dev.device_class === 'uart') {
      bench.preferredUartAlias = dev.alias;
      bench.activeTab = 'uart';
    } else if (dev.device_class === 'can') {
      bench.openCanForDevice(dev.alias);
    } else if (dev.device_class === 'ch347') {
      if (!dev.spi_available && !dev.jtag_available && dev.uart_available) {
        bench.activeTab = 'uart';
      } else {
        bench.activeTab = dev.jtag_available && !dev.spi_available ? 'jtag' : 'spi';
      }
    } else {
      return;
    }
    dismissOverlay();
  }

  async function copyCanGuidance(dev: HardwareDevice, key: string): Promise<void> {
    const snippet = [
      `# Edit the existing ${JSON.stringify(dev.alias)} entry in devices.yaml.`,
      '# Set serial_number or usb_location to the value observed for this adapter.',
      '# Set silent_mode_code only after verifying silent mode for its firmware off the live bus.',
    ].join('\n');
    if (await copyText(snippet)) {
      copiedCanKey = key;
      if (copyCanTimer !== null) clearTimeout(copyCanTimer);
      copyCanTimer = window.setTimeout(() => {
        copiedCanKey = null;
        copyCanTimer = null;
      }, 1600);
    }
  }
</script>

<svelte:window onkeydown={(event) => {
  if (event.key === 'Escape' && !event.defaultPrevented && !bench.paletteOpen) dismissOverlay();
}} />

{#if !bench.railCollapsed}
  <button
    type="button"
    class="rail-backdrop"
    aria-label="Close hardware bench rail"
    tabindex="-1"
    onclick={() => (bench.railCollapsed = true)}
  ></button>
  <aside id="bench-rail" class="rail" class:copilot-mode={isManualTab} aria-labelledby="bench-rail-title">
    <!-- Physical Hardware Bench Section -->
    <div class="rail-section bench-section">
      <div class="rail-head">
        <h2 id="bench-rail-title" class="rail-title">Hardware Bench</h2>
        {#if bench.railOverlayOpen}
          <button
            bind:this={closeRailButton}
            type="button"
            class="ghost rail-close"
            onclick={dismissOverlay}
          >Close</button>
        {/if}
        {#if bench.wchLocked}
          <span class="pill amber" title="All WCH 1a86 adapters (CH347 & USB-CAN-A) share one exclusive lock">
            <svg class="icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <rect x="3.5" y="7" width="9" height="6.5" rx="1.2" />
              <path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" />
            </svg>
            1a86
          </span>
        {/if}
      </div>

      {#if !bench.inventory}
        <div class="empty-note">
          {#if bench.mode === 'observer'}
            Observer mode active — USB census requires Bridge ownership.
          {:else}
            Waiting for initial hardware census…
          {/if}
        </div>
      {:else if isManualTab}
        <!-- Compact hardware rows while working on manual tabs -->
        <div class="compact-list">
          {#each [...ch347Usb, ...uartDevs, ...canDevs, ...flipperDevs] as dev, idx (deviceKey(dev, idx))}
            {@const cue = matchDeviceActiveCue(dev, bench.activeOps, bench.wchLocked, bench.status?.workspace_dir)}
            <button
              class="compact-dev"
              class:live-active={Boolean(cue)}
              class:muted-card={dev.device_class === 'flipper'}
              onclick={() => (cue ? openLive(cue.opId) : openDeviceTab(dev))}
              title={cue ? cue.headline : `${dev.alias} · ${dev.serial_port || dev.status}`}
            >
              <span class="dot {cue ? cue.tone || 'cyan' : statusTone(dev.status)} {cue ? 'pulse' : ''}"></span>
              <span class="compact-name mono">{dev.alias}</span>
              {#if cue}
                <span class="pill {cue.tone || 'cyan'} mono cue-pill">{cue.verb}</span>
              {:else if dev.mode}
                <span class="compact-meta mono">{dev.mode}</span>
              {:else}
                <span class="compact-meta mono">{dev.serial_port ? dev.serial_port.replace('/dev/', '') : dev.status}</span>
              {/if}
            </button>
          {/each}
          {#if devices.length === 0}
            <div class="empty-note">No USB adapters detected.</div>
          {/if}
        </div>
      {:else}
        <!-- Full hardware cards with live signal-path highlighting when on Live Feed -->
        {#each ch347Usb as dev, idx (deviceKey(dev, idx))}
          {@const cue = matchDeviceActiveCue(dev, bench.activeOps, bench.wchLocked, bench.status?.workspace_dir)}
          <div class="dev-card" class:live-active={Boolean(cue)}>
            <button type="button" class="dev-card-hit" onclick={() => openDeviceTab(dev)}>
              <div class="dev-top">
                <span class="dot {cue ? cue.tone || 'cyan' : statusTone(dev.status)} {cue ? 'pulse' : ''}"></span>
                <span class="dev-alias mono">{dev.alias}</span>
                {#if cue}
                  <span class="pill {cue.tone || 'cyan'} mono cue-pill">{cue.verb}</span>
                {:else}
                  <span class="dev-id mono">{dev.vid}:{dev.pid}</span>
                {/if}
              </div>
              <div class="dip-row">
                <Ch347DipSvg mode={dev.mode} compact />
              </div>
              <div class="bus-badges">
                <span class="bus-chip" class:on={dev.uart_available}>UART</span>
                <span class="bus-chip" class:on={dev.spi_available}>SPI</span>
                <span class="bus-chip" class:on={dev.jtag_available}>JTAG</span>
                {#if dev.usb_location}
                  <span class="loc mono">{dev.usb_location}</span>
                {/if}
              </div>
            </button>
            {#if cue}
              <button
                type="button"
                class="cue-banner"
                onclick={() => openLive(cue.opId)}
              >
                {cue.headline}
              </button>
            {/if}
          </div>
        {/each}

        {#each uartDevs as dev, idx (deviceKey(dev, idx))}
          {@const cue = matchDeviceActiveCue(dev, bench.activeOps, bench.wchLocked, bench.status?.workspace_dir)}
          <div class="dev-card" class:live-active={Boolean(cue)}>
            <button type="button" class="dev-card-hit" onclick={() => openDeviceTab(dev)}>
              <div class="dev-top">
                <span class="dot {cue ? cue.tone || 'cyan' : statusTone(dev.status)} {cue ? 'pulse' : ''}"></span>
                <span class="dev-alias mono">{dev.alias}</span>
                {#if cue}
                  <span class="pill {cue.tone || 'cyan'} mono cue-pill">{cue.verb}</span>
                {:else}
                  <span class="dev-id mono">{dev.vid}:{dev.pid}</span>
                {/if}
              </div>
              {#if !cue}
                <div class="dev-sub">{dev.description}</div>
              {/if}
              <div class="dev-meta mono">
                <span>{dev.serial_port || dev.status}</span>
                {#if dev.max_baudrate}
                  <span>≤ {(dev.max_baudrate / 1000).toFixed(0)}k</span>
                {/if}
              </div>
            </button>
            {#if cue}
              <button
                type="button"
                class="cue-banner"
                onclick={() => openLive(cue.opId)}
              >
                {cue.headline}
              </button>
            {/if}
          </div>
        {/each}

        {#each canDevs as dev, idx (deviceKey(dev, idx))}
          {@const devKey = deviceKey(dev, idx)}
          {@const cue = matchDeviceActiveCue(dev, bench.activeOps, bench.wchLocked, bench.status?.workspace_dir)}
          <div class="dev-card" class:live-active={Boolean(cue)}>
            <button type="button" class="dev-card-hit" onclick={() => openDeviceTab(dev)}>
              <div class="dev-top">
                <span class="dot {cue ? cue.tone || 'cyan' : statusTone(dev.status)} {cue ? 'pulse' : ''}"></span>
                <span class="dev-alias mono">{dev.alias}</span>
                {#if cue}
                  <span class="pill {cue.tone || 'cyan'} mono cue-pill">{cue.verb}</span>
                {:else}
                  <span class="dev-id mono">{dev.vid}:{dev.pid}</span>
                {/if}
              </div>
              <div class="dev-meta mono">
                <span>{dev.serial_port || dev.status}</span>
                {#if dev.usb_location}
                  <span>{dev.usb_location}</span>
                {/if}
              </div>
            </button>
            {#if cue}
              <button
                type="button"
                class="cue-banner"
                onclick={() => openLive(cue.opId)}
              >
                {cue.headline}
              </button>
            {/if}
            {#if dev.status === 'unconfigured'}
              <div class="can-hint">
                <span>Needs selector + silent_mode_code in devices.yaml</span>
                <button
                  type="button"
                  class="tiny-btn"
                  onclick={() => void copyCanGuidance(dev, devKey)}
                >
                  {copiedCanKey === devKey ? 'Copied' : 'Copy setup guidance'}
                </button>
              </div>
            {/if}
          </div>
        {/each}

        {#each flipperDevs as dev, idx (deviceKey(dev, idx))}
          <div class="dev-card muted-card">
            <div class="dev-top">
              <span class="dot {statusTone(dev.status)}"></span>
              <span class="dev-alias mono">{dev.alias}</span>
              <span class="pill">Inventory Only</span>
            </div>
            <div class="dev-meta mono">
              <span>{dev.vid}:{dev.pid}</span>
              <span>{dev.serial_port || dev.status}</span>
            </div>
          </div>
        {/each}

        {#if devices.length === 0}
          <div class="empty-note">
            No Waveshare USB adapters detected. Connect hardware and open <strong>Bench Info → Re-scan USB</strong>.
          </div>
        {/if}
      {/if}
    </div>

    <!-- Persistent Plain-English Co-Pilot Story Stream (visible whenever user works on a manual tab) -->
    {#if isManualTab}
      <div class="rail-section story-section">
        <div class="rail-head">
          <h2 class="rail-title">Live Agent Story</h2>
          <button class="tiny-btn" onclick={() => openLive()}>
            Full Inspector →
          </button>
        </div>

        {#if activeNarrations.length > 0}
          <div class="story-active-wrap">
            {#each activeNarrations as { op, info: activeInfo } (op.op_id)}
              <button class="story-active-row" onclick={() => openLive(op.op_id)}>
                <div class="story-row-top">
                  <span class="dot {op.source === 'mcp-client' ? 'violet' : 'cyan'} pulse"></span>
                  <span class="story-actor">{op.source === 'mcp-client' ? 'Agent' : 'Manual'}</span>
                  <span class="story-meta mono">{(bench.activeElapsedMs(op) / 1000).toFixed(1)}s</span>
                </div>
                <div class="story-headline">{activeInfo.headline}</div>
              </button>
            {/each}
          </div>
        {/if}

        {#if railStories.length === 0 && bench.activeOps.length === 0}
          <div class="empty-note">Waiting for agent or manual tool calls…</div>
        {:else}
          <div class="story-list">
            {#each railStories as item (item.entry.op_id)}
              {#if item.showPhase}
                <div class="story-phase">
                  <span>{item.info.episodeTitle}</span>
                  <span class="phase-sub mono">{item.info.episodeSubtitle}</span>
                </div>
              {/if}
              {@const entryErr = isDisplayError(item.entry)}
              <button
                class="story-row"
                class:err-row={entryErr}
                onclick={() => openLive(item.entry.op_id)}
                title={`${item.entry.tool} — click to open full verbose evidence`}
              >
                <div class="story-row-top">
                  <span class="dot {entryErr ? 'crimson' : 'emerald'}"></span>
                  <span class="story-actor {item.entry.source === 'mcp-client' ? 'c-violet' : 'c-cyan'}">
                    {item.entry.source === 'mcp-client' ? 'Agent' : item.entry.source === 'web-ui' ? 'Manual' : 'Sys'}
                  </span>
                  <span class="story-tool mono">{item.entry.tool}</span>
                  <span class="story-meta mono">{formatTime(item.entry.finished_at)}</span>
                </div>
                <div class="story-headline">{item.info.headline}</div>
              </button>
            {/each}
          </div>
        {/if}
      </div>
    {/if}
  </aside>
{/if}

<style>
  .rail-backdrop {
    display: none;
  }
  .rail {
    width: 284px;
    flex-shrink: 0;
    background: var(--bg-1);
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  @media (max-width: 960px) {
    .rail-backdrop {
      display: block;
      position: fixed;
      inset: 0;
      z-index: 24;
      background: rgba(5, 7, 10, 0.58);
      border: none;
      padding: 0;
      border-radius: 0;
    }
    .rail {
      position: fixed;
      top: 0;
      bottom: 0;
      left: 0;
      z-index: 25;
      width: min(284px, 86vw);
      box-shadow: 12px 0 32px rgba(0, 0, 0, 0.55);
    }
  }
  .rail-section {
    padding: 12px 10px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .bench-section {
    flex: 1 1 auto;
    min-height: 0;
  }
  .rail.copilot-mode .bench-section {
    flex: 0 0 auto;
    max-height: 36%;
    border-bottom: 1px solid var(--border);
  }
  .story-section {
    flex: 1 1 auto;
    min-height: 0;
    background: rgba(9, 11, 15, 0.35);
  }
  .rail-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    margin-bottom: 2px;
  }
  .rail-close {
    min-height: 28px;
    margin-left: auto;
    padding: 2px 8px;
    font-size: 12px;
  }
  .rail-title {
    margin: 0;
    font-size: 12px;
    font-weight: 600;
    color: var(--text-1);
  }

  /* Compact hardware rows (manual tab mode) */
  .compact-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .compact-dev {
    width: 100%;
    justify-content: flex-start;
    padding: 6px 8px;
    background: var(--bg-2);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    font-size: 12px;
    gap: 7px;
  }
  .compact-dev:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
  }
  .compact-name {
    color: var(--text-0);
    font-weight: 600;
    font-size: 11.5px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .compact-meta {
    margin-left: auto;
    font-size: 10.5px;
    color: var(--text-2);
    flex-shrink: 0;
  }

  /* Full hardware cards (Live Feed mode) */
  .dev-card {
    background: var(--bg-2);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 9px 10px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    cursor: pointer;
    transition: border-color var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease);
  }
  .dev-card:hover {
    border-color: var(--border-strong);
    background: var(--bg-hover);
  }
  .dev-card-hit {
    width: 100%;
    padding: 0;
    border: none;
    background: transparent;
    display: flex;
    flex-direction: column;
    align-items: stretch;
    gap: 5px;
    text-align: left;
    font-weight: 400;
  }
  .dev-card-hit:hover {
    background: transparent;
    border: none;
  }
  .dev-card.live-active,
  .compact-dev.live-active {
    border-color: rgba(56, 189, 248, 0.55);
    background: rgba(56, 189, 248, 0.08);
  }
  .muted-card {
    cursor: default;
    opacity: 0.78;
  }
  .dev-top {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .dev-alias {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-0);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .dev-id {
    margin-left: auto;
    font-size: 10.5px;
    color: var(--text-2);
  }
  .cue-pill {
    margin-left: auto;
    font-size: 10px;
    padding: 1px 6px;
  }
  .cue-banner {
    width: 100%;
    justify-content: flex-start;
    text-align: left;
    padding: 5px 7px;
    font-size: 11.5px;
    line-height: 1.35;
    background: var(--bg-0);
    border-color: rgba(56, 189, 248, 0.35);
    color: var(--text-0);
    white-space: normal;
  }
  .dev-sub {
    font-size: 11.5px;
    color: var(--text-2);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .dev-meta {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 11px;
    color: var(--text-1);
    gap: 6px;
  }
  .dip-row {
    margin: 2px 0;
  }
  .bus-badges {
    display: flex;
    align-items: center;
    gap: 4px;
  }
  .bus-chip {
    font-size: 9.5px;
    font-family: var(--font-mono);
    font-weight: 600;
    padding: 1px 5px;
    border-radius: 3px;
    border: 1px solid var(--border);
    color: var(--text-2);
    background: var(--bg-0);
  }
  .bus-chip.on {
    color: var(--cyan);
    border-color: rgba(56, 189, 248, 0.4);
    background: var(--cyan-dim);
  }
  .loc {
    margin-left: auto;
    font-size: 10.5px;
    color: var(--text-2);
  }
  .can-hint {
    margin-top: 2px;
    padding: 6px 7px;
    border-radius: var(--radius-sm);
    background: var(--amber-dim);
    border: 1px solid rgba(251, 191, 36, 0.3);
    font-size: 11px;
    color: #fde68a;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }
  .tiny-btn {
    padding: 2px 7px;
    font-size: 11px;
    flex-shrink: 0;
  }
  .empty-note {
    font-size: 12px;
    color: var(--text-2);
    padding: 4px 2px;
    line-height: 1.45;
  }

  /* Persistent Co-Pilot Story Stream */
  .story-active-wrap {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .story-active-row {
    width: 100%;
    flex-direction: column;
    align-items: stretch;
    text-align: left;
    padding: 8px 9px;
    gap: 4px;
    background: rgba(56, 189, 248, 0.1);
    border: 1px solid rgba(56, 189, 248, 0.45);
    border-radius: var(--radius);
  }
  .story-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .story-phase {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 6px;
    margin-top: 8px;
    padding: 2px 2px 4px;
    border-bottom: 1px solid var(--border);
    font-size: 11px;
    font-weight: 600;
    color: var(--text-1);
  }
  .story-phase:first-child {
    margin-top: 0;
  }
  .phase-sub {
    font-size: 10.5px;
    font-weight: 400;
    color: var(--text-2);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .story-row {
    width: 100%;
    flex-direction: column;
    align-items: stretch;
    text-align: left;
    padding: 6px 8px;
    gap: 3px;
    background: transparent;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
  }
  .story-row:hover {
    background: var(--bg-2);
    border-color: var(--border);
  }
  .story-row.err-row {
    background: rgba(248, 113, 113, 0.07);
    border-color: rgba(248, 113, 113, 0.25);
  }
  .story-row-top {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 10.5px;
  }
  .story-actor {
    font-weight: 600;
    color: var(--text-1);
  }
  .story-actor.c-violet {
    color: var(--violet);
  }
  .story-actor.c-cyan {
    color: var(--cyan);
  }
  .story-tool {
    color: var(--text-2);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .story-meta {
    margin-left: auto;
    color: var(--text-2);
    flex-shrink: 0;
  }
  .story-headline {
    font-size: 12px;
    font-weight: 500;
    line-height: 1.35;
    color: var(--text-0);
    white-space: normal;
    word-break: break-word;
  }
</style>
