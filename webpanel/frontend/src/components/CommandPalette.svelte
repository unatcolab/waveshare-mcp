<script lang="ts">
  import { WORKBENCH_TABS } from '../lib/api';
  import { bench } from '../lib/store.svelte';

  interface CommandItem {
    id: string;
    label: string;
    detail: string;
    run: () => void;
  }

  let query = $state('');
  let selectedIdx = $state(0);
  let dialog = $state<HTMLDialogElement>();
  let inputEl: HTMLInputElement;
  let listEl: HTMLDivElement;

  const commands = $derived.by(() => {
    const base: CommandItem[] = [
      ...WORKBENCH_TABS.map((t) => ({
        id: `tab-${t.id}`,
        label: `Go to ${t.label}`,
        detail: t.detail,
        run: () => (bench.activeTab = t.id),
      })),
      { id: 'act-spectator', label: bench.spectatorLocked ? 'Disable Spectator Lock' : 'Enable Spectator Lock', detail: 'Safety · lock/unlock web UI tool triggers while watching AI', run: () => (bench.spectatorLocked = !bench.spectatorLocked) },
      ...(bench.isBridge ? [{ id: 'act-rescan', label: 'Re-scan USB Hardware', detail: 'Action · list_hardware', run: () => void bench.refreshHardware() }] : []),
      { id: 'act-artifacts', label: 'Refresh Workspace Artifacts', detail: 'Action · rescan workspace/', run: () => void bench.refreshArtifacts() },
      { id: 'act-rail', label: 'Toggle Hardware Rail', detail: 'Layout · collapse or expand left sidebar', run: () => (bench.railCollapsed = !bench.railCollapsed) },
    ];
    if (bench.canReconnectHardware) {
      base.push({
        id: 'act-reconnect',
        label: 'Reconnect as Bridge Owner',
        detail: 'Hybrid · attempt to spawn waveshare-bench-mcp',
        run: () => void bench.reconnectBridge(),
      });
    }
    if (bench.canReconnectAnalysis) {
      base.push({
        id: 'act-reconnect-analysis',
        label: 'Reconnect Analysis Companion',
        detail: 'RE/Analysis · restart bench-analysis-mcp stdio bridge',
        run: () => void bench.reconnectAnalysis(),
      });
    }
    for (const art of bench.artifacts?.artifacts.slice(0, 20) ?? []) {
      base.push({
        id: `art-${art.path}`,
        label: `Inspect ${art.path}`,
        detail: `Artifact · ${art.kind}`,
        run: () => {
          if (art.kind === 'can_log') bench.openCanLog(art.path);
          else bench.openArtifactInHex(art.path);
        },
      });
    }
    return base;
  });

  const items = $derived.by(() => {
    const q = query.trim().toLowerCase();
    if (!q) return commands;
    return commands.filter((it) => it.label.toLowerCase().includes(q) || it.detail.toLowerCase().includes(q));
  });

  $effect(() => {
    if (!dialog) return;
    if (bench.paletteOpen && !dialog.open) {
      query = '';
      selectedIdx = 0;
      dialog.showModal();
      inputEl?.focus();
    } else if (!bench.paletteOpen && dialog.open) {
      dialog.close();
    }
  });

  $effect(() => {
    if (selectedIdx >= items.length) selectedIdx = Math.max(0, items.length - 1);
  });

  function exec(item: CommandItem): void {
    bench.paletteOpen = false;
    item.run();
  }

  function onKeydown(e: KeyboardEvent): void {
    if (e.defaultPrevented || e.isComposing) return;
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      bench.paletteOpen = !bench.paletteOpen;
      return;
    }
    if (!bench.paletteOpen) {
      if (e.altKey && !e.ctrlKey && !e.metaKey && !bench.railOverlayOpen) {
        const hit = WORKBENCH_TABS.find((t) => t.key === e.key);
        if (hit) {
          e.preventDefault();
          bench.activeTab = hit.id;
        }
      }
      return;
    }
    if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && items.length) {
      e.preventDefault();
      const delta = e.key === 'ArrowDown' ? 1 : -1;
      selectedIdx = (selectedIdx + delta + items.length) % items.length;
      const next = listEl?.children.item(selectedIdx) as HTMLElement | null;
      next?.scrollIntoView({ block: 'nearest' });
      if (e.target !== inputEl) next?.focus({ preventScroll: true });
    } else if (e.key === 'Enter' && e.target === inputEl && items[selectedIdx]) {
      e.preventDefault();
      exec(items[selectedIdx]);
    }
  }
</script>

<svelte:window onkeydown={onKeydown} />

<dialog
  bind:this={dialog}
  class="backdrop"
  aria-label="Command palette"
  oncancel={(event) => {
    event.preventDefault();
    bench.paletteOpen = false;
  }}
>
  <button
    type="button"
    class="backdrop-hit"
    aria-label="Close command palette"
    tabindex="-1"
    onclick={() => (bench.paletteOpen = false)}
  ></button>
  <div class="palette">
    <input
      bind:this={inputEl}
      class="pal-input"
      type="text"
      aria-label="Search commands and artifacts"
      bind:value={query}
      oninput={() => (selectedIdx = 0)}
      placeholder="Jump to tab, artifact, or action…"
    />
    <div class="pal-list" bind:this={listEl}>
      {#each items as item, idx (item.id)}
        <button
          class="pal-item"
          class:active={idx === selectedIdx}
          onfocus={() => (selectedIdx = idx)}
          onclick={() => exec(item)}
        >
          <span class="pal-label">{item.label}</span>
          <span class="pal-detail mono">{item.detail}</span>
        </button>
      {:else}
        <div class="pal-empty">No matching commands or artifacts.</div>
      {/each}
    </div>
  </div>
</dialog>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    margin: 0;
    width: 100%;
    height: 100%;
    max-width: none;
    max-height: none;
    background: transparent;
    color: inherit;
    border: 0;
    padding: 12dvh 0 0;
  }
  .backdrop[open] {
    display: grid;
    align-items: start;
    justify-items: center;
  }
  .backdrop::backdrop {
    background: rgba(5, 7, 10, 0.72);
  }
  .backdrop-hit {
    position: fixed;
    inset: 0;
    background: transparent;
    border: none;
    border-radius: 0;
    padding: 0;
    cursor: default;
  }
  .backdrop-hit:hover {
    background: transparent;
    border: none;
  }
  .palette {
    position: relative;
    z-index: 1;
    width: min(560px, 92vw);
    background: var(--bg-1);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-lg);
    box-shadow: 0 24px 64px rgba(0, 0, 0, 0.65);
    max-height: 82dvh;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  .pal-input {
    width: 100%;
    border: none;
    border-bottom: 1px solid var(--border);
    border-radius: 0;
    padding: 12px 14px;
    font-size: 13.5px;
    background: var(--bg-0);
  }
  .pal-input:focus {
    outline: 2px solid var(--cyan);
    outline-offset: -2px;
  }
  .pal-list {
    max-height: 340px;
    overflow-y: auto;
    padding: 6px;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .pal-item {
    width: 100%;
    justify-content: space-between;
    padding: 7px 10px;
    background: transparent;
    border-color: transparent;
    text-align: left;
  }
  .pal-item.active,
  .pal-item:hover {
    background: var(--cyan-dim);
    border-color: rgba(56, 189, 248, 0.35);
  }
  .pal-label {
    color: var(--text-0);
    font-weight: 500;
  }
  .pal-detail {
    color: var(--text-2);
    font-size: 11px;
  }
  .pal-empty {
    padding: 14px;
    text-align: center;
    color: var(--text-2);
  }
</style>
