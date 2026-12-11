<script lang="ts">
  import { onMount } from 'svelte';
  import { api, WORKBENCH_TABS } from './lib/api';
  import { bench } from './lib/store.svelte';
  import type { TabId } from './lib/types';
  import CommandPalette from './components/CommandPalette.svelte';
  import CoPilotApprovalBar from './components/CoPilotApprovalBar.svelte';
  import ErrorBanner from './components/ErrorBanner.svelte';
  import HardwareRail from './components/HardwareRail.svelte';
  import TopBar from './components/TopBar.svelte';
  import AnalysisView from './views/AnalysisView.svelte';
  import ArtifactsView from './views/ArtifactsView.svelte';
  import AuditView from './views/AuditView.svelte';
  import CanView from './views/CanView.svelte';
  import JtagView from './views/JtagView.svelte';
  import LiveFeedView from './views/LiveFeedView.svelte';
  import SpiView from './views/SpiView.svelte';
  import UartView from './views/UartView.svelte';

  let tokenInput = $state('');
  let loginError = $state<string | null>(null);
  let loggingIn = $state(false);
  let visitedTabs = $state<Record<TabId, boolean>>({
    live: true,
    uart: false,
    can: false,
    spi: false,
    jtag: false,
    analysis: false,
    artifacts: false,
    audit: false,
  });

  $effect(() => {
    const active = bench.activeTab;
    if (!visitedTabs[active]) {
      visitedTabs[active] = true;
    }
  });

  onMount(() => {
    void bench.init();
    return () => bench.dispose();
  });

  async function submitLogin(): Promise<void> {
    if (loggingIn) return;
    const gen = bench.authSessionGen;
    loggingIn = true;
    loginError = null;
    try {
      await api.login(tokenInput);
      if (gen !== bench.authSessionGen) return;
      tokenInput = '';
      await bench.completeLogin();
    } catch (e) {
      loginError = e instanceof Error ? e.message : 'Authentication failed';
    } finally {
      loggingIn = false;
    }
  }
</script>

{#if bench.startupError && !bench.status}
  <main class="auth-screen">
    <section class="card auth-card" role="alert">
      <h1 class="card-title">Cannot connect to the bench panel</h1>
      <p class="auth-sub">{bench.startupError.message}</p>
      {#if bench.startupError.error_code === 'untrusted_host'}
        <p class="auth-sub">Open the panel using its configured trusted host.</p>
      {/if}
    </section>
  </main>
{:else if bench.authRequired && !bench.authenticated}
  <main class="auth-screen">
    <form
      class="card auth-card"
      onsubmit={(e) => {
        e.preventDefault();
        void submitLogin();
      }}
    >
      <div class="card-title">WAVESHARE BENCH PANEL · AUTH REQUIRED</div>
      <p class="auth-sub">Enter the operator <code>--auth-token</code> configured at panel startup.</p>
      <input type="password" bind:value={tokenInput} placeholder="Bench auth token" disabled={loggingIn} required />
      {#if loginError}
        <div class="notice crimson">{loginError}</div>
      {/if}
      <button class="primary" type="submit" disabled={loggingIn}>
        {loggingIn ? 'Unlocking…' : 'Unlock Panel'}
      </button>
    </form>
  </main>
{:else}
  <div class="shell">
    <TopBar />

    <div class="workspace-body">
      <HardwareRail />

      <main class="main-pane" inert={bench.railOverlayOpen}>
        <div class="tab-bar" role="tablist" aria-label="Workbench sections">
          {#each WORKBENCH_TABS as t (t.id)}
            <button
              class="tab-btn"
              role="tab"
              aria-selected={bench.activeTab === t.id}
              class:active={bench.activeTab === t.id}
              onclick={() => (bench.activeTab = t.id)}
            >
              <span>{t.label}</span>
              {#if t.id === 'live' && bench.activeOps.length > 0}
                <span class="dot cyan pulse"></span>
              {:else if t.id === 'live' && bench.recentActivity.length > 0}
                <span class="tab-cnt mono">{bench.recentActivity.length}</span>
              {:else if t.id === 'analysis' && bench.analysisConnected}
                <span class="dot emerald"></span>
              {:else if t.id === 'audit' && bench.auditState !== 'clear' && bench.auditState !== 'unknown'}
                <span class="dot {bench.auditState === 'blocked' ? 'crimson' : 'amber'}"></span>
              {:else if t.id === 'artifacts' && (bench.artifacts?.artifacts.length ?? 0) > 0}
                <span class="tab-cnt mono">{bench.artifacts?.artifacts.length}</span>
              {/if}
            </button>
          {/each}

          <div class="tab-right mono">
            {#if bench.status?.workspace_dir}
              <span title={bench.status.workspace_dir}>ws: {bench.status.workspace_dir}</span>
            {/if}
          </div>
        </div>

        <div class="content-scroll" class:live-canvas={bench.activeTab === 'live'}>
          {#if bench.status?.bridge_warning}
            <div class="notice amber top-notice">
              {bench.status.bridge_warning}
            </div>
          {/if}
          {#if bench.status?.bridge_error}
            <div class="notice amber top-notice">
              <strong>Observer Fallback:</strong> {bench.status.bridge_error}
            </div>
          {/if}

          <CoPilotApprovalBar />
          <ErrorBanner />

          <!-- Keep visited tabs mounted with [hidden] so Ghidra exploration, scripts, and UART/CAN state survive tab switches. -->
          {#if visitedTabs.live}
            <div class="tab-panel live-panel" hidden={bench.activeTab !== 'live'}><LiveFeedView /></div>
          {/if}
          {#if visitedTabs.uart}
            <div class="tab-panel" hidden={bench.activeTab !== 'uart'}><UartView /></div>
          {/if}
          {#if visitedTabs.can}
            <div class="tab-panel" hidden={bench.activeTab !== 'can'}><CanView /></div>
          {/if}
          {#if visitedTabs.spi}
            <div class="tab-panel" hidden={bench.activeTab !== 'spi'}><SpiView /></div>
          {/if}
          {#if visitedTabs.jtag}
            <div class="tab-panel" hidden={bench.activeTab !== 'jtag'}><JtagView /></div>
          {/if}
          {#if visitedTabs.analysis}
            <div class="tab-panel" hidden={bench.activeTab !== 'analysis'}><AnalysisView /></div>
          {/if}
          {#if visitedTabs.artifacts}
            <div class="tab-panel" hidden={bench.activeTab !== 'artifacts'}><ArtifactsView /></div>
          {/if}
          {#if visitedTabs.audit}
            <div class="tab-panel" hidden={bench.activeTab !== 'audit'}><AuditView /></div>
          {/if}
        </div>
      </main>
    </div>

    <CommandPalette />
  </div>
{/if}

<style>
  .shell {
    height: 100vh;
    height: 100dvh;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  .workspace-body {
    flex: 1 1 auto;
    min-height: 0;
    display: flex;
    overflow: hidden;
  }
  .main-pane {
    flex: 1 1 auto;
    min-width: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  .tab-bar {
    height: 38px;
    background: var(--bg-1);
    border-bottom: 1px solid var(--border);
    padding: 0 12px;
    display: flex;
    align-items: stretch;
    gap: 2px;
    flex-shrink: 0;
    overflow-x: auto;
  }
  .tab-btn {
    background: transparent;
    border: none;
    border-bottom: 2px solid transparent;
    border-radius: 0;
    padding: 0 11px;
    color: var(--text-2);
    font-size: 12px;
    font-weight: 600;
    gap: 6px;
    flex: 0 0 auto;
    white-space: nowrap;
  }
  .tab-btn:hover {
    background: transparent;
    color: var(--text-0);
  }
  .tab-btn.active {
    color: var(--cyan);
    border-bottom-color: var(--cyan);
  }
  .tab-cnt {
    font-size: 10px;
    color: var(--text-2);
    background: var(--bg-2);
    padding: 0 5px;
    border-radius: 99px;
  }
  .tab-right {
    margin-left: auto;
    display: flex;
    align-items: center;
    font-size: 11px;
    color: var(--text-2);
    max-width: 340px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .content-scroll {
    flex: 1 1 auto;
    min-height: 0;
    overflow-y: auto;
    padding: 12px;
  }
  .content-scroll.live-canvas {
    overflow: hidden;
    display: flex;
    flex-direction: column;
    padding: 0;
  }
  .content-scroll.live-canvas .top-notice {
    margin: 10px 12px 0;
    flex-shrink: 0;
  }
  .top-notice {
    margin-bottom: 10px;
  }
  .live-panel {
    flex: 1 1 auto;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }
  .tab-panel[hidden] {
    display: none;
  }
  @media (max-width: 1100px) {
    .content-scroll.live-canvas {
      overflow-y: auto;
    }
    .live-panel {
      flex: 0 0 auto;
    }
  }
  .auth-screen {
    height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 16px;
  }
  .auth-card {
    width: min(380px, 100%);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .auth-sub {
    margin: 0;
    font-size: 12px;
    color: var(--text-2);
  }
</style>
