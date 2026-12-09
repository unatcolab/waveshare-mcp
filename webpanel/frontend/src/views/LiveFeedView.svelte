<script lang="ts">
  import { untrack } from 'svelte';
  import { slide } from 'svelte/transition';
  import { copyText, formatBytes, formatTime, shortSha, toWorkspaceRelative } from '../lib/api';
  import {
    domainTone,
    groupIntoEpisodes,
    narrateActivity,
    narrateOperation,
    type ActivityNarration,
    type WorkflowEpisode,
  } from '../lib/narrator';
  import { bench } from '../lib/store.svelte';
  import type { ActiveOperation, ActivityEntry } from '../lib/types';

  type SourceFilter = 'all' | 'mcp-client' | 'web-ui' | 'system';
  type ViewMode = 'grouped' | 'flat';
  type InspectorTab = 'decoded' | 'raw';

  let sourceFilter = $state<SourceFilter>('all');
  let errorsOnly = $state(false);
  let search = $state('');
  let viewMode = $state<ViewMode>('grouped');
  let inspectorTab = $state<InspectorTab>('decoded');
  let paused = $state(false);
  let pausedSnapshot = $state<ActivityEntry[]>([]);
  let hiddenOpIds = $state<Set<string>>(new Set());
  let episodeOpenOverride = $state<Record<string, boolean>>({});
  let copiedMcpUrl = $state(false);
  let copiedJsonKey = $state<string | null>(null);

  const mcpUrl = $derived.by(() => {
    if (typeof window === 'undefined') return 'http://127.0.0.1:8745/mcp';
    return `${window.location.origin}/mcp`;
  });

  const wsDir = $derived(bench.status?.workspace_dir || '');

  const searchCache = new WeakMap<ActivityEntry, string>();

  function getSearchHaystack(item: ActivityEntry): string {
    const cached = searchCache.get(item);
    if (cached !== undefined) return cached;
    const narrated = narrateActivity(item, wsDir);
    const hay = [
      narrated.headline,
      narrated.episodeTitle,
      narrated.episodeSubtitle,
      item.tool,
      item.source,
      item.summary,
      item.error_code ?? '',
      item.error_message ?? '',
      item.session_id ?? '',
      item.arguments ? JSON.stringify(item.arguments) : '',
      item.result ? JSON.stringify(item.result) : '',
    ]
      .join(' ')
      .toLowerCase();
    searchCache.set(item, hay);
    return hay;
  }

  const allActivity = $derived(bench.recentActivity);
  const displayedSource = $derived(paused ? pausedSnapshot : allActivity);

  const pendingWhilePaused = $derived.by(() => {
    if (!paused) return 0;
    const snapIds = new Set(pausedSnapshot.map((e) => e.op_id));
    let count = 0;
    for (const item of allActivity) {
      if (!snapIds.has(item.op_id)) count += 1;
    }
    return count;
  });

  const stats = $derived.by(() => {
    let mcp = 0;
    let ui = 0;
    let errors = 0;
    for (const item of allActivity) {
      if (item.source === 'mcp-client') mcp += 1;
      else if (item.source === 'web-ui') ui += 1;
      if (!item.ok) errors += 1;
    }
    return { total: allActivity.length, mcp, ui, errors };
  });

  const activeHiddenCount = $derived.by(() => {
    if (hiddenOpIds.size === 0) return 0;
    let count = 0;
    for (const item of displayedSource) {
      if (hiddenOpIds.has(item.op_id)) count += 1;
    }
    return count;
  });

  const filtered = $derived.by(() => {
    const q = search.trim().toLowerCase();
    return displayedSource.filter((item) => {
      if (hiddenOpIds.has(item.op_id)) return false;
      if (sourceFilter !== 'all' && item.source !== sourceFilter) return false;
      if (errorsOnly && item.ok) return false;
      if (!q) return true;
      return getSearchHaystack(item).includes(q);
    });
  });

  const episodes = $derived.by<WorkflowEpisode[]>(() => groupIntoEpisodes(filtered, wsDir));

  // Resolve what the Sticky Verbose Evidence Inspector currently displays:
  // - If a specific active op is pinned (or Follow Live is ON): show that active op.
  // - Otherwise show the pinned finished step or newest filtered step (never leak hidden entries when filtered is empty).
  const inspectedActive = $derived.by<ActiveOperation | null>(() => {
    if (bench.selectedLiveOpId) {
      const pinned = bench.activeOps.find((o) => o.op_id === bench.selectedLiveOpId);
      if (pinned) return pinned;
    }
    if (bench.followLive) {
      return bench.activeOps[0] ?? null;
    }
    return null;
  });

  const inspectedEntry = $derived.by<ActivityEntry | null>(() => {
    if (inspectedActive) return null;
    if (!bench.followLive && bench.selectedLiveOpId) {
      const found =
        filtered.find((e) => e.op_id === bench.selectedLiveOpId) ??
        allActivity.find((e) => e.op_id === bench.selectedLiveOpId);
      if (found) return found;
    }
    return filtered[0] ?? null;
  });

  const inspectedActiveNarration = $derived(
    inspectedActive ? narrateOperation(inspectedActive, wsDir) : null,
  );
  const inspectedActiveArgsJson = $derived(
    inspectedActive ? prettyJson(inspectedActive.arguments ?? {}) : '',
  );
  const inspectedNarration = $derived<ActivityNarration | null>(
    inspectedEntry ? narrateActivity(inspectedEntry, wsDir) : null,
  );
  const inspectedResObj = $derived(inspectedEntry ? asRecord(inspectedEntry.result) : null);
  const inspectedArgsJson = $derived(
    inspectedEntry ? prettyJson(inspectedEntry.arguments ?? {}) : '',
  );
  const inspectedResultJson = $derived.by(() => {
    if (!inspectedEntry) return '';
    return inspectedEntry.ok
      ? prettyJson(inspectedEntry.result)
      : prettyJson({ error_code: inspectedEntry.error_code, error_message: inspectedEntry.error_message });
  });
  const inspectedDisasmText = $derived.by(() => {
    if (inspectedEntry?.tool !== 're_disassemble_function' || !inspectedResObj) return '';
    const insns = Array.isArray(inspectedResObj.instructions) ? inspectedResObj.instructions : [];
    return insns
      .map((x) => {
        const o = asRecord(x);
        return o ? `${o.address}  ${String(o.bytes ?? '').padEnd(18)}  ${o.text}${o.comment ? `  ; ${o.comment}` : ''}` : '';
      })
      .join('\n');
  });

  // Sync external jump requests (from TopBar or HardwareRail Co-Pilot Stream)
  $effect(() => {
    const targetId = bench.highlightOpId;
    if (!targetId) return;
    // Consume one-shot jump inside untrack so user filter/pause toggles are never reverted.
    untrack(() => {
      if (paused) {
        paused = false;
        pausedSnapshot = [];
      }
      if (sourceFilter !== 'all') sourceFilter = 'all';
      if (errorsOnly) errorsOnly = false;
      if (search) search = '';
      if (hiddenOpIds.has(targetId)) {
        const next = new Set(hiddenOpIds);
        next.delete(targetId);
        hiddenOpIds = next;
      }
      const containing = episodes.find((ep) => ep.entries.some((e) => e.op_id === targetId));
      if (containing) {
        episodeOpenOverride = { ...episodeOpenOverride, [containing.id]: true };
      }
      bench.highlightOpId = null;
    });
    const timer = setTimeout(() => {
      const el = document.querySelector(`[data-op-id="${CSS.escape(targetId)}"]`);
      el?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }, 30);
    return () => clearTimeout(timer);
  });

  function isEpisodeOpen(ep: WorkflowEpisode, idx: number): boolean {
    if (search.trim().length > 0) return true;
    if (ep.id in episodeOpenOverride) return episodeOpenOverride[ep.id];
    return idx === 0;
  }

  function toggleEpisode(ep: WorkflowEpisode, idx: number): void {
    const current = isEpisodeOpen(ep, idx);
    episodeOpenOverride = { ...episodeOpenOverride, [ep.id]: !current };
  }

  function selectStep(opId: string): void {
    bench.selectLiveOp(opId);
  }

  function selectActive(opId: string): void {
    bench.selectedLiveOpId = opId;
    bench.highlightOpId = opId;
    bench.followLive = bench.activeOps.length <= 1;
  }

  function togglePause(): void {
    if (!paused) {
      pausedSnapshot = [...allActivity];
      paused = true;
    } else {
      paused = false;
      pausedSnapshot = [];
    }
  }

  function clearView(): void {
    const next = new Set<string>();
    for (const item of allActivity) next.add(item.op_id);
    hiddenOpIds = next;
    bench.resumeFollowLive();
  }

  function restoreView(): void {
    hiddenOpIds = new Set();
  }

  function onTimelineKeydown(e: KeyboardEvent): void {
    if (bench.activeTab !== 'live' || bench.paletteOpen) return;
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    if (filtered.length === 0) return;
    const el = e.target as HTMLElement | null;
    if (el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT' || el.isContentEditable)) {
      return;
    }
    e.preventDefault();
    const curId = inspectedEntry?.op_id;
    const curIdx = curId ? filtered.findIndex((item) => item.op_id === curId) : -1;
    const nextIdx =
      e.key === 'ArrowDown'
        ? Math.min(filtered.length - 1, curIdx + 1)
        : Math.max(0, curIdx <= 0 ? 0 : curIdx - 1);
    const target = filtered[nextIdx];
    if (target) {
      selectStep(target.op_id);
      const ep = episodes.find((g) => g.entries.some((it) => it.op_id === target.op_id));
      if (ep) episodeOpenOverride = { ...episodeOpenOverride, [ep.id]: true };
      setTimeout(() => {
        const el = document.querySelector(`[data-op-id="${CSS.escape(target.op_id)}"]`);
        el?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }, 15);
    }
  }

  function formatDuration(ms: number): string {
    if (ms < 1000) return `${ms}ms`;
    return `${(ms / 1000).toFixed(2)}s`;
  }

  function activeElapsed(op: ActiveOperation): string {
    return `${(bench.activeElapsedMs(op) / 1000).toFixed(1)}s`;
  }

  function sourceLabel(src: string): string {
    if (src === 'mcp-client') return 'Agent';
    if (src === 'web-ui') return 'Manual';
    return 'System';
  }

  function sourceTone(src: string): string {
    if (src === 'mcp-client') return 'violet';
    if (src === 'web-ui') return 'cyan';
    return '';
  }

  function sessionClientName(sid: string | null | undefined): string {
    if (!sid) return '';
    const match = bench.mcpSessions.find((s) => s.session_id === sid);
    if (match?.client_name) return match.client_name;
    return sid.length > 8 ? sid.slice(0, 8) : sid;
  }

  function asRecord(val: unknown): Record<string, unknown> | null {
    return val && typeof val === 'object' && !Array.isArray(val) ? (val as Record<string, unknown>) : null;
  }

  function prettyJson(val: unknown): string {
    if (val === null || val === undefined) return '—';
    if (typeof val === 'string') return val;
    try {
      return JSON.stringify(val, null, 2);
    } catch {
      return String(val);
    }
  }

  function isCanLogPath(path: string): boolean {
    const clean = path.replace(/\\/g, '/');
    const name = (clean.slice(clean.lastIndexOf('/') + 1)).toLowerCase();
    return name.endsWith('.jsonl') && (name.includes('can') || name.includes('frame') || name.includes('uds'));
  }

  function shortArtifactName(path: string): string {
    return wsDir ? toWorkspaceRelative(path, wsDir) : path;
  }

  function openArtifact(path: string): void {
    if (isCanLogPath(path)) bench.openCanLog(path);
    else bench.openArtifactInHex(path);
  }

  function runHandoff(narration: ActivityNarration, entry: ActivityEntry): void {
    const args = asRecord(entry.arguments) ?? {};
    if (narration.handoffTab === 'uart') {
      const alias = typeof args.device_alias_or_port === 'string' ? args.device_alias_or_port : '';
      if (alias) bench.preferredUartAlias = alias;
      bench.activeTab = 'uart';
    } else if (narration.handoffTab === 'can') {
      const canLog = (entry.artifact_paths ?? []).find((p) => isCanLogPath(p));
      if (canLog) bench.openCanLog(canLog);
      else bench.activeTab = 'can';
    } else if (narration.handoffTab === 'analysis') {
      if (narration.handoffArtifact) bench.openInAnalysis(narration.handoffArtifact);
      else bench.activeTab = 'analysis';
    } else if (narration.handoffTab === 'artifacts') {
      if (narration.handoffArtifact) bench.openArtifactInHex(narration.handoffArtifact);
      else bench.activeTab = 'artifacts';
    } else {
      bench.activeTab = narration.handoffTab;
    }
  }

  async function copyMcpEndpoint(): Promise<void> {
    if (await copyText(mcpUrl)) {
      copiedMcpUrl = true;
      setTimeout(() => (copiedMcpUrl = false), 1500);
    }
  }

  async function copyPayload(key: string, payload: unknown): Promise<void> {
    const text = typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);
    if (await copyText(text)) {
      copiedJsonKey = key;
      setTimeout(() => {
        if (copiedJsonKey === key) copiedJsonKey = null;
      }, 1500);
    }
  }

  function entropyBarColor(avg: number): string {
    if (avg >= 7.2) return 'var(--amber)';
    if (avg <= 1.2) return 'var(--border-strong)';
    return 'var(--emerald)';
  }
</script>

<svelte:window onkeydown={onTimelineKeydown} />

<div class="copilot-live">
  <!-- Slim Stream Control Toolbar -->
  <div class="toolbar">
    <div class="tool-left">
      <div class="seg-group" role="group" aria-label="Filter by source">
        {#each [
          { id: 'all', label: `All (${stats.total})` },
          { id: 'mcp-client', label: `Agent (${stats.mcp})` },
          { id: 'web-ui', label: `Manual (${stats.ui})` },
          { id: 'system', label: 'System' },
        ] as opt}
          <button
            class="seg-item"
            class:active={sourceFilter === opt.id}
            onclick={() => (sourceFilter = opt.id as SourceFilter)}
          >
            {opt.label}
          </button>
        {/each}
      </div>

      <button
        class="filter-btn"
        class:err-active={errorsOnly}
        onclick={() => (errorsOnly = !errorsOnly)}
      >
        <span class="dot {stats.errors > 0 ? 'crimson' : 'muted'}"></span>
        Errors{stats.errors > 0 ? ` (${stats.errors})` : ''}
      </button>

      <div class="search-wrap">
        <svg class="icon search-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <circle cx="7" cy="7" r="4.5" />
          <line x1="10.5" y1="10.5" x2="14" y2="14" />
        </svg>
        <input
          class="search-input"
          type="text"
          bind:value={search}
          placeholder="Search actions, files, tools, errors…"
        />
      </div>
    </div>

    <div class="tool-right">
      {#if bench.mcpSessions.length > 0}
        <div class="connected-chips">
          {#each bench.mcpSessions.slice(0, 3) as sess (sess.session_id)}
            <button
              class="pill violet mono client-chip"
              onclick={() => {
                const token = sess.session_id.slice(0, 8);
                search = search === token ? '' : token;
              }}
              title="Connected MCP client · click to filter its calls"
            >
              {sess.client_name || sess.session_id.slice(0, 8)}
              <span class="chip-cnt">{sess.call_count}</span>
            </button>
          {/each}
        </div>
      {/if}

      <div class="seg-group" role="group" aria-label="Timeline grouping">
        <button class="seg-item" class:active={viewMode === 'grouped'} onclick={() => (viewMode = 'grouped')}>
          Grouped
        </button>
        <button class="seg-item" class:active={viewMode === 'flat'} onclick={() => (viewMode = 'flat')}>
          Flat
        </button>
      </div>

      <button class="filter-btn" class:amber={paused} onclick={togglePause}>
        {#if paused}
          <svg class="icon" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
            <polygon points="5,3.5 13,8 5,12.5" />
          </svg>
          Resume{pendingWhilePaused > 0 ? ` (+${pendingWhilePaused})` : ''}
        {:else}
          <svg class="icon" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
            <rect x="4" y="3.5" width="3" height="9" rx="0.6" />
            <rect x="9" y="3.5" width="3" height="9" rx="0.6" />
          </svg>
          Pause
        {/if}
      </button>

      {#if activeHiddenCount > 0}
        <button class="filter-btn" onclick={restoreView}>Restore ({activeHiddenCount})</button>
      {/if}
      <button class="filter-btn" disabled={filtered.length === 0} onclick={clearView}>Clear</button>
    </div>
  </div>

  <!-- Dual-Pane Split: Mission Timeline (left) + Sticky Verbose Evidence Inspector (right) -->
  <div class="split-body">
    <!-- LEFT PANE: Mission Timeline -->
    <section class="timeline-pane" aria-label="Mission timeline">
      {#if bench.mode === 'observer'}
        <div class="notice amber obs-strip">
          <div>
            <strong>Observer Mode:</strong> The panel has no hardware connection. Audit records and workspace files remain available.
          </div>
          <div class="obs-actions">
            <button class="tiny" onclick={() => (bench.activeTab = 'audit')}>Audit</button>
            <button class="tiny" onclick={() => (bench.activeTab = 'artifacts')}>Artifacts</button>
            {#if bench.canReconnectHardware}
              <button class="tiny amber" disabled={bench.reconnecting} onclick={() => void bench.reconnectBridge()}>
                {bench.reconnecting ? 'Connecting…' : 'Reconnect'}
              </button>
            {/if}
          </div>
        </div>
      {/if}

      <!-- Pinned In-Flight Active Operations -->
      {#if bench.activeOps.length > 0}
        <div class="inflight-list">
          {#each bench.activeOps as op (op.op_id)}
            {@const activeInfo = narrateOperation(op, wsDir)}
            <button
              class="active-step-row"
              class:selected={inspectedActive?.op_id === op.op_id}
              transition:slide={{ duration: 150 }}
              onclick={() => selectActive(op.op_id)}
            >
              <div class="step-main">
                <span class="dot {op.source === 'mcp-client' ? 'violet' : 'cyan'} pulse"></span>
                <div class="step-copy">
                  <div class="step-headline">{activeInfo.headline}</div>
                  <div class="step-sub">
                    <span class="pill {sourceTone(op.source)}">{sourceLabel(op.source)}</span>
                    <span class="pill {activeInfo.busTone} mono">{activeInfo.busBadge}</span>
                    <span class="mono muted-lbl">{op.tool}</span>
                  </div>
                </div>
              </div>
              <div class="step-right mono">
                <span class="active-timer">{activeElapsed(op)}</span>
              </div>
            </button>
          {/each}
        </div>
      {/if}

      <!-- Chronological or Episode-Grouped Steps -->
      {#if filtered.length === 0}
        <div class="empty-timeline">
          <h2 class="empty-heading">
            {#if allActivity.length === 0}
              Waiting for AI agent or manual activity
            {:else if activeHiddenCount > 0}
              Timeline cleared ({activeHiddenCount} hidden)
            {:else}
              No steps match your filter
            {/if}
          </h2>
          <p class="empty-copy">
            {#if allActivity.length === 0}
              Connect an MCP HTTP client (Claude, Codex, Antigravity) to <code class="mono">{mcpUrl}</code> or run any hardware or Ghidra tool from the tabs above. Every action appears here in plain English alongside full decoded output.
            {:else if activeHiddenCount > 0}
              Previous calls are still held in the session buffer.
            {:else}
              Try clearing the search query or switching source filters back to All.
            {/if}
          </p>
          <div class="empty-actions">
            {#if allActivity.length === 0}
              <button class="primary" onclick={() => void copyMcpEndpoint()}>
                {copiedMcpUrl ? 'Copied /mcp URL' : 'Copy /mcp Endpoint'}
              </button>
              <button onclick={() => (bench.activeTab = 'uart')}>Open UART</button>
              <button onclick={() => (bench.activeTab = 'analysis')}>Open Analysis &amp; Ghidra</button>
            {:else if activeHiddenCount > 0}
              <button onclick={restoreView}>Restore hidden steps</button>
            {:else}
              <button
                onclick={() => {
                  sourceFilter = 'all';
                  errorsOnly = false;
                  search = '';
                }}
              >
                Reset filters
              </button>
            {/if}
          </div>
        </div>
      {:else if viewMode === 'grouped'}
        <div class="episode-list">
          {#each episodes as ep, idx (ep.id)}
            {@const open = isEpisodeOpen(ep, idx)}
            <div class="episode-block">
              <button class="episode-head" onclick={() => toggleEpisode(ep, idx)} aria-expanded={open}>
                <svg class="icon chev-icon" class:rotated={open} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <polyline points="6,4 10,8 6,12" />
                </svg>
                <span class="dot {domainTone(ep.domain) || 'cyan'}"></span>
                <span class="ep-title">{ep.title}</span>
                <span class="ep-sub mono">{ep.subtitle}</span>

                <div class="ep-meta mono">
                  <span>{ep.entries.length} {ep.entries.length === 1 ? 'step' : 'steps'}</span>
                  {#if ep.errCount > 0}
                    <span class="c-crimson">{ep.errCount} err</span>
                  {/if}
                  {#if ep.artifactCount > 0}
                    <span class="c-cyan">{ep.artifactCount} file{ep.artifactCount === 1 ? '' : 's'}</span>
                  {/if}
                  <span>{formatDuration(ep.totalDurationMs)}</span>
                </div>
              </button>

              {#if open}
                <div class="episode-rows" transition:slide={{ duration: 140 }}>
                  {#each ep.entries as entry (entry.op_id)}
                    {@const info = narrateActivity(entry, wsDir)}
                    {@const isSelected = !inspectedActive && inspectedEntry?.op_id === entry.op_id}
                    <button
                      class="step-row"
                      data-op-id={entry.op_id}
                      class:selected={isSelected}
                      class:err-row={!entry.ok}
                      onclick={() => selectStep(entry.op_id)}
                    >
                      <div class="step-main">
                        <span class="dot {entry.ok ? 'emerald' : 'crimson'}"></span>
                        <div class="step-copy">
                          <div class="step-headline">{info.headline}</div>
                          <div class="step-sub">
                            <span class="actor-tag {sourceTone(entry.source)}">{sourceLabel(entry.source)}</span>
                            <span class="mono muted-lbl">{entry.tool}</span>
                            {#each info.metrics.slice(0, 2) as m}
                              <span class="pill {m.tone || ''} mini-pill">{m.label}</span>
                            {/each}
                            {#if (entry.artifact_paths?.length ?? 0) > 0}
                              <span class="pill cyan mini-pill">{entry.artifact_paths?.length} file{(entry.artifact_paths?.length ?? 0) > 1 ? 's' : ''}</span>
                            {/if}
                          </div>
                        </div>
                      </div>
                      <div class="step-right mono">
                        <span class="step-dur">{formatDuration(entry.duration_ms)}</span>
                        <span class="step-ts">{formatTime(entry.finished_at)}</span>
                      </div>
                    </button>
                  {/each}
                </div>
              {/if}
            </div>
          {/each}
        </div>
      {:else}
        <div class="flat-list">
          {#each filtered as entry (entry.op_id)}
            {@const info = narrateActivity(entry, wsDir)}
            {@const isSelected = !inspectedActive && inspectedEntry?.op_id === entry.op_id}
            <button
              class="step-row"
              data-op-id={entry.op_id}
              class:selected={isSelected}
              class:err-row={!entry.ok}
              onclick={() => selectStep(entry.op_id)}
            >
              <div class="step-main">
                <span class="dot {entry.ok ? 'emerald' : 'crimson'}"></span>
                <div class="step-copy">
                  <div class="step-headline">{info.headline}</div>
                  <div class="step-sub">
                    <span class="actor-tag {sourceTone(entry.source)}">{sourceLabel(entry.source)}</span>
                    <span class="mono muted-lbl">{entry.tool}</span>
                    {#each info.metrics.slice(0, 2) as m}
                      <span class="pill {m.tone || ''} mini-pill">{m.label}</span>
                    {/each}
                    {#if (entry.artifact_paths?.length ?? 0) > 0}
                      <span class="pill cyan mini-pill">{entry.artifact_paths?.length} file{(entry.artifact_paths?.length ?? 0) > 1 ? 's' : ''}</span>
                    {/if}
                  </div>
                </div>
              </div>
              <div class="step-right mono">
                <span class="step-dur">{formatDuration(entry.duration_ms)}</span>
                <span class="step-ts">{formatTime(entry.finished_at)}</span>
              </div>
            </button>
          {/each}
        </div>
      {/if}
    </section>

    <!-- RIGHT PANE: Sticky Verbose Evidence Inspector -->
    <section class="inspector-pane" aria-label="Verbose step evidence inspector">
      {#if inspectedActive && inspectedActiveNarration}
        <div class="insp-head">
          <div class="insp-status-row">
            <span class="pill cyan">
              <span class="dot cyan pulse"></span>
              Running · {activeElapsed(inspectedActive)}
            </span>
            <span class="pill {sourceTone(inspectedActive.source)}">{sourceLabel(inspectedActive.source)}</span>
            {#if inspectedActive.session_id}
              <span class="mono muted-lbl">{sessionClientName(inspectedActive.session_id)}</span>
            {/if}
            <span class="mono muted-lbl">{inspectedActive.tool}</span>
            {#if inspectedActiveNarration.handoffTab !== 'live'}
              <button
                class="tiny primary ml-auto"
                onclick={() => (bench.activeTab = inspectedActiveNarration.handoffTab)}
              >
                Open {inspectedActiveNarration.handoffTab.toUpperCase()} →
              </button>
            {/if}
          </div>
          <h2 class="insp-title">{inspectedActiveNarration.headline}</h2>
        </div>

        <div class="insp-body">
          <div class="notice cyan">
            Operation in flight on <strong>{inspectedActiveNarration.targetLabel}</strong>. Live decoded output will populate automatically when the call completes.
          </div>
          <div class="raw-block">
            <div class="raw-head">
              <span>Live Input Arguments</span>
              {#if inspectedActive.arguments_truncated}
                <span class="pill amber">truncated to 16 KiB</span>
              {/if}
            </div>
            <pre class="code-box verbose-code">{inspectedActiveArgsJson}</pre>
          </div>
        </div>
      {:else if inspectedEntry && inspectedNarration}
        <div class="insp-head">
          <div class="insp-status-row">
            <span class="pill {inspectedEntry.ok ? 'emerald' : 'crimson'}">
              {inspectedEntry.ok ? 'Completed' : 'Failed'} · {formatDuration(inspectedEntry.duration_ms)}
            </span>
            <span class="pill {sourceTone(inspectedEntry.source)}">{sourceLabel(inspectedEntry.source)}</span>
            {#if inspectedEntry.session_id}
              <span class="mono muted-lbl">{sessionClientName(inspectedEntry.session_id)}</span>
            {/if}
            <span class="mono muted-lbl">{formatTime(inspectedEntry.finished_at)}</span>

            <div class="insp-head-right">
              {#if !bench.followLive}
                <button class="tiny primary" onclick={() => bench.resumeFollowLive()}>
                  Follow Live
                </button>
              {:else}
                <span class="follow-badge">
                  <span class="dot emerald"></span>
                  Following Live
                </span>
              {/if}
              <button
                class="tiny"
                onclick={() =>
                  void copyPayload(inspectedEntry.op_id, {
                    op_id: inspectedEntry.op_id,
                    tool: inspectedEntry.tool,
                    source: inspectedEntry.source,
                    session_id: inspectedEntry.session_id ?? null,
                    started_at: inspectedEntry.started_at,
                    finished_at: inspectedEntry.finished_at,
                    duration_ms: inspectedEntry.duration_ms,
                    ok: inspectedEntry.ok,
                    error_code: inspectedEntry.error_code,
                    error_message: inspectedEntry.error_message ?? null,
                    audit_id: inspectedEntry.audit_id,
                    arguments: inspectedEntry.arguments ?? null,
                    result: inspectedEntry.result ?? null,
                  })}
              >
                {copiedJsonKey === inspectedEntry.op_id ? 'Copied' : 'Copy JSON'}
              </button>
            </div>
          </div>

          <h2 class="insp-title">{inspectedNarration.headline}</h2>
          <div class="insp-meta-line">
            <code class="mono tool-code">{inspectedEntry.tool}</code>
            {#if inspectedNarration.detail}
              <span class="muted-lbl">{inspectedNarration.detail}</span>
            {/if}
            {#each inspectedNarration.metrics as m}
              <span class="pill {m.tone || ''} mini-pill">{m.label}</span>
            {/each}
          </div>

          <!-- Co-Pilot Handoff & Artifact Jump Bar -->
          <div class="handoff-bar">
            {#if inspectedNarration.handoffTab !== 'live'}
              <button class="tiny primary" onclick={() => runHandoff(inspectedNarration, inspectedEntry)}>
                {inspectedNarration.handoffLabel} →
              </button>
            {/if}
            {#each inspectedEntry.artifact_paths ?? [] as p (p)}
              <button class="tiny mono" onclick={() => openArtifact(p)}>
                {isCanLogPath(p) ? 'CAN:' : 'Hex:'} {shortArtifactName(p)}
              </button>
              {#if !isCanLogPath(p) && bench.analysisConnected}
                <button class="tiny" onclick={() => bench.openInAnalysis(p)}>Analyze</button>
              {/if}
            {/each}
            {#if inspectedEntry.audit_id}
              <button class="tiny amber mono" onclick={() => bench.jumpToAudit(inspectedEntry.audit_id)}>
                Audit {inspectedEntry.audit_id.slice(0, 8)}…
              </button>
            {/if}
          </div>

          <!-- Decoded vs Raw MCP JSON Switcher -->
          <div class="insp-tabs" role="tablist" aria-label="Evidence view">
            <button
              class="insp-tab-btn"
              role="tab"
              aria-selected={inspectorTab === 'decoded'}
              class:active={inspectorTab === 'decoded'}
              onclick={() => (inspectorTab = 'decoded')}
            >
              Decoded Output
            </button>
            <button
              class="insp-tab-btn"
              role="tab"
              aria-selected={inspectorTab === 'raw'}
              class:active={inspectorTab === 'raw'}
              onclick={() => (inspectorTab = 'raw')}
            >
              Raw MCP JSON
              {#if inspectedEntry.arguments_truncated || inspectedEntry.result_truncated}
                <span class="pill amber mini-pill">16 KiB cap</span>
              {/if}
            </button>
          </div>
        </div>

        <div class="insp-body">
          {#if inspectorTab === 'decoded'}
            {#if !inspectedEntry.ok}
              <div class="notice crimson err-detail-box">
                <div class="err-head-line">
                  <strong>{inspectedNarration.errorHeadline || 'Operation Failed'}</strong>
                  {#if inspectedEntry.error_code}
                    <code class="mono">{inspectedEntry.error_code}</code>
                  {/if}
                </div>
                <div class="err-raw-msg mono">{inspectedEntry.error_message || 'Tool invocation failed'}</div>
                {#if inspectedNarration.errorGuidance}
                  <div class="err-guidance">{inspectedNarration.errorGuidance}</div>
                {/if}
              </div>
              <div class="raw-block">
                <div class="raw-head"><span>Arguments Sent</span></div>
                <pre class="code-box verbose-code">{inspectedArgsJson}</pre>
              </div>
            {:else if inspectedResObj}
              {#if inspectedEntry.tool === 'capture_serial' && typeof inspectedResObj.preview === 'string'}
                <div class="decoded-meta mono">
                  <span>{String(inspectedResObj.port ?? '')} @ {String(inspectedResObj.baudrate ?? '')} baud</span>
                  <span>{formatBytes(Number(inspectedResObj.bytes_captured ?? 0))}</span>
                  {#if typeof inspectedResObj.sha256 === 'string'}
                    <span>sha256 {shortSha(inspectedResObj.sha256)}</span>
                  {/if}
                </div>
                <pre class="code-box verbose-code">{inspectedResObj.preview || '(no printable bytes captured)'}</pre>

              {:else if inspectedEntry.tool === 'write_serial'}
                <div class="decoded-meta mono">
                  <span>TX {formatBytes(Number(inspectedResObj.bytes_written ?? 0))}</span>
                  <span>RX {formatBytes(Number(inspectedResObj.read_back_bytes ?? 0))}</span>
                  {#if typeof inspectedResObj.payload_sha256 === 'string'}
                    <span>tx sha {shortSha(inspectedResObj.payload_sha256)}</span>
                  {/if}
                </div>
                {#if typeof inspectedResObj.read_back_notice === 'string' && inspectedResObj.read_back_notice}
                  <div class="notice">{inspectedResObj.read_back_notice}</div>
                {/if}
                {#if typeof inspectedResObj.read_back_preview === 'string' && inspectedResObj.read_back_preview}
                  <pre class="code-box verbose-code">{inspectedResObj.read_back_preview}</pre>
                {:else}
                  <div class="notice">Transmit drained at host with no read-back window or zero received bytes.</div>
                {/if}

              {:else if inspectedEntry.tool === 'estimate_uart_baud'}
                {@const cands = Array.isArray(inspectedResObj.candidates) ? inspectedResObj.candidates : []}
                <div class="decoded-meta mono">
                  <span>Best estimate: <strong>{inspectedResObj.best_baud ?? 'undetermined'}</strong></span>
                </div>
                <div class="mini-table mono">
                  {#each cands as c, i (i)}
                    {@const cand = asRecord(c)}
                    {#if cand}
                      {@const pct = Math.round(Number(cand.printable_ratio ?? 0) * 100)}
                      <div class="mini-row">
                        <span class={cand.baud === inspectedResObj.best_baud ? 'c-emerald' : ''}>{String(cand.baud ?? '')} baud</span>
                        <span>{pct}% printable</span>
                        <span class="muted-lbl">{String(cand.bytes_seen ?? 0)} B</span>
                        <span class="row-grow muted-lbl">{String(cand.sample_preview ?? '').slice(0, 60)}</span>
                      </div>
                    {/if}
                  {/each}
                </div>

              {:else if inspectedEntry.tool === 'modbus_rtu_poll'}
                {@const vals = Array.isArray(inspectedResObj.values) ? inspectedResObj.values : []}
                <div class="decoded-meta mono">
                  <span>Slave {String(inspectedResObj.slave_id ?? '')}</span>
                  <span>FC 0x{Number(inspectedResObj.function_code ?? 0).toString(16).padStart(2, '0').toUpperCase()}</span>
                  <span>@{String(inspectedResObj.start_address ?? 0)} × {String(inspectedResObj.quantity ?? 0)}</span>
                  <span class="pill {inspectedResObj.crc_valid ? 'emerald' : 'crimson'}">CRC {inspectedResObj.crc_valid ? 'VALID' : 'INVALID'}</span>
                </div>
                {#if inspectedResObj.exception_code !== null && inspectedResObj.exception_code !== undefined}
                  <div class="notice crimson mono">
                    Modbus Exception 0x{Number(inspectedResObj.exception_code).toString(16).padStart(2, '0').toUpperCase()} ({String(inspectedResObj.exception_name ?? 'unknown')})
                  </div>
                {/if}
                {#if vals.length > 0}
                  <div class="mini-table mono">
                    {#each vals.slice(0, 64) as v, i (i)}
                      <div class="mini-row">
                        <span class="c-cyan">@{Number(inspectedResObj.start_address ?? 0) + i}</span>
                        {#if typeof v === 'boolean'}
                          <span class="pill {v ? 'emerald' : ''} mini-pill">{v ? 'ON (1)' : 'OFF (0)'}</span>
                        {:else}
                          {@const n = Number(v)}
                          <span>dec {String(v)}</span>
                          {#if Number.isInteger(n)}
                            <span>0x{n.toString(16).padStart(4, '0').toUpperCase()}</span>
                          {/if}
                        {/if}
                      </div>
                    {/each}
                  </div>
                {/if}

              {:else if inspectedEntry.tool === 'send_can_frames'}
                <div class="decoded-meta mono">
                  <span>{String(inspectedResObj.bitrate ?? '')} bps</span>
                  <span>{String(inspectedResObj.frames_submitted ?? 0)} frame(s) submitted</span>
                  <span class="pill {inspectedResObj.adapter_restored_silent ? 'emerald' : 'crimson'}">
                    silent {inspectedResObj.adapter_restored_silent ? 'restored' : 'failed'}
                  </span>
                </div>

              {:else if inspectedEntry.tool === 'dump_spi_flash_verified' || inspectedEntry.tool === 'write_spi_flash_verified' || inspectedEntry.tool === 'erase_spi_flash_chip'}
                <div class="decoded-meta mono">
                  {#if inspectedResObj.verified !== undefined}
                    <span class="pill {inspectedResObj.verified ? 'emerald' : 'crimson'}">{inspectedResObj.verified ? 'SHA VERIFIED' : 'VERIFY FAILED'}</span>
                  {/if}
                  {#if inspectedResObj.blank_verified !== undefined}
                    <span class="pill {inspectedResObj.blank_verified ? 'emerald' : 'crimson'}">{inspectedResObj.blank_verified ? 'BLANK 0xFF VERIFIED' : 'BLANK CHECK FAILED'}</span>
                  {/if}
                  {#if typeof inspectedResObj.size_bytes === 'number'}
                    <span>{formatBytes(inspectedResObj.size_bytes)}</span>
                  {/if}
                  {#if typeof inspectedResObj.elapsed_sec === 'number'}
                    <span>{inspectedResObj.elapsed_sec.toFixed(1)}s</span>
                  {/if}
                  {#if typeof inspectedResObj.sha256 === 'string'}
                    <span>sha {shortSha(inspectedResObj.sha256)}</span>
                  {/if}
                  {#if typeof inspectedResObj.readback_sha256 === 'string'}
                    <span>readback {shortSha(inspectedResObj.readback_sha256)}</span>
                  {/if}
                </div>

              {:else if inspectedEntry.tool === 'list_hardware'}
                {@const devs = Array.isArray(inspectedResObj.devices) ? inspectedResObj.devices : []}
                <div class="decoded-meta mono">
                  <span>{devs.length} endpoint(s)</span>
                  <span class="pill {inspectedResObj.effective_writes_enabled ? 'amber' : 'emerald'}">
                    {inspectedResObj.effective_writes_enabled ? 'writes armed' : 'read-only'}
                  </span>
                </div>
                <div class="mini-table mono">
                  {#each devs as d, i (i)}
                    {@const dev = asRecord(d)}
                    {#if dev}
                      <div class="mini-row">
                        <span class="c-cyan">{String(dev.alias ?? '')}</span>
                        <span class="pill mini-pill">{String(dev.device_class ?? '')}</span>
                        <span>{String(dev.status ?? '')}</span>
                        <span class="muted-lbl row-grow">{String(dev.serial_port ?? dev.usb_location ?? '')}</span>
                      </div>
                    {/if}
                  {/each}
                </div>

              {:else if inspectedEntry.tool === 'resource:bench://config'}
                <pre class="code-box verbose-code">{inspectedResultJson}</pre>

              {:else if inspectedEntry.tool === 'listen_can'}
                {@const frames = Array.isArray(inspectedResObj.decoded_preview) ? inspectedResObj.decoded_preview.slice(0, 40) : []}
                <div class="decoded-meta mono">
                  <span>{String(inspectedResObj.bitrate ?? '')} bps</span>
                  <span>{String(inspectedResObj.total_frames ?? 0)} frames</span>
                  <span>{Array.isArray(inspectedResObj.unique_arbitration_ids) ? inspectedResObj.unique_arbitration_ids.length : 0} IDs</span>
                  <span>{String(inspectedResObj.device_mode ?? 'silent')}</span>
                </div>
                {#if frames.length > 0}
                  <div class="mini-table mono">
                    {#each frames as fr, i (i)}
                      {@const f = asRecord(fr)}
                      {#if f}
                        <div class="mini-row">
                          <span class="c-cyan">{String(f.arbitration_id ?? '')}</span>
                          <span class="muted-lbl">[{String(f.dlc ?? 0)}]</span>
                          <span>{String(f.data_hex ?? '')}</span>
                          {#if f.decoded}
                            <span class="c-emerald row-grow">{JSON.stringify(f.decoded)}</span>
                          {/if}
                        </div>
                      {/if}
                    {/each}
                  </div>
                {/if}

              {:else if inspectedEntry.tool === 'uds_request'}
                <div class="decoded-meta mono">
                  <span class="c-cyan">{String(inspectedResObj.tx_id ?? '')} → {String(inspectedResObj.rx_id ?? '')}</span>
                  <span>SID {String(inspectedResObj.service_id ?? '')}</span>
                  <span>{String(inspectedResObj.frames_tx ?? 0)} TX / {String(inspectedResObj.frames_rx ?? 0)} RX</span>
                  <span class="pill {inspectedResObj.adapter_restored_silent ? 'emerald' : 'crimson'}">
                    silent {inspectedResObj.adapter_restored_silent ? 'restored' : 'failed'}
                  </span>
                </div>
                {#if typeof inspectedResObj.payload_hex === 'string' && inspectedResObj.payload_hex}
                  <pre class="code-box verbose-code">{inspectedResObj.payload_hex}</pre>
                {/if}

              {:else if inspectedEntry.tool === 'probe_spi_flash'}
                {@const chips = Array.isArray(inspectedResObj.detected_chips) ? inspectedResObj.detected_chips : []}
                <div class="decoded-meta mono">
                  <span>SPI {String(inspectedResObj.spispeed ?? '')}</span>
                  <span>{chips.length} candidate(s)</span>
                </div>
                {#if chips.length > 0}
                  <div class="mini-table mono">
                    {#each chips as c, i (i)}
                      {@const chip = asRecord(c)}
                      {#if chip}
                        <div class="mini-row">
                          <span class="c-emerald">{String(chip.vendor ?? '')} {String(chip.model ?? '')}</span>
                          {#if chip.size_kb}<span class="muted-lbl">{String(chip.size_kb)} KiB</span>{/if}
                        </div>
                      {/if}
                    {/each}
                  </div>
                {/if}
                {#if typeof inspectedResObj.raw_stdout_tail === 'string' && inspectedResObj.raw_stdout_tail}
                  <pre class="code-box verbose-code">{inspectedResObj.raw_stdout_tail}</pre>
                {/if}

              {:else if inspectedEntry.tool === 'jtag_probe_and_dump' || inspectedEntry.tool === 'jtag_write_image' || inspectedEntry.tool === 'control_jtag_target'}
                <div class="decoded-meta mono">
                  {#if Array.isArray(inspectedResObj.tap_ids)}
                    <span>TAPs: {inspectedResObj.tap_ids.length > 0 ? inspectedResObj.tap_ids.join(', ') : 'none'}</span>
                  {/if}
                  {#if inspectedResObj.target_state_before}
                    <span>before: {String(inspectedResObj.target_state_before)}</span>
                  {/if}
                </div>
                {#if typeof inspectedResObj.openocd_log_tail === 'string' && inspectedResObj.openocd_log_tail}
                  <pre class="code-box verbose-code">{inspectedResObj.openocd_log_tail}</pre>
                {/if}

              {:else if inspectedEntry.tool === 'list_workspace_files' && Array.isArray(inspectedResObj.files)}
                <div class="mini-table mono">
                  {#each inspectedResObj.files.slice(0, 60) as f, i (i)}
                    {@const fi = asRecord(f)}
                    {@const relPath = fi ? String(fi.rel_path ?? fi.path ?? '') : ''}
                    {#if relPath}
                      <div class="mini-row">
                        <button class="link-btn mono" onclick={() => openArtifact(relPath)}>
                          {relPath}
                        </button>
                        <span class="muted-lbl">{formatBytes(Number(fi?.size_bytes ?? 0))}</span>
                      </div>
                    {/if}
                  {/each}
                </div>

              {:else if inspectedEntry.tool === 'read_workspace_text' && typeof inspectedResObj.text === 'string'}
                <div class="decoded-meta mono">
                  <span>{String(inspectedResObj.path ?? '')}</span>
                  <span>offset {String(inspectedResObj.offset ?? 0)}</span>
                  {#if inspectedResObj.has_more === true}
                    <span class="pill cyan">next offset {String(inspectedResObj.next_offset ?? '')}</span>
                  {/if}
                </div>
                <pre class="code-box verbose-code">{inspectedResObj.text}</pre>

              {:else if inspectedEntry.tool === 'inspect_binary_headers'}
                {@const sigs = Array.isArray(inspectedResObj.signatures) ? inspectedResObj.signatures : []}
                {@const elf = asRecord(inspectedResObj.elf)}
                <div class="decoded-meta mono">
                  <span>{formatBytes(Number(inspectedResObj.size_bytes ?? 0))}</span>
                  <span>H={String(inspectedResObj.overall_entropy ?? '')}</span>
                  {#if elf}
                    <span class="pill violet">ELF{String(elf.bits ?? '')} {String(elf.machine ?? '')} ({String(elf.endianness ?? '')})</span>
                  {/if}
                </div>
                {#if sigs.length > 0}
                  <div class="mini-table mono">
                    {#each sigs.slice(0, 40) as s, i (i)}
                      {@const sig = asRecord(s)}
                      {#if sig}
                        <div class="mini-row">
                          <span class="c-cyan">{String(sig.offset_hex ?? '')}</span>
                          <span class="pill mini-pill">{String(sig.kind ?? '')}</span>
                          <span class="row-grow">{String(sig.description ?? '')}</span>
                        </div>
                      {/if}
                    {/each}
                  </div>
                {/if}

              {:else if inspectedEntry.tool === 'scan_entropy'}
                {@const regions = Array.isArray(inspectedResObj.regions) ? inspectedResObj.regions : []}
                <div class="decoded-meta mono">
                  <span>Overall Shannon entropy: <strong>{String(inspectedResObj.overall_entropy ?? '')} / 8.0</strong></span>
                  <span>{regions.length} region(s)</span>
                </div>
                {#if regions.length > 0}
                  <div class="entropy-strip" aria-label="Entropy profile across regions">
                    {#each regions.slice(0, 48) as r, i (i)}
                      {@const reg = asRecord(r)}
                      {#if reg}
                        {@const h = Number(reg.avg_entropy ?? 0)}
                        <div
                          class="entropy-seg"
                          style={`background: ${entropyBarColor(h)}; opacity: ${Math.max(0.25, h / 8)}`}
                          title={`${String(reg.start_hex ?? '')}..${String(reg.end_hex ?? '')} · H=${h}`}
                        ></div>
                      {/if}
                    {/each}
                  </div>
                  <div class="mini-table mono">
                    {#each regions.slice(0, 32) as r, i (i)}
                      {@const reg = asRecord(r)}
                      {#if reg}
                        <div class="mini-row">
                          <span class="c-cyan">{String(reg.start_hex ?? '')}..{String(reg.end_hex ?? '')}</span>
                          <span>H={String(reg.avg_entropy ?? '')}</span>
                          <span class="muted-lbl row-grow">{String(reg.classification ?? '')}</span>
                        </div>
                      {/if}
                    {/each}
                  </div>
                {/if}

              {:else if inspectedEntry.tool === 'extract_binary_strings'}
                {@const strs = Array.isArray(inspectedResObj.strings) ? inspectedResObj.strings : []}
                <div class="decoded-meta mono">
                  <span>{String(inspectedResObj.returned ?? strs.length)} string(s)</span>
                  <span>{String(inspectedResObj.encoding ?? '')}</span>
                </div>
                <div class="mini-table mono">
                  {#each strs.slice(0, 60) as s, i (i)}
                    {@const st = asRecord(s)}
                    {#if st}
                      <div class="mini-row">
                        <span class="c-cyan">{String(st.offset_hex ?? '')}</span>
                        <span class="muted-lbl">{String(st.encoding ?? '')}</span>
                        <span class="row-grow">{String(st.text ?? '')}</span>
                      </div>
                    {/if}
                  {/each}
                </div>

              {:else if inspectedEntry.tool === 'read_binary_slice' && typeof inspectedResObj.hex_dump === 'string'}
                <div class="decoded-meta mono">
                  <span>@{String(inspectedResObj.offset_hex ?? '0x0')} ({String(inspectedResObj.length ?? 0)} B)</span>
                  {#if typeof inspectedResObj.slice_sha256 === 'string'}
                    <span>sha256 {shortSha(inspectedResObj.slice_sha256)}</span>
                  {/if}
                </div>
                <pre class="code-box verbose-code">{inspectedResObj.hex_dump}</pre>

              {:else if inspectedEntry.tool === 'unpack_firmware_signatures'}
                {@const files = Array.isArray(inspectedResObj.files) ? inspectedResObj.files : []}
                <div class="decoded-meta mono">
                  <span>{String(inspectedResObj.file_count ?? files.length)} extracted file(s)</span>
                  {#if inspectedResObj.extracted_dir}
                    <span class="muted-lbl">{String(inspectedResObj.extracted_dir)}</span>
                  {/if}
                </div>
                <div class="mini-table mono">
                  {#each files.slice(0, 40) as f, i (i)}
                    {@const fi = asRecord(f)}
                    {#if fi}
                      {@const relPath = String(fi.rel_path ?? '')}
                      <div class="mini-row">
                        {#if relPath}
                          <button class="link-btn mono" onclick={() => openArtifact(relPath)}>{relPath}</button>
                        {/if}
                        <span>{formatBytes(Number(fi.size_bytes ?? 0))}</span>
                        <span>H={String(fi.entropy ?? '')}</span>
                        <span class="muted-lbl row-grow">{String(fi.magic ?? '')}</span>
                      </div>
                    {/if}
                  {/each}
                </div>

              {:else if inspectedEntry.tool === 're_list_languages'}
                {@const langs = Array.isArray(inspectedResObj.languages) ? inspectedResObj.languages : []}
                <div class="decoded-meta mono">
                  <span>{String(inspectedResObj.total_matched ?? langs.length)} matched</span>
                  {#if inspectedResObj.query}<span>query "{String(inspectedResObj.query)}"</span>{/if}
                </div>
                <div class="mini-table mono">
                  {#each langs.slice(0, 40) as l, i (i)}
                    {@const lang = asRecord(l)}
                    {#if lang}
                      <div class="mini-row">
                        <span class="c-violet">{String(lang.language_id ?? '')}</span>
                        <span>{String(lang.bits ?? '')}-bit {String(lang.endianness ?? '')}</span>
                        <span class="muted-lbl row-grow">{String(lang.description ?? '')}</span>
                      </div>
                    {/if}
                  {/each}
                </div>

              {:else if inspectedEntry.tool === 're_open_binary'}
                {@const blocks = Array.isArray(inspectedResObj.memory_blocks) ? inspectedResObj.memory_blocks : []}
                <div class="decoded-meta mono">
                  <span>{String(inspectedResObj.language_id ?? '')}</span>
                  <span>base {String(inspectedResObj.image_base ?? '')}</span>
                  <span>{String(inspectedResObj.function_count ?? 0)} functions</span>
                  <span>id {String(inspectedResObj.program_id ?? '').slice(0, 12)}</span>
                </div>
                {#if inspectedResObj.analysis_timed_out === true}
                  <div class="notice amber">
                    Auto-analysis hit its time budget and saved partial functions, strings, and xrefs to disk cache.
                  </div>
                {/if}
                {#if blocks.length > 0}
                  <div class="mini-table mono">
                    {#each blocks.slice(0, 24) as b, i (i)}
                      {@const blk = asRecord(b)}
                      {#if blk}
                        <div class="mini-row">
                          <span class="c-violet">{String(blk.name ?? '')}</span>
                          <span class="c-cyan">{String(blk.start ?? '')}</span>
                          <span>{formatBytes(Number(blk.size ?? 0))}</span>
                          <span class="muted-lbl">{String(blk.permissions ?? '')}</span>
                        </div>
                      {/if}
                    {/each}
                  </div>
                {/if}

              {:else if inspectedEntry.tool === 're_list_functions'}
                {@const fns = Array.isArray(inspectedResObj.functions) ? inspectedResObj.functions : []}
                <div class="decoded-meta mono">
                  <span>{String(inspectedResObj.total_matched ?? fns.length)} matched</span>
                  <span>sort: {String(inspectedResObj.sort_by ?? 'address')}</span>
                </div>
                <div class="mini-table mono">
                  {#each fns.slice(0, 50) as fn, i (i)}
                    {@const f = asRecord(fn)}
                    {#if f}
                      <div class="mini-row">
                        <span class="c-cyan">{String(f.address ?? '')}</span>
                        <span class="c-violet row-grow">{String(f.qualified_name ?? f.name ?? '')}</span>
                        <span>{String(f.size ?? 0)} B</span>
                        {#if typeof f.incoming_xref_count === 'number'}
                          <span class="muted-lbl">{f.incoming_xref_count} xrefs</span>
                        {/if}
                      </div>
                    {/if}
                  {/each}
                </div>

              {:else if inspectedEntry.tool === 're_get_xrefs'}
                {@const toList = Array.isArray(inspectedResObj.refs_to) ? inspectedResObj.refs_to : []}
                {@const fromList = Array.isArray(inspectedResObj.refs_from) ? inspectedResObj.refs_from : []}
                <div class="decoded-meta mono">
                  <span class="c-violet">{String(inspectedResObj.resolved_function ?? inspectedResObj.target ?? '')}</span>
                  <span class="c-cyan">{String(inspectedResObj.resolved_address ?? '')}</span>
                  <span>{toList.length}{inspectedResObj.refs_to_truncated ? '+' : ''} incoming · {fromList.length}{inspectedResObj.refs_from_truncated ? '+' : ''} outgoing</span>
                </div>
                {#if toList.length > 0}
                  <div class="sub-section-title">Incoming References</div>
                  <div class="mini-table mono">
                    {#each toList.slice(0, 30) as r, i (i)}
                      {@const ref = asRecord(r)}
                      {#if ref}
                        <div class="mini-row">
                          <span class="c-cyan">{String(ref.from_address ?? ref.address ?? '')}</span>
                          <span class="c-violet row-grow">{String(ref.from_function ?? ref.function ?? '')}</span>
                          <span class="muted-lbl">{String(ref.ref_type ?? ref.type ?? '')}</span>
                        </div>
                      {/if}
                    {/each}
                  </div>
                {/if}
                {#if fromList.length > 0}
                  <div class="sub-section-title">Outgoing References</div>
                  <div class="mini-table mono">
                    {#each fromList.slice(0, 30) as r, i (i)}
                      {@const ref = asRecord(r)}
                      {#if ref}
                        <div class="mini-row">
                          <span class="c-cyan">{String(ref.to_address ?? ref.address ?? '')}</span>
                          <span class="c-violet row-grow">{String(ref.to_function ?? ref.function ?? '')}</span>
                          <span class="muted-lbl">{String(ref.ref_type ?? ref.type ?? '')}</span>
                        </div>
                      {/if}
                    {/each}
                  </div>
                {/if}

              {:else if inspectedEntry.tool === 're_decompile_function'}
                <div class="decoded-meta mono">
                  <span class="c-cyan">{String(inspectedResObj.address ?? '')}</span>
                  <strong>{String(inspectedResObj.name ?? '')}</strong>
                  {#if inspectedResObj.signature}
                    <span class="muted-lbl">{String(inspectedResObj.signature)}</span>
                  {/if}
                </div>
                {#if typeof inspectedResObj.c_code === 'string' && inspectedResObj.c_code}
                  <pre class="code-box verbose-code">{inspectedResObj.c_code}</pre>
                {/if}

              {:else if inspectedEntry.tool === 're_disassemble_function'}
                {@const insns = Array.isArray(inspectedResObj.instructions) ? inspectedResObj.instructions : []}
                <div class="decoded-meta mono">
                  <span class="c-cyan">{String(inspectedResObj.address ?? '')}</span>
                  <strong>{String(inspectedResObj.name ?? '')}</strong>
                  <span>{String(inspectedResObj.instruction_count ?? insns.length)} instructions</span>
                </div>
                {#if inspectedDisasmText}
                  <pre class="code-box verbose-code">{inspectedDisasmText}</pre>
                {/if}

              {:else if inspectedEntry.tool === 're_get_strings_xrefs'}
                {@const srefs = Array.isArray(inspectedResObj.strings) ? inspectedResObj.strings : []}
                <div class="mini-table mono">
                  {#each srefs.slice(0, 30) as sr, i (i)}
                    {@const s = asRecord(sr)}
                    {#if s}
                      {@const xrs = Array.isArray(s.xrefs) ? s.xrefs : []}
                      <div class="mini-row">
                        <span class="c-cyan">{String(s.address ?? '')}</span>
                        <span class="row-grow">"{String(s.text ?? '')}{s.text_truncated ? '…' : ''}"</span>
                        <span class="c-violet">{xrs.map((x) => String(asRecord(x)?.function ?? '')).filter(Boolean).slice(0, 3).join(', ')}</span>
                      </div>
                    {/if}
                  {/each}
                </div>

              {:else if inspectedEntry.tool === 're_annotate_function'}
                <div class="decoded-meta mono">
                  <span class="c-cyan">{String(inspectedResObj.address ?? '')}</span>
                  <span>{String(inspectedResObj.old_name ?? '')} → <strong class="c-violet">{String(inspectedResObj.name ?? '')}</strong></span>
                  <span class="pill emerald">saved</span>
                </div>
                {#if typeof inspectedResObj.comment === 'string' && inspectedResObj.comment}
                  <pre class="code-box verbose-code">{inspectedResObj.comment}</pre>
                {/if}

              {:else if inspectedEntry.tool === 're_define_function'}
                <div class="decoded-meta mono">
                  <span class="c-cyan">{String(inspectedResObj.address ?? '')}</span>
                  <strong class="c-violet">{String(inspectedResObj.qualified_name ?? inspectedResObj.name ?? '')}</strong>
                  <span>{String(inspectedResObj.size ?? 0)} B · {String(inspectedResObj.instruction_count ?? 0)} insns</span>
                  <span class="pill emerald">{inspectedResObj.created ? 'created' : 'updated'}</span>
                </div>
                {#if inspectedResObj.signature}
                  <pre class="code-box verbose-code">{String(inspectedResObj.signature)}</pre>
                {/if}

              {:else if inspectedEntry.tool === 're_read_memory'}
                {@const lines = Array.isArray(inspectedResObj.hex_dump) ? inspectedResObj.hex_dump : []}
                <div class="decoded-meta mono">
                  <span class="c-cyan">{String(inspectedResObj.address ?? '')}</span>
                  <span class="c-violet">{String(inspectedResObj.block_name ?? '')} [{String(inspectedResObj.permissions ?? '')}]</span>
                  <span>{String(inspectedResObj.length ?? 0)} B</span>
                </div>
                {#if lines.length > 0}
                  <pre class="code-box verbose-code">{lines.join('\n')}</pre>
                {/if}

              {:else if inspectedEntry.tool === 're_search_bytes'}
                {@const hits = Array.isArray(inspectedResObj.matches) ? inspectedResObj.matches : []}
                <div class="decoded-meta mono">
                  <span>pattern <code>{String(inspectedResObj.pattern ?? '')}</code></span>
                  <span>{hits.length}{inspectedResObj.truncated ? '+' : ''} match(es)</span>
                  {#if inspectedResObj.timed_out === true}<span class="pill amber">timed out</span>{/if}
                </div>
                <div class="mini-table mono">
                  {#each hits.slice(0, 50) as h, i (i)}
                    {@const hit = asRecord(h)}
                    {#if hit}
                      <div class="mini-row">
                        <span class="c-cyan">{String(hit.address ?? '')}</span>
                        <span class="muted-lbl">{String(hit.block_name ?? '')}</span>
                        <span class="c-violet row-grow">{String(hit.function ?? '—')}</span>
                      </div>
                    {/if}
                  {/each}
                </div>

              {:else if inspectedEntry.tool === 're_analyze_range'}
                <div class="decoded-meta mono">
                  <span class="c-cyan">{String(inspectedResObj.start_address ?? '')}..{String(inspectedResObj.end_address ?? '')}</span>
                  <span>{formatBytes(Number(inspectedResObj.range_bytes ?? 0))}</span>
                  <span class="pill violet">+{String(inspectedResObj.functions_added ?? 0)} new ({String(inspectedResObj.functions_in_range ?? 0)} in range)</span>
                  {#if inspectedResObj.timed_out === true}<span class="pill amber">timed out</span>{/if}
                </div>

              {:else if inspectedEntry.tool === 'run_analysis_python'}
                {@const outs = Array.isArray(inspectedResObj.saved_outputs) ? inspectedResObj.saved_outputs : []}
                <div class="decoded-meta mono">
                  <span class="pill {inspectedResObj.ok ? 'emerald' : 'crimson'}">exit {String(inspectedResObj.exit_code ?? '')}</span>
                  {#if typeof inspectedResObj.elapsed_sec === 'number'}
                    <span>{inspectedResObj.elapsed_sec.toFixed(2)}s</span>
                  {/if}
                  {#if outs.length > 0}
                    <span>{outs.length} saved output(s)</span>
                  {/if}
                </div>
                {#if outs.length > 0}
                  <div class="mini-table mono">
                    {#each outs.slice(0, 20) as o, i (i)}
                      {@const out = asRecord(o)}
                      {@const relPath = out ? String(out.rel_path ?? '') : ''}
                      {#if relPath}
                        <div class="mini-row">
                          <button class="link-btn mono" onclick={() => openArtifact(relPath)}>{relPath}</button>
                          <span class="muted-lbl">{formatBytes(Number(out?.size_bytes ?? 0))}</span>
                        </div>
                      {/if}
                    {/each}
                  </div>
                {/if}
                {#if typeof inspectedResObj.stdout === 'string' && inspectedResObj.stdout}
                  <div class="sub-section-title">Standard Output</div>
                  <pre class="code-box verbose-code">{inspectedResObj.stdout}</pre>
                {/if}
                {#if typeof inspectedResObj.stderr === 'string' && inspectedResObj.stderr}
                  <div class="sub-section-title">Standard Error</div>
                  <pre class="code-box verbose-code">{inspectedResObj.stderr}</pre>
                {/if}

              {:else}
                <pre class="code-box verbose-code">{inspectedResultJson}</pre>
              {/if}
            {:else}
              <pre class="code-box verbose-code">{inspectedResultJson}</pre>
            {/if}
          {:else}
            <!-- Full Raw MCP Wire JSON (Arguments + Result) -->
            <div class="raw-block">
              <div class="raw-head">
                <span>Arguments</span>
                <div class="raw-head-right">
                  {#if inspectedEntry.arguments_truncated}
                    <span class="pill amber mini-pill">truncated to 16 KiB</span>
                  {/if}
                  <button class="tiny" onclick={() => void copyPayload(`${inspectedEntry.op_id}:args`, inspectedEntry.arguments ?? {})}>
                    {copiedJsonKey === `${inspectedEntry.op_id}:args` ? 'Copied' : 'Copy'}
                  </button>
                </div>
              </div>
              <pre class="code-box verbose-code">{inspectedArgsJson}</pre>
            </div>

            <div class="raw-block">
              <div class="raw-head">
                <span>{inspectedEntry.ok ? 'Result Payload' : 'Error Details'}</span>
                <div class="raw-head-right">
                  {#if inspectedEntry.result_truncated}
                    <span class="pill amber mini-pill">truncated to 16 KiB</span>
                  {/if}
                  <button
                    class="tiny"
                    onclick={() =>
                      void copyPayload(
                        `${inspectedEntry.op_id}:res`,
                        inspectedEntry.ok ? inspectedEntry.result : { error_code: inspectedEntry.error_code, error_message: inspectedEntry.error_message },
                      )}
                  >
                    {copiedJsonKey === `${inspectedEntry.op_id}:res` ? 'Copied' : 'Copy'}
                  </button>
                </div>
              </div>
              <pre class="code-box verbose-code">{inspectedResultJson}</pre>
            </div>
          {/if}
        </div>
      {:else}
        <!-- Calm First-Run Inspector Overview -->
        <div class="insp-empty">
          <h2 class="empty-heading">Ready to Co-Pilot</h2>
          <p class="empty-copy">
            Select any step on the left to inspect its full decoded output and raw MCP wire payloads here. While <strong>Follow Live</strong> is active, this pane automatically tracks what the AI agent is running right now.
          </p>

          <div class="ready-list">
            <div class="ready-row">
              <span class="muted-lbl">MCP Proxy Endpoint</span>
              <code class="mono c-cyan">{mcpUrl}</code>
            </div>
            <div class="ready-row">
              <span class="muted-lbl">Hardware Endpoints</span>
              <span class="mono">{bench.inventory?.devices.length ?? 0} detected</span>
            </div>
            <div class="ready-row">
              <span class="muted-lbl">Analysis &amp; Ghidra Companion</span>
              <span class="pill {bench.analysisConnected ? 'emerald' : 'amber'}">
                {bench.analysisConnected ? `Ready (${bench.analysisTools.length} tools)` : 'Offline'}
              </span>
            </div>
          </div>
        </div>
      {/if}
    </section>
  </div>
</div>

<style>
  .copilot-live {
    height: 100%;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  /* Slim unified toolbar */
  .toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px 12px;
    padding: 8px 12px;
    background: var(--bg-1);
    border-bottom: 1px solid var(--border);
    flex-shrink: 0;
  }
  .tool-left,
  .tool-right {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 7px;
  }
  .seg-group {
    display: inline-flex;
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 2px;
    gap: 2px;
  }
  .seg-item {
    background: transparent;
    border: none;
    border-radius: 3px;
    padding: 3px 8px;
    font-size: 11.5px;
    color: var(--text-2);
  }
  .seg-item:hover {
    color: var(--text-0);
    background: var(--bg-2);
  }
  .seg-item.active {
    background: var(--bg-3);
    color: var(--text-0);
  }
  .filter-btn {
    padding: 4px 8px;
    font-size: 11.5px;
    gap: 5px;
  }
  .filter-btn.err-active {
    background: var(--crimson-dim);
    border-color: rgba(248, 113, 113, 0.45);
    color: var(--crimson);
  }
  .search-wrap {
    position: relative;
    display: flex;
    align-items: center;
  }
  .search-icon {
    position: absolute;
    left: 8px;
    color: var(--text-2);
    pointer-events: none;
  }
  .search-input {
    width: 220px;
    padding: 4px 8px 4px 27px;
    font-size: 12px;
  }
  .connected-chips {
    display: flex;
    align-items: center;
    gap: 5px;
  }
  .client-chip {
    cursor: pointer;
    padding: 2px 7px;
  }
  .chip-cnt {
    padding-left: 4px;
    border-left: 1px solid rgba(167, 139, 250, 0.35);
    opacity: 0.85;
  }

  /* Dual-pane workspace */
  .split-body {
    flex: 1 1 auto;
    min-height: 0;
    display: grid;
    grid-template-columns: minmax(0, 1.1fr) minmax(0, 0.9fr);
    overflow: hidden;
  }
  .timeline-pane {
    min-height: 0;
    overflow-y: auto;
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    border-right: 1px solid var(--border);
    outline: none;
  }
  .inspector-pane {
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    background: var(--bg-1);
  }

  .obs-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }
  .obs-actions {
    display: flex;
    gap: 6px;
  }

  /* Active In-Flight Rows */
  .inflight-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .active-step-row {
    width: 100%;
    justify-content: space-between;
    align-items: flex-start;
    text-align: left;
    padding: 10px 12px;
    gap: 10px;
    background: rgba(56, 189, 248, 0.09);
    border: 1px solid rgba(56, 189, 248, 0.45);
    border-radius: var(--radius);
  }
  .active-step-row.selected {
    border-color: var(--cyan);
    background: rgba(56, 189, 248, 0.14);
  }
  .active-timer {
    color: var(--cyan);
    font-weight: 600;
    font-size: 12px;
  }

  /* Episode Grouping */
  .episode-list,
  .flat-list {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .episode-block {
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--bg-1);
    overflow: hidden;
  }
  .episode-head {
    width: 100%;
    justify-content: flex-start;
    padding: 8px 10px;
    gap: 7px;
    background: var(--bg-2);
    border: none;
    border-radius: 0;
    font-size: 12px;
  }
  .episode-head:hover {
    background: var(--bg-3);
  }
  .chev-icon {
    color: var(--text-2);
    transition: transform var(--dur-fast) var(--ease);
  }
  .chev-icon.rotated {
    transform: rotate(90deg);
  }
  .ep-title {
    font-weight: 600;
    color: var(--text-0);
  }
  .ep-sub {
    font-size: 11.5px;
    color: var(--text-2);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .ep-meta {
    margin-left: auto;
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 11px;
    color: var(--text-2);
    flex-shrink: 0;
  }
  .episode-rows {
    display: flex;
    flex-direction: column;
    border-top: 1px solid var(--border);
  }

  /* Step Rows */
  .step-row {
    width: 100%;
    justify-content: space-between;
    align-items: flex-start;
    text-align: left;
    padding: 9px 11px;
    gap: 10px;
    background: transparent;
    border: 1px solid transparent;
    border-bottom-color: var(--border);
    border-radius: 0;
  }
  .episode-rows .step-row:last-child {
    border-bottom-color: transparent;
  }
  .flat-list .step-row {
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--bg-1);
  }
  .step-row:hover {
    background: var(--bg-hover);
  }
  .step-row.err-row {
    background: rgba(248, 113, 113, 0.05);
  }
  .step-row.selected {
    background: rgba(56, 189, 248, 0.11);
    border-color: rgba(56, 189, 248, 0.45);
  }
  .step-main {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    min-width: 0;
    flex: 1;
  }
  .step-main .dot {
    margin-top: 5px;
  }
  .step-copy {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
    flex: 1;
  }
  .step-headline {
    font-size: 13px;
    font-weight: 500;
    line-height: 1.38;
    color: var(--text-0);
    white-space: normal;
    word-break: break-word;
  }
  .step-sub {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    font-size: 11px;
  }
  .actor-tag {
    font-weight: 600;
    color: var(--text-2);
  }
  .actor-tag.violet {
    color: var(--violet);
  }
  .actor-tag.cyan {
    color: var(--cyan);
  }
  .muted-lbl {
    color: var(--text-2);
    font-size: 11px;
  }
  .mini-pill {
    font-size: 10.5px;
    padding: 1px 6px;
  }
  .step-right {
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    gap: 2px;
    font-size: 11px;
    color: var(--text-2);
    flex-shrink: 0;
  }
  .step-dur {
    color: var(--text-1);
  }

  /* Inspector Pane */
  .insp-head {
    padding: 14px 16px 0;
    border-bottom: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 8px;
    flex-shrink: 0;
  }
  .insp-status-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 7px;
  }
  .insp-head-right {
    margin-left: auto;
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .ml-auto {
    margin-left: auto;
  }
  .follow-badge {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11.5px;
    color: var(--emerald);
    padding: 0 4px;
  }
  .insp-title {
    margin: 0;
    font-size: 15px;
    font-weight: 600;
    line-height: 1.35;
    color: var(--text-0);
    word-break: break-word;
  }
  .insp-meta-line {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 7px;
  }
  .tool-code {
    font-size: 11.5px;
    color: var(--text-1);
    background: var(--bg-0);
    border: 1px solid var(--border);
    padding: 1px 6px;
    border-radius: var(--radius-sm);
  }
  .handoff-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    padding-top: 2px;
  }
  .insp-tabs {
    display: flex;
    gap: 4px;
    margin-top: 4px;
  }
  .insp-tab-btn {
    background: transparent;
    border: none;
    border-bottom: 2px solid transparent;
    border-radius: 0;
    padding: 7px 10px;
    font-size: 12px;
    font-weight: 600;
    color: var(--text-2);
    gap: 6px;
  }
  .insp-tab-btn:hover {
    background: transparent;
    color: var(--text-0);
  }
  .insp-tab-btn.active {
    color: var(--cyan);
    border-bottom-color: var(--cyan);
  }
  .insp-body {
    flex: 1 1 auto;
    min-height: 0;
    overflow-y: auto;
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .decoded-meta {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 12px;
    font-size: 12px;
    color: var(--text-1);
  }
  .verbose-code {
    max-height: 460px;
    margin: 0;
    font-size: 12px;
    line-height: 1.5;
  }
  .sub-section-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-1);
    margin-top: 4px;
  }

  .mini-table {
    display: flex;
    flex-direction: column;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg-0);
    overflow: hidden;
    font-size: 11.5px;
  }
  .mini-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    padding: 5px 9px;
    border-bottom: 1px solid var(--border);
  }
  .mini-row:last-child {
    border-bottom: none;
  }
  .row-grow {
    flex: 1;
    min-width: 120px;
    word-break: break-word;
  }
  .link-btn {
    background: transparent;
    border: none;
    padding: 0;
    color: var(--cyan);
    font-size: 11.5px;
    text-decoration: underline;
  }
  .entropy-strip {
    display: flex;
    height: 14px;
    border-radius: var(--radius-sm);
    overflow: hidden;
    border: 1px solid var(--border);
    gap: 1px;
    background: var(--bg-0);
  }
  .entropy-seg {
    flex: 1 1 0;
    min-width: 3px;
  }

  .raw-block {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .raw-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 12px;
    font-weight: 600;
    color: var(--text-1);
  }
  .raw-head-right {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .err-detail-box {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .err-head-line {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .err-raw-msg {
    font-size: 12px;
    word-break: break-word;
  }
  .err-guidance {
    font-size: 12px;
    color: var(--text-0);
  }

  .empty-timeline,
  .insp-empty {
    padding: 24px 16px;
    max-width: 540px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .empty-heading {
    margin: 0;
    font-size: 15px;
    font-weight: 600;
    color: var(--text-0);
  }
  .empty-copy {
    margin: 0;
    font-size: 13px;
    line-height: 1.5;
    color: var(--text-1);
  }
  .empty-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 4px;
  }
  .ready-list {
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin-top: 6px;
    padding-top: 12px;
    border-top: 1px solid var(--border);
  }
  .ready-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    font-size: 12px;
  }

  .tiny {
    padding: 3px 8px;
    font-size: 11.5px;
  }
  .c-cyan { color: var(--cyan); }
  .c-emerald { color: var(--emerald); }
  .c-violet { color: var(--violet); }
  .c-crimson { color: var(--crimson); }

  @media (max-width: 1100px) {
    .copilot-live {
      height: auto;
      overflow: visible;
    }
    .split-body {
      grid-template-columns: 1fr;
      overflow: visible;
    }
    .timeline-pane {
      border-right: none;
      border-bottom: 1px solid var(--border);
      overflow: visible;
    }
    .inspector-pane {
      overflow: visible;
    }
    .insp-body {
      overflow: visible;
    }
  }
</style>
