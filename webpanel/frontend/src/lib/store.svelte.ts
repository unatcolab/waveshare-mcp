import { MediaQuery } from 'svelte/reactivity';
import { api, toWorkspaceRelative } from './api';
import type {
  ActiveOperation,
  ActivityEntry,
  ArtifactsResponse,
  AuditSnapshot,
  AuditSummary,
  BenchErrorState,
  HardwareInventory,
  McpSessionInfo,
  PanelStatus,
  PendingApproval,
  TabId,
  ToolCallResponse,
} from './types';

const narrowRail = new MediaQuery('(max-width: 960px)');

function anchorOperations(
  incoming: ActiveOperation[],
  existing: ActiveOperation[] = [],
): ActiveOperation[] {
  const existingAnchors = new Map<string, number>();
  for (const op of existing) {
    if (typeof op._clientStartMs === 'number') {
      existingAnchors.set(op.op_id, op._clientStartMs);
    }
  }
  const now = Date.now();
  return incoming.map((op) => ({
    ...op,
    _clientStartMs: existingAnchors.get(op.op_id) ?? now - Math.max(0, op.elapsed_ms || 0),
  }));
}

function dedupeActivity(entries: ActivityEntry[], maxItems = 120): ActivityEntry[] {
  const seen = new Set<string>();
  const out: ActivityEntry[] = [];
  for (const entry of entries) {
    if (seen.has(entry.op_id)) continue;
    seen.add(entry.op_id);
    out.push(entry);
    if (out.length >= maxItems) break;
  }
  return out;
}

class BenchStore {
  status = $state<Omit<PanelStatus, 'audit_summary'> | null>(null);
  artifacts = $state.raw<ArtifactsResponse | null>(null);
  auditSummary = $state.raw<AuditSummary | null>(null);
  audit = $state.raw<AuditSnapshot | null>(null);
  auditLoading = $state(false);
  auditError = $state<string | null>(null);

  sseConnected = $state(false);
  authRequired = $state(false);
  authenticated = $state(true);

  activeTab = $state<TabId>('live');
  railCollapsed = $state(narrowRail.current);
  railOverlayOpen = $derived(narrowRail.current && !this.railCollapsed);
  paletteOpen = $state(false);
  spectatorLocked = $state(false);

  selectedHexFile = $state<string | null>(null);
  selectedCanLogFile = $state<string | null>(null);
  selectedAnalysisFile = $state<string | null>(null);
  highlightAuditId = $state<string | null>(null);
  highlightOpId = $state<string | null>(null);
  selectedLiveOpId = $state<string | null>(null);
  followLive = $state(true);
  preferredUartAlias = $state<string>('isolated_multibus');

  bannerError = $state<BenchErrorState | null>(null);
  refreshingHardware = $state(false);
  reconnecting = $state(false);
  reconnectingAnalysis = $state(false);
  nowTick = $state(Date.now());

  private eventSource: EventSource | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private elapsedTimer: ReturnType<typeof setInterval> | null = null;
  private sseBackoffMs = 2000;

  // Coalescing state for high-frequency SSE artifact/audit notifications
  private artifactsInFlight: Promise<void> | null = null;
  private artifactsDirty = false;
  private auditInFlight: Promise<void> | null = null;
  private auditDirty = false;

  get inventory(): HardwareInventory | null {
    return this.status?.inventory ?? null;
  }

  get mode(): 'bridge' | 'observer' | 'starting' {
    return this.status?.mode ?? 'starting';
  }

  get isBridge(): boolean {
    return this.status?.mode === 'bridge' && Boolean(this.status?.connected);
  }

  get canReconnectHardware(): boolean {
    return this.mode === 'observer' && !this.status?.observe_only;
  }

  get analysisConnected(): boolean {
    return Boolean(this.status?.analysis?.connected);
  }

  get canReconnectAnalysis(): boolean {
    const analysis = this.status?.analysis;
    return Boolean(analysis && !analysis.connected && analysis.status !== 'disabled');
  }

  get analysisTools(): string[] {
    return this.status?.analysis?.tools ?? [];
  }

  get copilotGateEnabled(): boolean {
    return Boolean(this.status?.copilot_gate_enabled);
  }

  get pendingApprovals(): PendingApproval[] {
    return this.status?.pending_approvals ?? [];
  }

  get canInvokeRead(): boolean {
    return this.isBridge && !this.spectatorLocked;
  }

  get canInvokeAnalysis(): boolean {
    return this.analysisConnected && !this.spectatorLocked;
  }

  auditState = $derived.by(() => {
    const summary = this.auditSummary;
    if (this.inventory?.write_audit_latched || summary?.read_unavailable || summary?.malformed_lines ||
      summary?.latched_ids.length) return 'blocked';
    if (summary?.incomplete_trailing_line) return 'incomplete';
    if (summary?.latched) return 'pending';
    return summary ? 'clear' : 'unknown';
  });

  get auditHistoryCurrent(): boolean {
    return this.audit !== null &&
      this.audit.epoch === this.auditSummary?.epoch &&
      this.audit.revision === this.auditSummary.revision;
  }

  get activeOps(): ActiveOperation[] {
    return this.status?.active_operations ?? [];
  }

  get recentActivity(): ActivityEntry[] {
    return this.status?.recent_activity ?? [];
  }

  get mcpSessions(): McpSessionInfo[] {
    return this.status?.mcp_sessions ?? [];
  }

  get wchLocked(): boolean {
    return Boolean(this.status?.wch_lock_active);
  }

  hasTool(name: string): boolean {
    return Boolean(this.status?.registered_tools?.includes(name));
  }

  canInvokeWrite(toolName: string): boolean {
    return !this.spectatorLocked && this.isBridge && this.hasTool(toolName) && this.auditState === 'clear';
  }

  activeElapsedMs(op: ActiveOperation): number {
    if (typeof op._clientStartMs === 'number') {
      return Math.max(0, this.nowTick - op._clientStartMs);
    }
    return Math.max(0, op.elapsed_ms || 0);
  }

  private acceptAuditSummary(next: AuditSummary, expectedEpoch: string | null): boolean {
    const current = this.auditSummary;
    if (current?.epoch === next.epoch) {
      if (next.revision <= current.revision) return next.revision === current.revision;
    } else {
      if ((current?.epoch ?? null) !== expectedEpoch) return false;
      this.audit = null;
      this.auditError = null;
      if (current) {
        this.status = null;
        this.syncElapsedTicker();
      }
    }
    this.auditSummary = next;
    return true;
  }

  private refreshVisibleAudit(): void {
    if (this.activeTab !== 'audit' || this.auditHistoryCurrent) return;
    if (this.auditInFlight) this.auditDirty = true;
    else void this.refreshAudit();
  }

  private applyStatusSnapshot(
    { audit_summary: summary, ...next }: PanelStatus,
    expectedEpoch = this.auditSummary?.epoch ?? null,
  ): void {
    const accepted = this.acceptAuditSummary(summary, expectedEpoch);
    if (summary.epoch !== this.auditSummary?.epoch) return;
    const prev = this.status;
    this.status = {
      ...next,
      devices_map_preview: next.devices_map_preview ?? prev?.devices_map_preview,
      analysis: next.analysis ?? prev?.analysis,
      resources: next.resources ?? prev?.resources,
      active_operations: anchorOperations(next.active_operations ?? [], prev?.active_operations ?? []),
      recent_activity: dedupeActivity(next.recent_activity ?? []),
    };
    this.syncElapsedTicker();
    if (accepted) this.refreshVisibleAudit();
  }

  async init(): Promise<void> {
    try {
      const auth = await api.authStatus();
      this.authRequired = auth.auth_required;
      this.authenticated = auth.authenticated;
      if (!this.authenticated) return;
    } catch {
      // Proceed to hydrate; status call will reveal details
    }
    await this.connect();
  }

  async connect(): Promise<void> {
    const epoch = this.auditSummary?.epoch ?? null;
    try {
      this.applyStatusSnapshot(await api.getStatus(), epoch);
    } catch {
      // The stream's initial status frame can still hydrate the panel.
    }
    this.connectSse();
  }

  private connectSse(): void {
    this.disconnectSse();
    const es = new EventSource('/api/events', { withCredentials: true });
    this.eventSource = es;

    es.onopen = () => {
      if (this.eventSource !== es) return;
      this.sseConnected = true;
      this.sseBackoffMs = 2000;
      // The server subscribes before sending headers. Snapshot artifacts after
      // that point so a change cannot fall between the initial fetch and the stream.
      void this.refreshArtifacts();
    };

    es.onerror = () => {
      if (this.eventSource !== es) return;
      es.close();
      this.sseConnected = false;
      const delay = this.sseBackoffMs;
      this.sseBackoffMs = Math.min(15000, delay * 2);

      const retry = () => {
        if (this.eventSource !== es || this.reconnectTimer) return;
        // Live telemetry can be unavailable while the artifact API still works.
        if (!this.artifacts && !this.artifactsInFlight) void this.refreshArtifacts();
        this.reconnectTimer = setTimeout(() => {
          this.reconnectTimer = null;
          this.connectSse();
        }, delay);
      };
      void api.authStatus().then((auth) => {
        if (this.eventSource !== es) return;
        this.authRequired = auth.auth_required;
        this.authenticated = auth.authenticated;
        if (auth.authenticated) retry();
        else this.disconnectSse();
      }, retry);
    };

    es.addEventListener('status', (ev) => {
      if (this.eventSource !== es) return;
      try {
        const next = JSON.parse((ev as MessageEvent).data) as PanelStatus;
        this.applyStatusSnapshot(next);
      } catch {
        // ignore malformed frame
      }
    });

    es.addEventListener('analysis_status', (ev) => {
      if (this.eventSource !== es) return;
      try {
        const payload = JSON.parse((ev as MessageEvent).data) as {
          analysis: NonNullable<PanelStatus['analysis']>;
        };
        if (this.status && payload.analysis) {
          this.status = { ...this.status, analysis: payload.analysis };
        }
      } catch {
        // ignore
      }
    });

    es.addEventListener('inventory', (ev) => {
      if (this.eventSource !== es) return;
      try {
        const payload = JSON.parse((ev as MessageEvent).data) as { inventory: HardwareInventory };
        if (this.status) {
          this.status = { ...this.status, inventory: payload.inventory };
        }
      } catch {
        // ignore
      }
    });

    es.addEventListener('op_started', (ev) => {
      if (this.eventSource !== es) return;
      try {
        const payload = JSON.parse((ev as MessageEvent).data) as {
          operation: ActiveOperation;
          wch_lock_active: boolean;
        };
        if (this.status) {
          const [anchored] = anchorOperations([payload.operation], this.status.active_operations);
          const filtered = this.status.active_operations.filter((o) => o.op_id !== anchored.op_id);
          this.status = {
            ...this.status,
            wch_lock_active: payload.wch_lock_active,
            // Prepend newest operation so TopBar & LiveFeed Follow-Live highlight the latest call.
            active_operations: [anchored, ...filtered],
          };
          this.syncElapsedTicker();
        }
      } catch {
        // ignore
      }
    });

    es.addEventListener('op_finished', (ev) => {
      if (this.eventSource !== es) return;
      try {
        const payload = JSON.parse((ev as MessageEvent).data) as {
          activity: ActivityEntry;
          wch_lock_active: boolean;
        };
        if (this.status) {
          const remaining = this.status.active_operations.filter((o) => o.op_id !== payload.activity.op_id);
          const recent = dedupeActivity([payload.activity, ...this.status.recent_activity]);
          this.status = {
            ...this.status,
            wch_lock_active: payload.wch_lock_active,
            active_operations: remaining,
            recent_activity: recent,
          };
          this.syncElapsedTicker();
        }
      } catch {
        // ignore
      }
    });

    es.addEventListener('mcp_sessions', (ev) => {
      if (this.eventSource !== es) return;
      try {
        const payload = JSON.parse((ev as MessageEvent).data) as { mcp_sessions: McpSessionInfo[] };
        if (this.status) {
          this.status = { ...this.status, mcp_sessions: payload.mcp_sessions };
        }
      } catch {
        // ignore
      }
    });

    es.addEventListener('audit_append', (ev) => {
      if (this.eventSource !== es) return;
      try {
        const { summary } = JSON.parse((ev as MessageEvent).data) as { summary: AuditSummary };
        if (this.acceptAuditSummary(summary, this.auditSummary?.epoch ?? null)) this.refreshVisibleAudit();
      } catch {
        // ignore malformed frame
      }
    });

    es.addEventListener('artifact_changed', () => {
      if (this.eventSource !== es) return;
      void this.refreshArtifacts();
    });

    es.addEventListener('approval_requested', (ev) => {
      if (this.eventSource !== es) return;
      try {
        const payload = JSON.parse((ev as MessageEvent).data) as { approval: PendingApproval };
        if (this.status && payload.approval) {
          const existing = (this.status.pending_approvals ?? []).filter(
            (item) => item.approval_id !== payload.approval.approval_id,
          );
          this.status = {
            ...this.status,
            pending_approvals: [payload.approval, ...existing],
          };
        }
      } catch {
        // ignore
      }
    });

    es.addEventListener('approval_resolved', (ev) => {
      if (this.eventSource !== es) return;
      try {
        const payload = JSON.parse((ev as MessageEvent).data) as { approval_id: string };
        if (this.status && payload.approval_id) {
          this.status = {
            ...this.status,
            pending_approvals: (this.status.pending_approvals ?? []).filter(
              (item) => item.approval_id !== payload.approval_id,
            ),
          };
        }
      } catch {
        // ignore
      }
    });
  }

  disconnectSse(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.elapsedTimer) {
      clearInterval(this.elapsedTimer);
      this.elapsedTimer = null;
    }
    if (this.eventSource) {
      this.eventSource.close();
      this.eventSource = null;
    }
    this.sseConnected = false;
  }

  private syncElapsedTicker(): void {
    const hasOps = (this.status?.active_operations?.length ?? 0) > 0;
    if (hasOps && !this.elapsedTimer) {
      this.nowTick = Date.now();
      this.elapsedTimer = setInterval(() => {
        this.nowTick = Date.now();
      }, 200);
    } else if (!hasOps && this.elapsedTimer) {
      clearInterval(this.elapsedTimer);
      this.elapsedTimer = null;
    }
  }

  async refreshHardware(): Promise<void> {
    if (!this.isBridge || this.refreshingHardware) return;
    if (this.spectatorLocked) {
      this.reportError(
        'spectator_locked',
        'Spectator Lock is active — unlock it to run hardware scans from the web UI.',
        'list_hardware',
      );
      return;
    }
    this.refreshingHardware = true;
    try {
      const res = await api.refreshHardware();
      if (!res.ok) {
        this.reportError(res.error_code || 'bench_error', res.message || 'Hardware refresh failed', 'list_hardware', res.audit_id);
      } else {
        this.clearError();
      }
    } catch (e) {
      this.reportException(e, 'list_hardware');
    } finally {
      this.refreshingHardware = false;
    }
  }

  async reconnectBridge(): Promise<void> {
    if (this.reconnecting || !this.canReconnectHardware) return;
    this.reconnecting = true;
    const epoch = this.auditSummary?.epoch ?? null;
    try {
      const res = await api.reconnectBridge();
      this.applyStatusSnapshot(res.status, epoch);
      await this.refreshArtifacts();
      if (res.ok) this.clearError();
    } catch (e) {
      this.reportException(e, 'reconnect');
    } finally {
      this.reconnecting = false;
    }
  }

  async reconnectAnalysis(): Promise<void> {
    if (this.reconnectingAnalysis || !this.canReconnectAnalysis) return;
    this.reconnectingAnalysis = true;
    try {
      const res = await api.reconnectAnalysis();
      if (this.status) {
        this.status = { ...this.status, analysis: res.analysis };
      }
      if (res.ok) this.clearError();
    } catch (e) {
      this.reportException(e, 'reconnect_analysis');
    } finally {
      this.reconnectingAnalysis = false;
    }
  }

  async refreshArtifacts(): Promise<void> {
    if (this.artifactsInFlight) {
      this.artifactsDirty = true;
      return this.artifactsInFlight;
    }
    const run = async () => {
      do {
        this.artifactsDirty = false;
        try {
          this.artifacts = await api.getArtifacts();
        } catch {
          // ignore transient error
        }
      } while (this.artifactsDirty);
    };
    this.artifactsInFlight = run().finally(() => {
      this.artifactsInFlight = null;
    });
    return this.artifactsInFlight;
  }

  async refreshAudit(): Promise<void> {
    if (this.auditInFlight) return this.auditInFlight;
    this.auditLoading = true;
    this.auditError = null;
    const run = async () => {
      do {
        this.auditDirty = false;
        const epoch = this.auditSummary?.epoch ?? null;
        try {
          const snap = await api.getAudit();
          const { transactions, outstanding_markers, ledger_path, total_records, ...summary } = snap;
          if (this.acceptAuditSummary(summary, epoch)) {
            this.audit = snap;
            this.auditError = null;
          }
        } catch (error) {
          if ((this.auditSummary?.epoch ?? null) === epoch) {
            this.auditError = error instanceof Error ? error.message : String(error);
          }
        }
      } while (this.auditDirty && this.activeTab === 'audit' && !this.auditHistoryCurrent);
    };
    this.auditInFlight = run().finally(() => {
      this.auditInFlight = null;
      this.auditLoading = false;
    });
    return this.auditInFlight;
  }

  async callTool<T = Record<string, unknown>>(
    toolName: string,
    args: Record<string, unknown>,
  ): Promise<ToolCallResponse<T>> {
    if (this.spectatorLocked) {
      const message = 'Spectator Lock is active — unlock it to run tools from the web UI.';
      this.reportError('spectator_locked', message, toolName);
      return { ok: false, error_code: 'spectator_locked', message };
    }
    try {
      const res = await api.callTool<T>(toolName, args);
      if (!res.ok) {
        this.reportError(
          res.error_code || 'bench_error',
          res.message || 'Tool execution failed',
          toolName,
          res.audit_id,
        );
      } else {
        this.clearError();
      }
      return res;
    } catch (e) {
      this.reportException(e, toolName);
      return {
        ok: false,
        error_code: 'http_error',
        message: e instanceof Error ? e.message : String(e),
      };
    }
  }

  reportError(error_code: string, message: string, tool?: string, audit_id?: string | null): void {
    this.bannerError = { error_code, message, tool, audit_id, ts: Date.now() };
  }

  reportException(err: unknown, tool?: string): void {
    const e = err as Error & { error_code?: string };
    this.reportError(e.error_code || 'http_error', e.message || String(err), tool, null);
  }

  clearError(): void {
    this.bannerError = null;
  }

  openArtifactInHex(pathOrAbs: string): void {
    const ws = this.status?.workspace_dir || '';
    const rel = ws ? toWorkspaceRelative(pathOrAbs, ws) : pathOrAbs;
    this.selectedHexFile = rel;
    this.activeTab = 'artifacts';
  }

  openCanLog(pathOrAbs: string): void {
    const ws = this.status?.workspace_dir || '';
    const rel = ws ? toWorkspaceRelative(pathOrAbs, ws) : pathOrAbs;
    this.selectedCanLogFile = rel;
    this.activeTab = 'can';
  }

  openInAnalysis(pathOrAbs: string): void {
    const ws = this.status?.workspace_dir || '';
    const rel = ws ? toWorkspaceRelative(pathOrAbs, ws) : pathOrAbs;
    this.selectedAnalysisFile = rel;
    this.activeTab = 'analysis';
  }

  jumpToAudit(auditId: string | null | undefined): void {
    this.highlightAuditId = auditId || null;
    this.activeTab = 'audit';
    if (!this.auditHistoryCurrent) void this.refreshAudit();
  }

  jumpToLiveOp(opId?: string | null): void {
    this.highlightOpId = opId || null;
    if (opId) {
      const isActive = this.activeOps.some((o) => o.op_id === opId);
      this.selectedLiveOpId = opId;
      this.followLive = isActive;
    } else {
      this.selectedLiveOpId = null;
      this.followLive = true;
    }
    this.activeTab = 'live';
  }

  selectLiveOp(opId: string): void {
    this.selectedLiveOpId = opId;
    this.highlightOpId = opId;
    this.followLive = false;
  }

  resumeFollowLive(): void {
    this.followLive = true;
    this.selectedLiveOpId = null;
    this.highlightOpId = null;
  }
}

export const bench = new BenchStore();
