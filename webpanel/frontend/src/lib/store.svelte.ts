import { MediaQuery } from 'svelte/reactivity';
import { api, httpStatus, toWorkspaceRelative } from './api';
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

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function errorCode(error: unknown, fallback: string): string {
  if (typeof error === 'object' && error !== null && 'error_code' in error &&
    typeof error.error_code === 'string' && error.error_code) return error.error_code;
  return fallback;
}

class BenchStore {
  status = $state<Omit<PanelStatus, 'audit_summary'> | null>(null);
  artifacts = $state.raw<ArtifactsResponse | null>(null);
  artifactsError = $state<string | null>(null);
  auditSummary = $state.raw<AuditSummary | null>(null);
  audit = $state.raw<AuditSnapshot | null>(null);
  auditLoading = $state(false);
  auditError = $state<string | null>(null);

  sseConnected = $state(false);
  authRequired = $state(false);
  authenticated = $state(true);
  startupError = $state<{ error_code: string; message: string } | null>(null);

  activeTab = $state<TabId>('live');
  railCollapsed = $state(narrowRail.current);
  railOverlayOpen = $derived(narrowRail.current && !this.railCollapsed);
  paletteOpen = $state(false);
  spectatorLocked = $state(false);

  selectedHexFile = $state<string | null>(null);
  hexOpenSeq = $state(0);
  pendingBinaryDiff = $state<{ pathA: string; pathB: string; padByte: number | null } | null>(null);
  selectedCanLogFile = $state<string | null>(null);
  selectedAnalysisFile = $state<string | null>(null);
  highlightAuditId = $state<string | null>(null);
  highlightOpId = $state<string | null>(null);
  selectedLiveOpId = $state<string | null>(null);
  followLive = $state(true);
  preferredUartAlias = $state<string>('isolated_multibus');
  preferredCanAlias = $state('');

  bannerError = $state<BenchErrorState | null>(null);
  refreshingHardware = $state(false);
  reconnecting = $state(false);
  reconnectingAnalysis = $state(false);
  nowTick = $state(Date.now());

  private sessionGen = 0;
  private eventSource: EventSource | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private sseAuthProbe: { controller: AbortController; timer: ReturnType<typeof setTimeout> } | null = null;
  private elapsedTimer: ReturnType<typeof setInterval> | null = null;
  private sseBackoffMs = 2000;
  private connectSeq = 0;

  // Coalescing state for high-frequency SSE artifact/audit notifications
  private artifactsInFlight: Promise<void> | null = null;
  private artifactsDirty = false;
  private auditInFlight: Promise<void> | null = null;
  private auditPending: 'none' | 'visible' | 'force' = 'none';
  private auditQuery = { offset: 0, phase: '', q: '' };
  private loadedAuditQuery: typeof this.auditQuery | null = null;

  get authSessionGen(): number {
    return this.sessionGen;
  }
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

  removePendingApproval(approvalId: string): void {
    const status = this.status;
    if (!status) return;
    const pending = status.pending_approvals;
    if (pending?.some((item) => item.approval_id === approvalId)) {
      status.pending_approvals = pending.filter((item) => item.approval_id !== approvalId);
    }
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
      this.loadedAuditQuery === this.auditQuery &&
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
    void this.refreshAudit('visible');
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
      analysis: next.analysis ?? prev?.analysis,
      active_operations: anchorOperations(next.active_operations ?? [], prev?.active_operations ?? []),
      recent_activity: dedupeActivity(next.recent_activity ?? []),
    };
    this.syncElapsedTicker();
    if (accepted) this.refreshVisibleAudit();
  }

  private advanceSession(): void {
    this.sessionGen++;
    this.artifactsInFlight = null;
    this.artifactsDirty = false;
    this.auditInFlight = null;
    this.auditPending = 'none';
    this.auditLoading = false;
    this.refreshingHardware = false;
    this.reconnecting = false;
    this.reconnectingAnalysis = false;
    this.disconnectSse();
  }

  private requireLogin(): void {
    this.advanceSession();
    this.authRequired = true;
    this.authenticated = false;
    this.startupError = null;
    this.status = null;
    this.artifacts = null;
    this.artifactsError = null;
    this.audit = null;
    this.auditSummary = null;
    this.auditError = null;
    this.loadedAuditQuery = null;
    this.bannerError = null;
    this.syncElapsedTicker();
  }

  handleUnauthorized(err: unknown, expectedSessionGen?: number): boolean {
    if (httpStatus(err) !== 401) return false;
    if (expectedSessionGen === undefined || expectedSessionGen === this.sessionGen) {
      this.requireLogin();
    }
    return true;
  }

  private recordStartupError(err: unknown): boolean {
    if (httpStatus(err) !== 403) return false;
    const error_code = errorCode(err, 'untrusted_host');
    const message = errorMessage(err);
    this.startupError = { error_code, message };
    this.reportError(error_code, message);
    this.disconnectSse();
    return true;
  }

  async init(): Promise<void> {
    const gen = this.sessionGen;
    const seq = ++this.connectSeq;
    try {
      const auth = await api.authStatus();
      if (gen !== this.sessionGen || seq !== this.connectSeq) return;
      this.authRequired = auth.auth_required;
      this.authenticated = auth.authenticated;
      if (!this.authenticated) return;
    } catch (err) {
      if (gen !== this.sessionGen || seq !== this.connectSeq) return;
      if (this.handleUnauthorized(err, gen) || this.recordStartupError(err)) return;
      // Proceed to hydrate; status call will reveal details.
    }
    await this.connect(seq);
  }

  async completeLogin(): Promise<void> {
    this.advanceSession();
    this.startupError = null;
    this.bannerError = null;
    this.authenticated = true;
    await this.connect();
  }

  async connect(expectedSeq?: number): Promise<void> {
    const gen = this.sessionGen;
    const seq = expectedSeq ?? ++this.connectSeq;
    const epoch = this.auditSummary?.epoch ?? null;
    try {
      const next = await api.getStatus();
      if (gen !== this.sessionGen || seq !== this.connectSeq) return;
      this.applyStatusSnapshot(next, epoch);
    } catch (err) {
      if (gen !== this.sessionGen || seq !== this.connectSeq) return;
      if (this.handleUnauthorized(err, gen) || this.recordStartupError(err)) return;
      // The stream's initial status frame can still hydrate the panel.
    }
    if (gen !== this.sessionGen || seq !== this.connectSeq) return;
    this.connectSse(seq);
  }

  private connectSse(seq = this.connectSeq): void {
    this.closeSseResources();
    if (seq !== this.connectSeq) return;
    const es = new EventSource('/api/events', { withCredentials: true });
    this.eventSource = es;
    const gen = this.sessionGen;
    let gotStatus = false;
    es.onopen = () => {
      if (this.eventSource !== es) return;
      // The server subscribes before sending headers. Snapshot artifacts after
      // that point so a change cannot fall between the initial fetch and the stream.
      void this.refreshArtifacts();
    };

    es.onerror = async () => {
      if (this.eventSource !== es || this.sseAuthProbe || this.reconnectTimer) return;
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
          this.connectSse(seq);
        }, delay);
      };
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      const probe = { controller, timer };
      this.sseAuthProbe = probe;
      try {
        const auth = await api.authStatus(controller.signal);
        if (this.eventSource !== es || gen !== this.sessionGen) return;
        if (auth.authenticated) {
          this.authRequired = auth.auth_required;
          retry();
        } else {
          this.requireLogin();
        }
      } catch (err) {
        if (this.eventSource !== es || gen !== this.sessionGen ||
          this.handleUnauthorized(err, gen) || this.recordStartupError(err)) return;
        retry();
      } finally {
        clearTimeout(timer);
        if (this.sseAuthProbe === probe) this.sseAuthProbe = null;
      }
    };

    es.addEventListener('status', (ev) => {
      if (this.eventSource !== es) return;
      try {
        const next = JSON.parse((ev as MessageEvent).data) as PanelStatus;
        if (typeof next?.audit_summary?.epoch !== 'string' ||
          !Number.isInteger(next.audit_summary.revision)) return;
        this.applyStatusSnapshot(next);
        if (!gotStatus) {
          gotStatus = true;
          this.sseConnected = true;
          this.sseBackoffMs = 2000;
        }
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
        if (payload.approval_id) this.removePendingApproval(payload.approval_id);
      } catch {
        // ignore
      }
    });
  }

  private closeSseResources(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.sseAuthProbe) {
      clearTimeout(this.sseAuthProbe.timer);
      this.sseAuthProbe.controller.abort();
      this.sseAuthProbe = null;
    }
    if (this.eventSource) {
      this.eventSource.close();
      this.eventSource = null;
    }
    this.sseConnected = false;
  }

  disconnectSse(): void {
    this.connectSeq++;
    this.closeSseResources();
  }

  dispose(): void {
    this.advanceSession();
    this.syncElapsedTicker(false);
  }

  private syncElapsedTicker(hasOps = this.activeOps.length > 0): void {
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
    const gen = this.sessionGen;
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
      if (gen !== this.sessionGen) return;
      if (!res.ok) {
        this.reportError(res.error_code || 'bench_error', res.message || 'Hardware refresh failed', 'list_hardware', res.audit_id);
      } else {
        this.clearError();
      }
    } catch (e) {
      this.reportException(e, 'list_hardware', gen);
    } finally {
      if (gen === this.sessionGen) this.refreshingHardware = false;
    }
  }

  async reconnectBridge(): Promise<void> {
    const gen = this.sessionGen;
    if (this.reconnecting || !this.canReconnectHardware) return;
    this.reconnecting = true;
    const epoch = this.auditSummary?.epoch ?? null;
    try {
      const res = await api.reconnectBridge();
      if (gen !== this.sessionGen) return;
      // Once hydrated, SSE keeps the snapshot ordered with approval and operation deltas.
      if (!this.sseConnected || !this.status) this.applyStatusSnapshot(res.status, epoch);
      await this.refreshArtifacts();
      if (gen === this.sessionGen && res.ok) this.clearError();
    } catch (e) {
      this.reportException(e, 'reconnect', gen);
    } finally {
      if (gen === this.sessionGen) this.reconnecting = false;
    }
  }

  async reconnectAnalysis(): Promise<void> {
    const gen = this.sessionGen;
    if (this.reconnectingAnalysis || !this.canReconnectAnalysis) return;
    this.reconnectingAnalysis = true;
    try {
      const res = await api.reconnectAnalysis();
      if (gen !== this.sessionGen) return;
      if (this.status && (!this.sseConnected || !this.status.analysis)) {
        this.status = { ...this.status, analysis: res.analysis };
      }
      if (res.ok) this.clearError();
    } catch (e) {
      this.reportException(e, 'reconnect_analysis', gen);
    } finally {
      if (gen === this.sessionGen) this.reconnectingAnalysis = false;
    }
  }

  async refreshArtifacts(): Promise<void> {
    const gen = this.sessionGen;
    if (this.artifactsInFlight) {
      this.artifactsDirty = true;
      return this.artifactsInFlight;
    }
    const run = async () => {
      let conflictRetried = false;
      do {
        this.artifactsDirty = false;
        try {
          const artifacts = await api.getArtifacts();
          if (gen !== this.sessionGen) return;
          this.artifacts = artifacts;
          this.artifactsError = null;
          conflictRetried = false;
        } catch (err) {
          if (gen !== this.sessionGen || this.handleUnauthorized(err, gen)) return;
          if (httpStatus(err) === 409 && !conflictRetried) {
            conflictRetried = true;
            this.artifactsDirty = true;
          } else {
            this.artifactsError = errorMessage(err);
          }
        }
      } while (this.artifactsDirty);
    };
    this.artifactsInFlight = run().finally(() => {
      if (gen === this.sessionGen) this.artifactsInFlight = null;
    });
    return this.artifactsInFlight;
  }

  browseAudit(phase: string, q: string, offset?: number): void {
    const current = this.auditQuery;
    const sameFilter = phase === current.phase && q === current.q;
    if (sameFilter && (offset === undefined || offset === current.offset)) {
      this.refreshVisibleAudit();
      return;
    }
    this.auditQuery = { offset: sameFilter ? offset ?? 0 : 0, phase, q };
    this.refreshVisibleAudit();
  }

  private shouldRefreshAudit(): boolean {
    return this.auditPending === 'force' ||
      (this.auditPending === 'visible' && this.activeTab === 'audit' && !this.auditHistoryCurrent);
  }

  async refreshAudit(request: 'visible' | 'force' = 'force'): Promise<void> {
    const gen = this.sessionGen;
    if (this.auditInFlight) {
      if (this.auditPending !== 'force') this.auditPending = request;
      return this.auditInFlight;
    }
    this.auditLoading = true;
    this.auditError = null;
    const run = async () => {
      do {
        this.auditPending = 'none';
        const epoch = this.auditSummary?.epoch ?? null;
        const query = this.auditQuery;
        try {
          const snap = await api.getAudit(query.offset, query.phase, query.q);
          if (gen !== this.sessionGen) return;
          if (query !== this.auditQuery) continue;
          const {
            transactions, outstanding_markers, ledger_path, total_records, offset, limit, total_matched, ...summary
          } = snap;
          if (this.acceptAuditSummary(summary, epoch)) {
            query.offset = snap.offset;
            this.loadedAuditQuery = query;
            this.audit = snap;
            this.auditError = null;
          }
        } catch (error) {
          if (gen !== this.sessionGen || this.handleUnauthorized(error, gen)) return;
          if (query === this.auditQuery && (this.auditSummary?.epoch ?? null) === epoch) {
            this.auditError = errorMessage(error);
          }
        }
      } while (this.shouldRefreshAudit());
    };
    this.auditInFlight = run().finally(() => {
      if (gen !== this.sessionGen) return;
      this.auditInFlight = null;
      this.auditLoading = false;
    });
    return this.auditInFlight;
  }

  async callTool<T = Record<string, unknown>>(
    toolName: string,
    args: Record<string, unknown>,
  ): Promise<ToolCallResponse<T>> {
    const gen = this.sessionGen;
    if (this.spectatorLocked) {
      const message = 'Spectator Lock is active — unlock it to run tools from the web UI.';
      this.reportError('spectator_locked', message, toolName);
      return { ok: false, error_code: 'spectator_locked', message };
    }
    try {
      const res = await api.callTool<T>(toolName, args);
      if (gen === this.sessionGen) {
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
      }
    } catch (e) {
      this.reportException(e, toolName, gen);
      if (gen === this.sessionGen) {
        return { ok: false, error_code: 'http_error', message: errorMessage(e) };
      }
    }
    return { ok: false, error_code: 'session_changed', message: 'Session changed before the tool response arrived.' };
  }

  reportError(error_code: string, message: string, tool?: string, audit_id?: string | null): void {
    this.bannerError = { error_code, message, tool, audit_id };
  }

  reportException(err: unknown, tool?: string, expectedSessionGen?: number): void {
    if (this.handleUnauthorized(err, expectedSessionGen)) return;
    if (expectedSessionGen !== undefined && expectedSessionGen !== this.sessionGen) return;
    this.reportError(errorCode(err, 'http_error'), errorMessage(err), tool, null);
  }

  clearError(): void {
    this.bannerError = null;
  }

  openArtifactInHex(pathOrAbs: string): void {
    const ws = this.status?.workspace_dir || '';
    const rel = ws ? toWorkspaceRelative(pathOrAbs, ws) : pathOrAbs;
    this.selectedHexFile = rel;
    this.hexOpenSeq++;
    this.activeTab = 'artifacts';
  }

  openBinaryDiff(pathA: string, pathB: string, padByte: number | null = null): void {
    const ws = this.status?.workspace_dir || '';
    const relA = ws ? toWorkspaceRelative(pathA, ws) : pathA;
    const relB = ws ? toWorkspaceRelative(pathB, ws) : pathB;
    this.pendingBinaryDiff = { pathA: relA, pathB: relB, padByte };
    this.activeTab = 'artifacts';
  }

  openCanForDevice(alias: string): void {
    this.preferredCanAlias = alias;
    this.activeTab = 'can';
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
    this.followLive = false;
  }

  resumeFollowLive(): void {
    this.followLive = true;
    this.selectedLiveOpId = null;
    this.highlightOpId = null;
  }
}

export const bench = new BenchStore();
