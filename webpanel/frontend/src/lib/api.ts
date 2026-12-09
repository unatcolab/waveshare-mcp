import type {
  ArtifactsResponse,
  AuditSnapshot,
  BinaryDiffResponse,
  CanLogDiffResponse,
  CanLogPageResponse,
  HexDiffSliceResponse,
  HexSliceResponse,
  PanelStatus,
  ReadResourceResponse,
  StringsResponse,
  TabId,
  ToolCallResponse,
} from './types';

export const WORKBENCH_TABS: ReadonlyArray<{ id: TabId; label: string; key: string; detail: string }> = [
  { id: 'live', label: 'Live Feed', key: '1', detail: 'Tab · real-time AI co-pilot timeline & decoded evidence inspector' },
  { id: 'uart', label: 'UART / Modbus', key: '2', detail: 'Tab · capture_serial, estimate_uart_baud, write_serial, modbus_rtu_poll' },
  { id: 'can', label: 'CAN / UDS', key: '3', detail: 'Tab · listen_can, ID summaries, DBC decode, send_can_frames, uds_request' },
  { id: 'spi', label: 'SPI Flash', key: '4', detail: 'Tab · probe_spi_flash, verified dual-read dump/program/erase' },
  { id: 'jtag', label: 'JTAG / SWD', key: '5', detail: 'Tab · jtag_probe_and_dump, control_jtag_target, jtag_write_image' },
  { id: 'analysis', label: 'Analysis & Ghidra', key: '6', detail: 'Tab · triage, entropy, Headless PyGhidra decompiler, bwrap Python sandbox' },
  { id: 'artifacts', label: 'Artifacts & Hex', key: '7', detail: 'Tab · browse workspace captures, dumps & hex inspector' },
  { id: 'audit', label: 'Audit Ledger', key: '8', detail: 'Tab · live write_audit.jsonl transaction timeline' },
];

async function jsonFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    credentials: 'same-origin',
    ...init,
  });
  const text = await res.text();
  let data: unknown = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { ok: false, error_code: 'http_error', message: text };
    }
  }
  if (!res.ok) {
    const obj = (typeof data === 'object' && data !== null ? data : {}) as Record<string, unknown>;
    const err = new Error(String(obj.message || obj.detail || `HTTP ${res.status}`)) as Error & {
      status?: number;
      error_code?: string;
    };
    err.status = res.status;
    err.error_code = String(obj.error_code || (res.status === 401 ? 'auth_required' : 'http_error'));
    throw err;
  }
  return data as T;
}

export const api = {
  authStatus(): Promise<{ auth_required: boolean; authenticated: boolean }> {
    return jsonFetch('/api/auth/status');
  },

  login(token: string): Promise<{ ok: boolean }> {
    return jsonFetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
    });
  },

  getStatus(): Promise<PanelStatus> {
    return jsonFetch('/api/status');
  },

  refreshHardware(): Promise<ToolCallResponse> {
    return jsonFetch('/api/hardware/refresh', { method: 'POST' });
  },

  reconnectBridge(): Promise<{ ok: boolean; status: PanelStatus }> {
    return jsonFetch('/api/bridge/reconnect', { method: 'POST' });
  },

  reconnectAnalysis(): Promise<{ ok: boolean; analysis: NonNullable<PanelStatus['analysis']> }> {
    return jsonFetch('/api/analysis/reconnect', { method: 'POST' });
  },

  readResource(uri: string): Promise<ReadResourceResponse> {
    const qs = new URLSearchParams({ uri });
    return jsonFetch(`/api/resources/read?${qs}`);
  },

  callTool<T = Record<string, unknown>>(
    toolName: string,
    args: Record<string, unknown>,
  ): Promise<ToolCallResponse<T>> {
    return jsonFetch(`/api/tools/${encodeURIComponent(toolName)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ arguments: args }),
    });
  },

  getArtifacts(): Promise<ArtifactsResponse> {
    return jsonFetch('/api/artifacts');
  },

  getHexSlice(path: string, offset = 0, length = 4096): Promise<HexSliceResponse> {
    const qs = new URLSearchParams({
      path,
      offset: String(offset),
      length: String(length),
    });
    return jsonFetch(`/api/artifacts/hex?${qs}`);
  },

  searchStrings(path: string, query = '', minLen = 4, limit = 200): Promise<StringsResponse> {
    const qs = new URLSearchParams({
      path,
      q: query,
      min_len: String(minLen),
      limit: String(limit),
    });
    return jsonFetch(`/api/artifacts/strings?${qs}`);
  },

  getCanLog(
    path: string,
    opts: { offset?: number; limit?: number; arb_id?: string; data_q?: string; dbc?: string } = {},
  ): Promise<CanLogPageResponse> {
    const qs = new URLSearchParams({ path });
    if (opts.offset !== undefined) qs.set('offset', String(opts.offset));
    if (opts.limit !== undefined) qs.set('limit', String(opts.limit));
    if (opts.arb_id) qs.set('arb_id', opts.arb_id);
    if (opts.data_q) qs.set('data_q', opts.data_q);
    if (opts.dbc) qs.set('dbc', opts.dbc);
    return jsonFetch(`/api/artifacts/can?${qs}`);
  },

  async uploadArtifact(file: File): Promise<{ ok: boolean; artifact: { path: string; size_bytes: number; sha256: string } }> {
    const fd = new FormData();
    fd.append('file', file);
    return jsonFetch('/api/artifacts/upload', {
      method: 'POST',
      body: fd,
    });
  },

  downloadUrl(path: string): string {
    return `/api/artifacts/download?path=${encodeURIComponent(path)}`;
  },

  diffBinaries(
    pathA: string,
    pathB: string,
    opts: { max_regions?: number; pad_byte?: number | null } = {},
  ): Promise<BinaryDiffResponse> {
    const qs = new URLSearchParams({ path_a: pathA, path_b: pathB });
    if (opts.max_regions !== undefined) qs.set('max_regions', String(opts.max_regions));
    if (opts.pad_byte !== undefined && opts.pad_byte !== null) qs.set('pad_byte', String(opts.pad_byte));
    return jsonFetch(`/api/artifacts/diff?${qs}`);
  },

  getHexDiffSlice(
    pathA: string,
    pathB: string,
    opts: { offset?: number; length?: number; pad_byte?: number | null } = {},
  ): Promise<HexDiffSliceResponse> {
    const qs = new URLSearchParams({ path_a: pathA, path_b: pathB });
    if (opts.offset !== undefined) qs.set('offset', String(opts.offset));
    if (opts.length !== undefined) qs.set('length', String(opts.length));
    if (opts.pad_byte !== undefined && opts.pad_byte !== null) qs.set('pad_byte', String(opts.pad_byte));
    return jsonFetch(`/api/artifacts/hex_diff?${qs}`);
  },

  diffCanLogs(baseline: string, action: string): Promise<CanLogDiffResponse> {
    const qs = new URLSearchParams({ baseline, action });
    return jsonFetch(`/api/artifacts/can/diff?${qs}`);
  },

  decideApproval(
    approvalId: string,
    decision: 'approve' | 'deny',
    reason?: string,
  ): Promise<{ ok: boolean; approval_id: string; decision: string }> {
    return jsonFetch(`/api/approvals/${encodeURIComponent(approvalId)}/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision, reason: reason || null }),
    });
  },

  sessionReportUrl(download = true): string {
    return `/api/session/report?download=${download ? 'true' : 'false'}`;
  },

  getAudit(): Promise<AuditSnapshot> {
    return jsonFetch('/api/audit');
  },
};

export function toWorkspaceRelative(fullPath: string, workspaceDir: string): string {
  const normFull = fullPath.replace(/\\/g, '/');
  const normWs = workspaceDir.replace(/\\/g, '/').replace(/\/+$/, '');
  if (normFull.startsWith(normWs + '/')) {
    return normFull.slice(normWs.length + 1);
  }
  return normFull.replace(/^\/+/, '');
}

export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return '0 B';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

export async function copyText(text: string): Promise<boolean> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to legacy execCommand fallback on insecure HTTP LAN origins
    }
  }
  if (typeof document === 'undefined') return false;
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-9999px';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

export function shortSha(sha: string | null | undefined): string {
  if (!sha) return '—';
  return sha.length > 16 ? `${sha.slice(0, 12)}…${sha.slice(-4)}` : sha;
}

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch {
    return iso;
  }
}
