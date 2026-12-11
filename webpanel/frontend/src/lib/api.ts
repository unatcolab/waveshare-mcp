import type {
  ArtifactsResponse,
  AuditSnapshot,
  AuditTransactionDetail,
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

function formatValidationDetail(details: unknown[]): string {
  return details.flatMap((detail) => {
    if (typeof detail !== 'object' || detail === null) return [];
    const { loc, msg } = detail as { loc?: unknown; msg?: unknown };
    if (typeof msg !== 'string' || !msg) return [];
    const location = Array.isArray(loc)
      ? loc.slice(1).filter((part) => typeof part === 'string' || typeof part === 'number').join('.')
      : '';
    return location ? `${location}: ${msg}` : msg;
  }).join('; ');
}

export function httpStatus(error: unknown): number | undefined {
  if (typeof error === 'object' && error !== null && 'status' in error &&
    typeof error.status === 'number') return error.status;
}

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
      data = { message: text };
    }
  }
  if (!res.ok) {
    const obj = (typeof data === 'object' && data !== null ? data : {}) as Record<string, unknown>;
    const detail = Array.isArray(obj.detail) ? formatValidationDetail(obj.detail) : obj.detail;
    const message = (typeof obj.message === 'string' && obj.message) ||
      (typeof detail === 'string' && detail) || `HTTP ${res.status}`;
    const err = new Error(message) as Error & { status: number; error_code: string };
    err.status = res.status;
    err.error_code = (typeof obj.error_code === 'string' && obj.error_code) ||
      (res.status === 422 ? 'validation_error' : res.status === 401 ? 'auth_required' : 'http_error');
    throw err;
  }
  return data as T;
}

export const api = {
  authStatus(signal?: AbortSignal): Promise<{ auth_required: boolean; authenticated: boolean }> {
    return jsonFetch('/api/auth/status', { signal });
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

  getHexSlice(
    path: string,
    offset = 0,
    length = 4096,
    revision?: string,
    signal?: AbortSignal,
  ): Promise<HexSliceResponse> {
    const qs = new URLSearchParams({
      path,
      offset: String(offset),
      length: String(length),
    });
    if (revision) qs.set('revision', revision);
    return jsonFetch(`/api/artifacts/hex?${qs}`, signal ? { signal } : undefined);
  },

  searchStrings(
    path: string,
    query = '',
    minLen = 4,
    limit = 200,
    revision?: string,
    signal?: AbortSignal,
  ): Promise<StringsResponse> {
    const qs = new URLSearchParams({
      path,
      q: query,
      min_len: String(minLen),
      limit: String(limit),
    });
    if (revision) qs.set('revision', revision);
    return jsonFetch(`/api/artifacts/strings?${qs}`, signal ? { signal } : undefined);
  },

  getCanLog(
    path: string,
    opts: {
      offset?: number;
      limit?: number;
      arb_id?: string;
      data_q?: string;
      dbc?: string;
      revision?: string;
      signal?: AbortSignal;
    } = {},
  ): Promise<CanLogPageResponse> {
    const qs = new URLSearchParams({ path });
    if (opts.offset !== undefined) qs.set('offset', String(opts.offset));
    if (opts.limit !== undefined) qs.set('limit', String(opts.limit));
    if (opts.arb_id) qs.set('arb_id', opts.arb_id);
    if (opts.data_q) qs.set('data_q', opts.data_q);
    if (opts.dbc) qs.set('dbc', opts.dbc);
    if (opts.revision) qs.set('revision', opts.revision);
    return jsonFetch(`/api/artifacts/can?${qs}`, opts.signal ? { signal: opts.signal } : undefined);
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
    opts: { max_regions?: number; pad_byte?: number | null; signal?: AbortSignal } = {},
  ): Promise<BinaryDiffResponse> {
    const qs = new URLSearchParams({ path_a: pathA, path_b: pathB });
    if (opts.max_regions !== undefined) qs.set('max_regions', String(opts.max_regions));
    if (opts.pad_byte !== undefined && opts.pad_byte !== null) qs.set('pad_byte', String(opts.pad_byte));
    return jsonFetch(`/api/artifacts/diff?${qs}`, opts.signal ? { signal: opts.signal } : undefined);
  },

  getHexDiffSlice(
    pathA: string,
    pathB: string,
    opts: { offset?: number; length?: number; pad_byte?: number | null; revision?: string; signal?: AbortSignal } = {},
  ): Promise<HexDiffSliceResponse> {
    const qs = new URLSearchParams({ path_a: pathA, path_b: pathB });
    if (opts.offset !== undefined) qs.set('offset', String(opts.offset));
    if (opts.length !== undefined) qs.set('length', String(opts.length));
    if (opts.pad_byte !== undefined && opts.pad_byte !== null) qs.set('pad_byte', String(opts.pad_byte));
    if (opts.revision) qs.set('revision', opts.revision);
    return jsonFetch(`/api/artifacts/hex_diff?${qs}`, opts.signal ? { signal: opts.signal } : undefined);
  },

  diffCanLogs(baseline: string, action: string, signal?: AbortSignal): Promise<CanLogDiffResponse> {
    const qs = new URLSearchParams({ baseline, action });
    return jsonFetch(`/api/artifacts/can/diff?${qs}`, signal ? { signal } : undefined);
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

  getAudit(offset: number, phase: string, q: string): Promise<AuditSnapshot> {
    const qs = new URLSearchParams({ offset: String(offset), phase, q });
    return jsonFetch(`/api/audit?${qs}`);
  },

  getAuditTransaction(id: string, signal: AbortSignal): Promise<AuditTransactionDetail> {
    return jsonFetch(`/api/audit/${encodeURIComponent(id)}`, { signal });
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
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch {
    return iso;
  }
}
