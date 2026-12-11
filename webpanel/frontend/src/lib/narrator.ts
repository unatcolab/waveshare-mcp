import { formatBytes, toWorkspaceRelative } from './api';
import type { ActiveOperation, ActivityEntry, HardwareDevice, TabId } from './types';

type MetricTone = '' | 'cyan' | 'emerald' | 'amber' | 'crimson' | 'violet';

interface StepMetric {
  label: string;
  tone?: MetricTone;
}

type WorkflowDomain =
  | 'uart'
  | 'can'
  | 'spi'
  | 'jtag'
  | 'triage'
  | 'ghidra'
  | 'sandbox'
  | 'bench';

interface ActiveNarration {
  headline: string;
  targetLabel: string;
  domain: WorkflowDomain;
  busBadge: string;
  busTone: MetricTone;
  handoffTab: TabId;
}

export interface ActivityNarration {
  headline: string;
  detail: string | null;
  targetLabel: string;
  metrics: StepMetric[];
  domain: WorkflowDomain;
  episodeKey: string;
  episodeTitle: string;
  episodeSubtitle: string;
  handoffTab: TabId;
  handoffLabel: string;
  handoffArtifact?: string;
  handoffDiff?: { pathA: string; pathB: string; padByte?: number | null };
  errorHeadline: string | null;
  errorGuidance: string | null;
}

export interface WorkflowEpisode {
  id: string;
  key: string;
  domain: WorkflowDomain;
  title: string;
  subtitle: string;
  entries: ActivityEntry[];
  errCount: number;
  totalDurationMs: number;
  artifactCount: number;
}

interface DeviceLiveCue {
  verb: string;
  tone: MetricTone;
  opId: string;
  headline: string;
}

function asRec(val: unknown): Record<string, unknown> | null {
  return val && typeof val === 'object' && !Array.isArray(val) ? (val as Record<string, unknown>) : null;
}

export function isDisplayError(entry: ActivityEntry): boolean {
  return !entry.ok || (entry.tool === 'run_analysis_python' && asRec(entry.result)?.ok === false);
}

function str(val: unknown): string {
  return typeof val === 'string' ? val : '';
}

function num(val: unknown): number | null {
  return typeof val === 'number' && Number.isFinite(val) ? val : null;
}

function shortPath(path: string, workspaceDir?: string): string {
  if (!path) return '';
  const rel = workspaceDir ? toWorkspaceRelative(path, workspaceDir) : path;
  const parts = rel.split('/').filter(Boolean);
  return parts.length > 2 ? `…/${parts.slice(-2).join('/')}` : rel;
}

function baseName(path: string): string {
  if (!path) return '';
  const clean = path.replace(/\\/g, '/').replace(/\/+$/, '');
  const idx = clean.lastIndexOf('/');
  return idx >= 0 ? clean.slice(idx + 1) : clean;
}

function clipText(raw: string, max = 38): string {
  const single = raw.replace(/\r/g, '\\r').replace(/\n/g, '\\n').replace(/\s+/g, ' ').trim();
  if (single.length <= max) return single;
  return `${single.slice(0, max - 1)}…`;
}

function friendlyStopReason(reason: string): string {
  switch (reason) {
    case 'regex_match':
      return 'matched prompt';
    case 'idle_timeout':
      return 'line idle';
    case 'byte_limit':
      return 'byte cap reached';
    case 'timeout':
      return 'window elapsed';
    default:
      return reason;
  }
}

function friendlyBaud(baud: number | null): string {
  if (!baud) return '';
  if (baud >= 1000000) return `${(baud / 1000000).toFixed(baud % 1000000 === 0 ? 0 : 1)} Mbps`;
  if (baud >= 1000 && baud % 1000 === 0) return `${baud / 1000}k`;
  return `${baud}`;
}

export function describeErrorCode(code: string | null | undefined): { headline: string; guidance: string | null } {
  switch (code) {
    case 'post_transmit_error':
      return {
        headline: 'Transmitted at host — do not resend',
        guidance: 'Bytes drained at the host before readback or logging failed. Inspect the target and Audit Ledger before retrying.',
      };
    case 'indeterminate_hardware':
    case 'indeterminate_audit':
    case 'can_restore_failed':
      return {
        headline: 'Hardware state indeterminate — writes latched',
        guidance: 'Inspect physical hardware and the Audit Ledger, then restart once with --resolve-indeterminate.',
      };
    case 'wrong_adapter_mode':
      return {
        headline: 'Wrong CH347 red DIP switch mode',
        guidance: 'Disconnect CH347, flip the red DIP switch to the required mode, reconnect USB, and re-scan.',
      };
    case 'adapter_busy':
      return {
        headline: 'Adapter busy with another operation',
        guidance: 'Wait for the current operation holding the WCH (1a86) or UART lock to finish.',
      };
    case 'adapter_permission':
      return {
        headline: 'USB or serial permission denied',
        guidance: 'Verify plugdev/dialout group membership and udev rules for the Waveshare adapters.',
      };
    case 'adapter_driver_bound':
      return {
        headline: 'Kernel driver is claiming the adapter interface',
        guidance: 'Ensure libusb can claim the CH347 SPI/JTAG interface or check active DIP mode.',
      };
    case 'write_not_permitted':
      return {
        headline: 'Write capability not armed at startup',
        guidance: 'Restart bench-panel with --allow-writes and the required --write-capabilities to permit this action.',
      };
    case 'sandbox_unavailable':
      return {
        headline: 'bwrap sandbox unavailable (fail-closed)',
        guidance: 'Verify bubblewrap is installed and kernel user namespaces are permitted.',
      };
    case 'sandbox_timeout':
      return {
        headline: 'Sandboxed Python script timed out',
        guidance: 'Narrow the input slice or raise timeout_sec within allowed bounds.',
      };
    case 'ghidra_unavailable':
      return {
        headline: 'Headless Ghidra not found',
        guidance: 'Install Ghidra 11.x/12.x at /opt/ghidra or set GHIDRA_INSTALL_DIR.',
      };
    case 'ghidra_program_not_loaded':
      return {
        headline: 'Ghidra program session expired',
        guidance: 'Re-open the binary with re_open_binary to reload its cached project.',
      };
    case 'ghidra_error':
      return {
        headline: 'Headless Ghidra operation failed',
        guidance: 'Check heap/analysis options or try analyze=false for instant import of large monolithic images.',
      };
    case 'approval_denied':
      return {
        headline: 'Denied in Co-Pilot Gate',
        guidance: 'The human operator denied this destructive MCP request before forwarding to hardware.',
      };
    case 'approval_timeout':
      return {
        headline: 'Co-Pilot Gate timed out (fail-closed)',
        guidance: 'No operator approved the request within the startup timeout window.',
      };
    case 'approval_cancelled':
      return {
        headline: 'Co-Pilot Gate approval cancelled before execution',
        guidance: 'The MCP request was cancelled (client disconnect, cancellation notice, session close, bridge reconnect, or panel shutdown) before approval.',
      };
    case 'can_protocol_error':
      return {
        headline: 'CAN / ISO-TP protocol error',
        guidance: 'Check CAN bitrate, framing mode, and ECU addressing (multi-frame UDS requires physical IDs).',
      };
    case 'tool_input_error':
      return {
        headline: 'Invalid tool parameters rejected',
        guidance: 'Check argument bounds and types in the Raw JSON view.',
      };
    case 'spectator_locked':
      return {
        headline: 'Spectator Lock is active',
        guidance: 'Switch to Manual mode in the top bar to run hardware or analysis tools from the web UI.',
      };
    case 'untrusted_host':
      return {
        headline: 'Untrusted Host header refused',
        guidance: 'Access the panel via localhost, a LAN IP literal, or add the custom hostname with --allowed-hosts.',
      };
    case 'observer_mode':
      return {
        headline: 'Panel is running in read-only Observer Mode',
        guidance: 'Another MCP process owns the workspace audit lock. Use Reconnect once it exits.',
      };
    case 'analysis_error':
      return {
        headline: 'Analysis companion operation failed',
        guidance: 'Verify bench-analysis-mcp is connected in Bench Info or retry after checking arguments.',
      };
    default:
      return {
        headline: code ? code.replaceAll('_', ' ') : 'Tool invocation failed',
        guidance: null,
      };
  }
}

function domainLabel(domain: WorkflowDomain): string {
  switch (domain) {
    case 'uart':
      return 'UART / Modbus';
    case 'can':
      return 'CAN / UDS';
    case 'spi':
      return 'SPI Flash';
    case 'jtag':
      return 'JTAG / SWD';
    case 'triage':
      return 'Firmware Triage';
    case 'ghidra':
      return 'Ghidra RE';
    case 'sandbox':
      return 'Python Sandbox';
    default:
      return 'Bench';
  }
}

export function domainTone(domain: WorkflowDomain): MetricTone {
  switch (domain) {
    case 'uart':
      return 'cyan';
    case 'can':
      return 'emerald';
    case 'spi':
      return 'amber';
    case 'jtag':
      return 'amber';
    case 'ghidra':
      return 'violet';
    case 'triage':
      return 'cyan';
    case 'sandbox':
      return 'violet';
    default:
      return '';
  }
}

function inferDomain(tool: string): WorkflowDomain {
  if (tool === 'capture_serial' || tool === 'write_serial' || tool === 'estimate_uart_baud' || tool === 'modbus_rtu_poll') {
    return 'uart';
  }
  if (tool === 'listen_can' || tool === 'send_can_frames' || tool === 'uds_request' || tool === 'uds_sweep_dids') {
    return 'can';
  }
  if (tool === 'probe_spi_flash' || tool === 'dump_spi_flash_verified' || tool === 'write_spi_flash_verified' || tool === 'erase_spi_flash_chip') {
    return 'spi';
  }
  if (tool === 'jtag_probe_and_dump' || tool === 'jtag_write_image' || tool === 'control_jtag_target') {
    return 'jtag';
  }
  if (tool.startsWith('re_')) {
    return 'ghidra';
  }
  if (tool === 'run_analysis_python') {
    return 'sandbox';
  }
  if (
    tool === 'inspect_binary_headers' ||
    tool === 'scan_entropy' ||
    tool === 'extract_binary_strings' ||
    tool === 'read_binary_slice' ||
    tool === 'unpack_firmware_signatures' ||
    tool === 'diff_workspace_binaries' ||
    tool === 'diff_can_logs' ||
    tool === 'reconstruct_binary_dump' ||
    tool === 'list_workspace_files' ||
    tool === 'read_workspace_text'
  ) {
    return 'triage';
  }
  return 'bench';
}

function domainToTab(domain: WorkflowDomain): TabId {
  switch (domain) {
    case 'uart':
      return 'uart';
    case 'can':
      return 'can';
    case 'spi':
      return 'spi';
    case 'jtag':
      return 'jtag';
    case 'ghidra':
    case 'triage':
    case 'sandbox':
      return 'analysis';
    default:
      return 'live';
  }
}

const tabLabel: Record<TabId, string> = {
  live: 'Live Feed',
  uart: 'UART',
  can: 'CAN',
  spi: 'SPI',
  jtag: 'JTAG',
  analysis: 'Analysis',
  artifacts: 'Artifacts',
  audit: 'Audit',
};

export function narrateOperation(op: ActiveOperation, workspaceDir?: string): ActiveNarration {
  const args = asRec(op.arguments) ?? {};
  const domain = inferDomain(op.tool);
  const handoffTab = domainToTab(domain);

  switch (op.tool) {
    case 'write_serial': {
      const target = str(args.device_alias_or_port) || 'UART';
      const encoding = str(args.encoding) || 'utf8';
      const payload = str(args.payload);
      const preview = encoding === 'hex' ? `${Math.floor(payload.replace(/\s+/g, '').length / 2)} hex B` : `"${clipText(payload, 28)}"`;
      const rb = num(args.read_back_sec);
      return {
        headline: `Sending ${preview} to ${target}${rb && rb > 0 ? ` (reading up to ${rb}s)` : ''}`,
        targetLabel: target,
        domain,
        busBadge: 'TX → UART',
        busTone: 'amber',
        handoffTab,
      };
    }
    case 'capture_serial': {
      const target = str(args.device_alias_or_port) || 'UART';
      const baud = num(args.baudrate);
      const dur = num(args.duration_sec);
      return {
        headline: `Capturing UART on ${target}${baud ? ` @ ${baud} baud` : ''}${dur ? ` (${dur}s max)` : ''}`,
        targetLabel: target,
        domain,
        busBadge: 'RX ← UART',
        busTone: 'cyan',
        handoffTab,
      };
    }
    case 'estimate_uart_baud': {
      const target = str(args.device_alias_or_port) || 'UART';
      return {
        headline: `Auto-probing UART baud rates on ${target}`,
        targetLabel: target,
        domain,
        busBadge: 'BAUD SCAN',
        busTone: 'cyan',
        handoffTab,
      };
    }
    case 'modbus_rtu_poll': {
      const slave = num(args.slave_id);
      const fc = num(args.function_code);
      const addr = num(args.start_address);
      const target = str(args.device_alias_or_port) || 'RS485';
      const fcLabel = fc !== null ? `FC 0x${fc.toString(16).padStart(2, '0').toUpperCase()}` : 'FC ?';
      return {
        headline: `Polling Modbus slave ${slave ?? '?'} (${fcLabel}${addr !== null ? ` @ ${addr}` : ''})`,
        targetLabel: target,
        domain,
        busBadge: 'MODBUS',
        busTone: 'amber',
        handoffTab,
      };
    }
    case 'listen_can': {
      const br = num(args.can_bitrate);
      const dur = num(args.duration_sec);
      return {
        headline: `Listening on CAN bus${br ? ` @ ${friendlyBaud(br)}` : ''} (silent requested${dur ? `, ${dur}s` : ''})`,
        targetLabel: str(args.device_alias_or_port) || 'waveshare_can_a',
        domain,
        busBadge: 'RX ← CAN',
        busTone: 'emerald',
        handoffTab,
      };
    }
    case 'send_can_frames': {
      const frames = Array.isArray(args.frames) ? args.frames.length : 0;
      const br = num(args.can_bitrate);
      return {
        headline: `Transmitting ${frames > 0 ? `${frames} ` : ''}CAN frame${frames === 1 ? '' : 's'}${br ? ` @ ${friendlyBaud(br)}` : ''}`,
        targetLabel: str(args.device_alias_or_port) || 'waveshare_can_a',
        domain,
        busBadge: 'TX → CAN',
        busTone: 'amber',
        handoffTab,
      };
    }
    case 'uds_request': {
      const sid = str(args.service_id);
      const txId = str(args.tx_id);
      return {
        headline: `Sending UDS request ${sid ? `SID ${sid}` : ''}${txId ? ` to ${txId}` : ''}`.trim(),
        targetLabel: txId || 'waveshare_can_a',
        domain,
        busBadge: 'UDS TX/RX',
        busTone: 'amber',
        handoffTab,
      };
    }
    case 'uds_sweep_dids': {
      const txId = str(args.tx_id) || '0x7E0';
      const startDid = str(args.start_did);
      const endDid = str(args.end_did);
      const count = Array.isArray(args.dids) ? args.dids.length : 0;
      const scope = startDid && endDid ? `${startDid}–${endDid}` : count ? `${count} DIDs` : 'DIDs';
      return {
        headline: `Sweeping UDS 0x22 ${scope} on ${txId}`,
        targetLabel: txId,
        domain,
        busBadge: 'UDS SWEEP',
        busTone: 'amber',
        handoffTab,
      };
    }
    case 'probe_spi_flash': {
      const spd = str(args.spispeed) || '1.875M';
      return {
        headline: `Probing SPI flash chip @ ${spd}`,
        targetLabel: 'ch347_spi',
        domain,
        busBadge: 'PROBE SPI',
        busTone: 'cyan',
        handoffTab,
      };
    }
    case 'dump_spi_flash_verified':
      return {
        headline: `Dumping SPI flash with dual-read SHA verification`,
        targetLabel: str(args.chip_name) || 'ch347_spi',
        domain,
        busBadge: 'RX ← SPI',
        busTone: 'amber',
        handoffTab,
      };
    case 'write_spi_flash_verified':
      return {
        headline: `Programming SPI flash (${baseName(str(args.image_path)) || 'image'}) with backup & verify`,
        targetLabel: str(args.chip_name) || 'ch347_spi',
        domain,
        busBadge: 'TX → SPI',
        busTone: 'crimson',
        handoffTab,
      };
    case 'erase_spi_flash_chip': {
      const chip = str(args.chip_name);
      return {
        headline: chip ? `Erasing SPI flash chip ${chip}` : 'Erasing SPI flash chip',
        targetLabel: chip || 'ch347_spi',
        domain,
        busBadge: 'ERASE SPI',
        busTone: 'crimson',
        handoffTab,
      };
    }
    case 'jtag_probe_and_dump': {
      const mode = str(args.mode) || 'probe_only';
      const targetCfg = str(args.target_cfg);
      return {
        headline: mode === 'dump_memory' ? `Dumping target memory over JTAG/SWD` : `Probing JTAG/SWD${targetCfg ? ` (${baseName(targetCfg)})` : ''}`,
        targetLabel: targetCfg ? baseName(targetCfg) : 'ch347_jtag',
        domain,
        busBadge: mode === 'dump_memory' ? 'RX ← JTAG' : 'PROBE JTAG',
        busTone: 'cyan',
        handoffTab,
      };
    }
    case 'control_jtag_target':
      return {
        headline: `Running JTAG target action: ${str(args.action) || 'control'}`,
        targetLabel: baseName(str(args.target_cfg)) || 'ch347_jtag',
        domain,
        busBadge: 'JTAG CTRL',
        busTone: 'amber',
        handoffTab,
      };
    case 'jtag_write_image':
      return {
        headline: `Writing ${baseName(str(args.image_path)) || 'image'} via JTAG (${str(args.target_mode || args.mode) || 'write'})`,
        targetLabel: baseName(str(args.target_cfg)) || 'ch347_jtag',
        domain,
        busBadge: 'TX → JTAG',
        busTone: 'crimson',
        handoffTab,
      };
    case 'list_hardware':
      return {
        headline: 'Scanning USB bench adapters & host toolchains',
        targetLabel: 'USB bench',
        domain: 'bench',
        busBadge: 'USB CENSUS',
        busTone: 'cyan',
        handoffTab: 'live',
      };
    case 'resource:bench://config':
      return {
        headline: 'Reading live bench configuration & policy',
        targetLabel: 'bench://config',
        domain: 'bench',
        busBadge: 'CONFIG',
        busTone: 'cyan',
        handoffTab: 'analysis',
      };
    case 'list_workspace_files': {
      const prefix = str(args.prefix);
      const glob = str(args.glob);
      return {
        headline: `Listing workspace files${prefix ? ` in ${prefix}` : ''}${glob ? ` (${glob})` : ''}`,
        targetLabel: prefix || 'workspace',
        domain,
        busBadge: 'WORKSPACE',
        busTone: 'cyan',
        handoffTab: 'artifacts',
      };
    }
    case 'read_workspace_text': {
      const p = shortPath(str(args.path), workspaceDir);
      return {
        headline: `Reading text from ${p || 'file'}`,
        targetLabel: p || 'workspace',
        domain,
        busBadge: 'TEXT READ',
        busTone: 'cyan',
        handoffTab: 'artifacts',
      };
    }
    case 'inspect_binary_headers': {
      const p = shortPath(str(args.path), workspaceDir);
      return {
        headline: `Inspecting headers & signatures of ${p || 'binary'}`,
        targetLabel: p || 'binary',
        domain,
        busBadge: 'TRIAGE',
        busTone: 'cyan',
        handoffTab,
      };
    }
    case 'scan_entropy': {
      const p = shortPath(str(args.path), workspaceDir);
      return {
        headline: `Scanning Shannon entropy of ${p || 'binary'}`,
        targetLabel: p || 'binary',
        domain,
        busBadge: 'ENTROPY',
        busTone: 'cyan',
        handoffTab,
      };
    }
    case 'extract_binary_strings': {
      const p = shortPath(str(args.path), workspaceDir);
      const needle = str(args.filter_substring);
      return {
        headline: needle ? `Searching "${clipText(needle, 24)}" in ${p || 'binary'}` : `Extracting strings from ${p || 'binary'}`,
        targetLabel: p || 'binary',
        domain,
        busBadge: 'STRINGS',
        busTone: 'cyan',
        handoffTab,
      };
    }
    case 'read_binary_slice': {
      const p = shortPath(str(args.path), workspaceDir);
      const off = num(args.offset);
      return {
        headline: `Reading hex slice of ${p || 'binary'}${off !== null ? ` @ 0x${off.toString(16)}` : ''}`,
        targetLabel: p || 'binary',
        domain,
        busBadge: 'HEX SLICE',
        busTone: 'cyan',
        handoffTab: 'artifacts',
      };
    }
    case 'unpack_firmware_signatures': {
      const p = shortPath(str(args.path), workspaceDir);
      return {
        headline: `Unpacking firmware payloads from ${p || 'binary'} in bwrap`,
        targetLabel: p || 'binary',
        domain,
        busBadge: 'BINWALK',
        busTone: 'violet',
        handoffTab,
      };
    }
    case 'diff_workspace_binaries': {
      const a = baseName(str(args.path_a)) || 'A';
      const b = baseName(str(args.path_b)) || 'B';
      return {
        headline: `Diffing ${a} vs ${b}`,
        targetLabel: `${a} ↔ ${b}`,
        domain,
        busBadge: 'BIN DIFF',
        busTone: 'cyan',
        handoffTab: 'artifacts',
      };
    }
    case 'diff_can_logs': {
      const base = baseName(str(args.baseline_path)) || 'baseline';
      const act = baseName(str(args.action_path)) || 'action';
      return {
        headline: `Analyzing CAN A/B diff (${base} vs ${act})`,
        targetLabel: `${base} ↔ ${act}`,
        domain,
        busBadge: 'CAN DIFF',
        busTone: 'emerald',
        handoffTab: 'can',
      };
    }
    case 'reconstruct_binary_dump': {
      const p = shortPath(str(args.path), workspaceDir);
      const fmt = str(args.format) || 'auto';
      return {
        headline: `Reconstructing binary from ${p || 'dump'} (${fmt})`,
        targetLabel: p || 'dump',
        domain,
        busBadge: 'RECONSTRUCT',
        busTone: 'cyan',
        handoffTab: 'analysis',
      };
    }
    case 'run_analysis_python': {
      const rawInputs = Array.isArray(args.input_files) ? args.input_files : [];
      const inputs = rawInputs.map((x) => baseName(str(x))).filter(Boolean);
      const target = inputs.length === 1 ? inputs[0] : inputs.length > 1 ? `${inputs.length} files` : 'sandbox';
      return {
        headline: `Running sandboxed Python script on ${target}`,
        targetLabel: target,
        domain,
        busBadge: 'BWRAP PY',
        busTone: 'violet',
        handoffTab,
      };
    }
    case 're_list_languages': {
      const q = str(args.query);
      return {
        headline: q ? `Searching Ghidra architectures matching "${q}"` : 'Listing Ghidra SLEIGH architectures',
        targetLabel: q || 'Ghidra SLEIGH',
        domain,
        busBadge: 'GHIDRA',
        busTone: 'violet',
        handoffTab,
      };
    }
    case 're_open_binary': {
      const p = shortPath(str(args.path), workspaceDir);
      const lang = str(args.language_id);
      const noAnalyze = args.analyze === false;
      return {
        headline: `${noAnalyze ? 'Importing' : 'Opening & analyzing'} ${p || 'binary'} in Ghidra${lang ? ` (${lang})` : ''}`,
        targetLabel: p || 'Ghidra',
        domain,
        busBadge: 'GHIDRA OPEN',
        busTone: 'violet',
        handoffTab,
      };
    }
    case 're_list_functions': {
      const nf = str(args.name_filter);
      return {
        headline: nf ? `Listing Ghidra functions matching "${clipText(nf, 24)}"` : 'Listing functions in Ghidra project',
        targetLabel: str(args.program_id).slice(0, 12) || 'Ghidra',
        domain,
        busBadge: 'GHIDRA',
        busTone: 'violet',
        handoffTab,
      };
    }
    case 're_get_xrefs': {
      const t = str(args.address_or_name);
      return {
        headline: `Tracing cross-references for ${t || 'symbol'}`,
        targetLabel: t || 'Ghidra',
        domain,
        busBadge: 'GHIDRA XREF',
        busTone: 'violet',
        handoffTab,
      };
    }
    case 're_decompile_function': {
      const t = str(args.address_or_name);
      return {
        headline: `Decompiling ${t || 'function'} to C pseudocode`,
        targetLabel: t || 'Ghidra',
        domain,
        busBadge: 'DECOMPILE',
        busTone: 'violet',
        handoffTab,
      };
    }
    case 're_disassemble_function': {
      const t = str(args.address_or_name);
      return {
        headline: `Disassembling ${t || 'function'} instructions`,
        targetLabel: t || 'Ghidra',
        domain,
        busBadge: 'DISASM',
        busTone: 'violet',
        handoffTab,
      };
    }
    case 're_get_strings_xrefs': {
      const q = str(args.filter_substring);
      return {
        headline: q ? `Searching Ghidra string xrefs for "${clipText(q, 24)}"` : 'Searching Ghidra string xrefs',
        targetLabel: q || 'Ghidra',
        domain,
        busBadge: 'GHIDRA STR',
        busTone: 'violet',
        handoffTab,
      };
    }
    case 're_annotate_function': {
      const newName = str(args.new_name);
      const target = str(args.address_or_name) || 'function';
      return {
        headline: newName ? `Renaming ${target} → ${newName} in Ghidra` : `Saving comment on ${target} in Ghidra`,
        targetLabel: newName || target,
        domain,
        busBadge: 'ANNOTATE',
        busTone: 'violet',
        handoffTab,
      };
    }
    case 're_label_address': {
      const label = str(args.label);
      const addr = str(args.address);
      return {
        headline: `Labeling ${addr || 'address'} as ${label || 'symbol'} in Ghidra`,
        targetLabel: label || addr || 'Ghidra',
        domain,
        busBadge: 'LABEL',
        busTone: 'violet',
        handoffTab,
      };
    }
    case 're_define_struct': {
      const name = str(args.name);
      return {
        headline: `Defining struct ${name || 'type'} in Ghidra`,
        targetLabel: name || 'Ghidra',
        domain,
        busBadge: 'STRUCT',
        busTone: 'violet',
        handoffTab,
      };
    }
    case 're_retype_function': {
      const target = str(args.address_or_name);
      return {
        headline: `Retyping ${target || 'function'} signature in Ghidra`,
        targetLabel: target || 'Ghidra',
        domain,
        busBadge: 'RETYPE',
        busTone: 'violet',
        handoffTab,
      };
    }
    case 're_define_function': {
      const addr = str(args.address);
      const name = str(args.name);
      return {
        headline: `Defining function${name ? ` ${name}` : ''} at ${addr || 'address'} in Ghidra`,
        targetLabel: name || addr || 'Ghidra',
        domain,
        busBadge: 'DEFINE FN',
        busTone: 'violet',
        handoffTab,
      };
    }
    case 're_read_memory': {
      const addr = str(args.address);
      const len = num(args.length);
      return {
        headline: `Reading ${len ? `${len} B` : 'memory'} at ${addr || 'address'} in Ghidra`,
        targetLabel: addr || 'Ghidra',
        domain,
        busBadge: 'READ MEM',
        busTone: 'violet',
        handoffTab,
      };
    }
    case 're_search_bytes': {
      const pat = str(args.pattern_hex);
      return {
        headline: `Searching Ghidra memory for ${clipText(pat || 'pattern', 28)}`,
        targetLabel: clipText(pat || 'Ghidra', 20),
        domain,
        busBadge: 'SEARCH HEX',
        busTone: 'violet',
        handoffTab,
      };
    }
    case 're_analyze_range': {
      const start = str(args.start_address);
      const len = num(args.length);
      return {
        headline: `Analyzing Ghidra range from ${start || 'address'}${len ? ` (${formatBytes(len)})` : ''}`,
        targetLabel: start || 'Ghidra',
        domain,
        busBadge: 'ANALYZE',
        busTone: 'violet',
        handoffTab,
      };
    }
    default:
      return {
        headline: op.summary || `Running ${op.tool}`,
        targetLabel: op.adapter_group !== 'none' ? op.adapter_group : op.tool,
        domain,
        busBadge: op.adapter_group !== 'none' ? op.adapter_group.toUpperCase() : 'ACTIVE',
        busTone: 'cyan',
        handoffTab,
      };
  }
}

const activityNarrationCache = new WeakMap<ActivityEntry, { wsDir: string; value: ActivityNarration }>();

export function narrateActivity(entry: ActivityEntry, workspaceDir?: string): ActivityNarration {
  const wsKey = workspaceDir || '';
  const cached = activityNarrationCache.get(entry);
  if (cached && cached.wsDir === wsKey) return cached.value;

  const args = asRec(entry.arguments) ?? {};
  const res = asRec(entry.result) ?? {};
  const domain = inferDomain(entry.tool);
  let handoffTab = domainToTab(domain);
  const errDesc = !entry.ok ? describeErrorCode(entry.error_code) : null;

  const baseTarget = (): string => {
    if (str(res.path)) return shortPath(str(res.path), workspaceDir);
    if (str(res.source_path)) return shortPath(str(res.source_path), workspaceDir);
    if (str(args.path)) return shortPath(str(args.path), workspaceDir);
    if (str(args.device_alias_or_port)) return str(args.device_alias_or_port);
    if (str(res.port)) return baseName(str(res.port));
    return domainLabel(domain);
  };

  let headline = entry.summary || entry.tool;
  let detail: string | null = null;
  let targetLabel = baseTarget();
  const metrics: StepMetric[] = [];
  let episodeKey = `${domain}:${targetLabel}`;
  let episodeTitle = domainLabel(domain);
  let episodeSubtitle = targetLabel;
  let handoffLabel = `Open ${domainLabel(domain)}`;
  let handoffArtifact: string | undefined = entry.artifact_paths?.[0];

  const pathA = entry.tool === 'diff_workspace_binaries' ? str(res.path_a) || str(args.path_a) : '';
  const pathB = entry.tool === 'diff_workspace_binaries' ? str(res.path_b) || str(args.path_b) : '';
  const handoffDiff = pathA && pathB
    ? { pathA, pathB, padByte: res.pad_byte === null ? null : num(res.pad_byte) ?? num(args.pad_byte) }
    : undefined;

  if (!entry.ok) {
    const active = narrateOperation(
      {
        op_id: entry.op_id,
        tool: entry.tool,
        source: entry.source,
        adapter_group: entry.adapter_group,
        started_at: entry.started_at,
        elapsed_ms: entry.duration_ms,
        summary: entry.summary,
        arguments: entry.arguments,
      },
      workspaceDir,
    );
    headline = `${errDesc?.headline ?? 'Failed'}: ${active.headline}`;
    detail = entry.error_message || null;
    targetLabel = active.targetLabel;
    handoffTab = active.handoffTab;
    handoffLabel = `Open ${tabLabel[handoffTab]}`;
    episodeKey = `${domain}:${targetLabel}`;
    episodeTitle = domainLabel(domain);
    episodeSubtitle = targetLabel;
    if (entry.error_code) {
      metrics.push({ label: entry.error_code, tone: 'crimson' });
    }
  } else {
    switch (entry.tool) {
      case 'write_serial': {
        const alias = str(args.device_alias_or_port) || 'UART';
        const encoding = str(args.encoding) || 'utf8';
        const payload = str(args.payload);
        const sentLabel =
          encoding === 'hex'
            ? `${num(res.bytes_written) ?? 0} hex B`
            : `"${clipText(payload, 34)}"`;
        const rxBytes = num(res.read_back_bytes) ?? 0;
        const stopReason = str(res.read_back_stop_reason);
        headline =
          rxBytes > 0
            ? `Sent ${sentLabel} to ${alias} · received ${formatBytes(rxBytes)}`
            : `Sent ${sentLabel} to ${alias}`;
        if (stopReason) {
          detail = `Read-back ended: ${friendlyStopReason(stopReason)}`;
          metrics.push({ label: friendlyStopReason(stopReason), tone: stopReason === 'regex_match' ? 'emerald' : 'cyan' });
        }
        if (rxBytes > 0) metrics.push({ label: `RX ${formatBytes(rxBytes)}`, tone: 'cyan' });
        if (res.read_back_capture_truncated === true) metrics.push({ label: 'truncated', tone: 'amber' });
        targetLabel = alias;
        episodeKey = `uart:${alias}`;
        episodeTitle = 'UART Console';
        episodeSubtitle = alias;
        handoffLabel = 'Take Over in UART';
        break;
      }

      case 'capture_serial': {
        const alias = str(args.device_alias_or_port) || baseName(str(res.port)) || 'UART';
        const rxBytes = num(res.bytes_captured) ?? 0;
        const baud = num(res.baudrate);
        const stopReason = str(res.stop_reason);
        headline = `Captured ${formatBytes(rxBytes)} from ${alias}${baud ? ` @ ${baud} baud` : ''}`;
        if (stopReason) metrics.push({ label: friendlyStopReason(stopReason), tone: stopReason === 'regex_match' ? 'emerald' : '' });
        if (res.capture_truncated === true) metrics.push({ label: 'byte cap', tone: 'amber' });
        targetLabel = alias;
        episodeKey = `uart:${alias}`;
        episodeTitle = 'UART Console';
        episodeSubtitle = alias;
        handoffLabel = 'Open in UART';
        break;
      }

      case 'estimate_uart_baud': {
        const alias = str(args.device_alias_or_port) || 'UART';
        const best = num(res.best_baud);
        headline = best ? `Detected ${best} baud on ${alias}` : `Baud scan on ${alias} found no clear text rate`;
        if (best) metrics.push({ label: `${best} baud`, tone: 'emerald' });
        targetLabel = alias;
        episodeKey = `uart:${alias}`;
        episodeTitle = 'UART Console';
        episodeSubtitle = alias;
        handoffLabel = 'Open in UART';
        break;
      }

      case 'modbus_rtu_poll': {
        const slave = num(res.slave_id) ?? num(args.slave_id);
        const fc = num(res.function_code) ?? num(args.function_code);
        const start = num(res.start_address) ?? num(args.start_address);
        const vals = Array.isArray(res.values) ? res.values : [];
        const exc = res.exception_code;
        const fcLabel = fc !== null ? `FC 0x${fc.toString(16).padStart(2, '0').toUpperCase()}` : 'FC ?';
        headline =
          exc !== null && exc !== undefined
            ? `Modbus slave ${slave ?? '?'} returned exception ${String(exc)}${str(res.exception_name) ? ` (${str(res.exception_name)})` : ''}`
            : `Polled Modbus slave ${slave ?? '?'} ${fcLabel}${start !== null ? ` @ ${start}` : ''} · ${vals.length} value${vals.length === 1 ? '' : 's'}`;
        if (typeof res.crc_valid === 'boolean') {
          metrics.push({ label: res.crc_valid ? 'CRC OK' : 'CRC BAD', tone: res.crc_valid ? 'emerald' : 'crimson' });
        }
        if (res.echo_stripped) metrics.push({ label: 'echo stripped', tone: 'cyan' });
        targetLabel = str(args.device_alias_or_port) || 'isolated_multibus';
        episodeKey = `uart:${targetLabel}`;
        episodeTitle = 'Modbus RTU';
        episodeSubtitle = targetLabel;
        handoffLabel = 'Open in UART / Modbus';
        break;
      }

      case 'listen_can': {
        const br = num(res.bitrate) ?? num(args.can_bitrate);
        const total = num(res.total_frames) ?? 0;
        const ids = Array.isArray(res.unique_arbitration_ids) ? res.unique_arbitration_ids.length : 0;
        const idsAreLowerBound = res.ids_truncated === true || ids >= 256 || entry.result_truncated === true;
        const idLabel = idsAreLowerBound ? `≥${ids} IDs` : `${ids} ID${ids === 1 ? '' : 's'}`;
        headline = `Monitored CAN${br ? ` ${friendlyBaud(br)}` : ''} (silent requested) · ${total} frame${total === 1 ? '' : 's'} across ${idLabel}`;
        metrics.push({ label: `${total} frames`, tone: total > 0 ? 'emerald' : '' });
        metrics.push({ label: idLabel, tone: 'cyan' });
        targetLabel = str(args.device_alias_or_port) || 'waveshare_can_a';
        episodeKey = `can:${targetLabel}`;
        episodeTitle = 'CAN Bus';
        episodeSubtitle = `${targetLabel}${br ? ` · ${friendlyBaud(br)}` : ''}`;
        handoffLabel = 'Open in CAN Viewer';
        break;
      }

      case 'send_can_frames': {
        const br = num(res.bitrate) ?? num(args.can_bitrate);
        const count = num(res.frames_submitted) ?? 0;
        headline = `Submitted ${count} CAN frame${count === 1 ? '' : 's'}${br ? ` @ ${friendlyBaud(br)}` : ''}`;
        metrics.push({ label: `${count} TX`, tone: 'amber' });
        if (typeof res.adapter_restored_silent === 'boolean') {
          metrics.push({
            label: res.adapter_restored_silent ? 'silent restore queued (unconfirmed)' : 'silent restore command failed',
            tone: res.adapter_restored_silent ? 'amber' : 'crimson',
          });
        }
        targetLabel = str(args.device_alias_or_port) || 'waveshare_can_a';
        episodeKey = `can:${targetLabel}`;
        episodeTitle = 'CAN Bus';
        episodeSubtitle = targetLabel;
        handoffLabel = 'Open in CAN / UDS';
        break;
      }

      case 'uds_request': {
        const sid = str(res.service_id || args.service_id);
        const txId = str(res.tx_id || args.tx_id);
        const rxId = str(res.rx_id || args.rx_id);
        const route = txId || rxId ? ` (${txId || '?'} → ${rxId || '?'})` : '';
        const pos = res.positive_response === true;
        headline = pos
          ? `UDS${sid ? ` ${sid}` : ''}${route} succeeded`
          : `UDS${sid ? ` ${sid}` : ''}${route} rejected: NRC ${str(res.nrc_code)} ${str(res.nrc_name)}`.trim();
        metrics.push({ label: pos ? 'Positive' : `NRC ${str(res.nrc_code)}`.trim(), tone: pos ? 'emerald' : 'crimson' });
        targetLabel = txId || 'waveshare_can_a';
        episodeKey = `can:${str(args.device_alias_or_port) || 'waveshare_can_a'}`;
        episodeTitle = 'CAN / UDS Diagnostics';
        episodeSubtitle = txId || rxId ? `${txId || '?'} ↔ ${rxId || '?'}` : targetLabel;
        handoffLabel = 'Open in CAN / UDS';
        break;
      }

      case 'uds_sweep_dids': {
        const txId = str(res.tx_id || args.tx_id) || '0x7E0';
        const attempted = num(res.dids_attempted) ?? 0;
        const pos = num(res.positive_count) ?? 0;
        const nrc = num(res.nrc_count) ?? 0;
        headline = `Swept ${attempted} UDS 0x22 DID${attempted === 1 ? '' : 's'} on ${txId} · ${pos} positive, ${nrc} NRC`;
        metrics.push({ label: `${pos} positive`, tone: pos > 0 ? 'emerald' : '' });
        if (nrc > 0) metrics.push({ label: `${nrc} NRC`, tone: 'amber' });
        if (res.aborted_early === true) metrics.push({ label: 'aborted early', tone: 'crimson' });
        targetLabel = txId;
        episodeKey = `can:${str(args.device_alias_or_port) || 'waveshare_can_a'}`;
        episodeTitle = 'CAN / UDS Diagnostics';
        episodeSubtitle = `${txId} DID Sweep`;
        handoffLabel = 'Open in CAN / UDS';
        break;
      }

      case 'probe_spi_flash': {
        const chips = Array.isArray(res.detected_chips) ? res.detected_chips : [];
        const first = asRec(chips[0]);
        headline =
          chips.length === 1 && first
            ? `Detected SPI flash ${str(first.vendor)} ${str(first.model)}${first.size_kb ? ` (${first.size_kb} KiB)` : ''}`
            : `Probed SPI flash · ${chips.length} candidate${chips.length === 1 ? '' : 's'}`;
        if (str(res.spispeed)) metrics.push({ label: str(res.spispeed), tone: 'cyan' });
        targetLabel = 'ch347_spi';
        episodeKey = 'spi:ch347_spi';
        episodeTitle = 'SPI Flash';
        episodeSubtitle = 'CH347 SPI';
        handoffLabel = 'Open in SPI Flash';
        break;
      }

      case 'dump_spi_flash_verified': {
        const size = num(res.size_bytes) ?? 0;
        const ok = res.verified === true;
        headline = `Dumped ${formatBytes(size)} from SPI flash · ${ok ? 'dual-read SHA matched' : 'verification mismatch'}`;
        metrics.push({ label: ok ? 'SHA verified' : 'mismatch', tone: ok ? 'emerald' : 'crimson' });
        targetLabel = str(args.chip_name) || 'ch347_spi';
        episodeKey = 'spi:ch347_spi';
        episodeTitle = 'SPI Flash';
        episodeSubtitle = targetLabel;
        handoffLabel = 'Open in SPI Flash';
        break;
      }

      case 'write_spi_flash_verified': {
        const ok = res.verified === true;
        const img = baseName(str(res.image_path || args.image_path)) || 'image';
        headline = `Programmed SPI flash (${img}) · ${ok ? 'readback verified' : 'verify failed'}`;
        metrics.push({ label: ok ? 'Verified' : 'Failed', tone: ok ? 'emerald' : 'crimson' });
        targetLabel = str(args.chip_name) || 'ch347_spi';
        episodeKey = 'spi:ch347_spi';
        episodeTitle = 'SPI Flash';
        episodeSubtitle = targetLabel;
        handoffLabel = 'Open in SPI Flash';
        break;
      }

      case 'erase_spi_flash_chip': {
        const ok = res.blank_verified === true;
        const chip = str(args.chip_name);
        headline = `Erased SPI flash${chip ? ` ${chip}` : ''} · ${ok ? 'blank 0xFF verified' : 'blank check failed'}`;
        metrics.push({ label: ok ? 'Blank 0xFF' : 'Verify failed', tone: ok ? 'emerald' : 'crimson' });
        targetLabel = chip || 'ch347_spi';
        episodeKey = 'spi:ch347_spi';
        episodeTitle = 'SPI Flash';
        episodeSubtitle = targetLabel;
        handoffLabel = 'Open in SPI Flash';
        break;
      }

      case 'jtag_probe_and_dump':
      case 'control_jtag_target':
      case 'jtag_write_image': {
        const taps = Array.isArray(res.tap_ids) ? res.tap_ids : [];
        if (entry.tool === 'control_jtag_target') {
          headline = `JTAG target action "${str(res.action || args.action) || 'control'}" completed`;
        } else if (entry.tool === 'jtag_write_image') {
          const img = baseName(str(args.image_path)) || 'image';
          headline = `Wrote ${img} over JTAG/SWD (${str(res.target_mode || args.target_mode) || 'write'})`;
        } else if (str(res.mode || args.mode) === 'dump_memory') {
          headline = `Dumped target memory over JTAG/SWD`;
        } else {
          headline = taps.length > 0 ? `Probed JTAG/SWD · found ${taps.length} TAP ID${taps.length === 1 ? '' : 's'}` : 'Checked JTAG/SWD adapter configuration';
        }
        if (res.target_left_halted === true) metrics.push({ label: 'halted', tone: 'amber' });
        targetLabel = baseName(str(args.target_cfg)) || 'ch347_jtag';
        episodeKey = 'jtag:ch347_jtag';
        episodeTitle = 'JTAG / SWD';
        episodeSubtitle = targetLabel;
        handoffLabel = 'Open in JTAG / SWD';
        break;
      }

      case 'list_hardware': {
        const devs = Array.isArray(res.devices) ? res.devices : [];
        const ready = devs.filter((d) => {
          const st = str(asRec(d)?.status).toLowerCase();
          return st === 'ready' || st === 'attached' || st === 'connected';
        }).length;
        headline = `Scanned bench hardware · ${ready} of ${devs.length} endpoint${devs.length === 1 ? '' : 's'} active`;
        metrics.push({ label: `${devs.length} endpoints`, tone: 'cyan' });
        targetLabel = 'USB bench';
        episodeKey = 'bench:census';
        episodeTitle = 'Bench Discovery';
        episodeSubtitle = 'USB & Toolchains';
        handoffLabel = 'View Bench Rail';
        break;
      }

      case 'resource:bench://config': {
        const adapters = Array.isArray(res.detected_adapters) ? res.detected_adapters.length : 0;
        headline = `Read live bench://config (${adapters} detected adapter${adapters === 1 ? '' : 's'})`;
        metrics.push({ label: 'bench://config', tone: 'cyan' });
        targetLabel = 'bench://config';
        episodeKey = 'bench:census';
        episodeTitle = 'Bench Discovery';
        episodeSubtitle = 'Configuration & Policy';
        handoffTab = 'analysis';
        handoffLabel = 'Inspect Config';
        break;
      }

      case 'list_workspace_files': {
        const files = Array.isArray(res.files) ? res.files : [];
        const prefix = str(args.prefix);
        headline = `Listed ${files.length} workspace file${files.length === 1 ? '' : 's'}${prefix ? ` under ${prefix}` : ''}`;
        metrics.push({ label: `${files.length} files`, tone: 'cyan' });
        targetLabel = prefix || 'workspace';
        episodeKey = `triage:workspace`;
        episodeTitle = 'Workspace Browsing';
        episodeSubtitle = prefix || 'workspace/';
        handoffTab = 'artifacts';
        handoffLabel = 'Open Artifacts';
        break;
      }

      case 'read_workspace_text': {
        const p = shortPath(str(res.path || args.path), workspaceDir);
        const bytes = num(res.length);
        headline = `Read text from ${p}${bytes !== null ? ` (${formatBytes(bytes)})` : ''}`;
        if (res.has_more === true) metrics.push({ label: 'more pages', tone: 'cyan' });
        targetLabel = p;
        episodeKey = `triage:${p}`;
        episodeTitle = 'Workspace Text';
        episodeSubtitle = p;
        handoffTab = 'artifacts';
        handoffLabel = 'Open in Artifacts';
        handoffArtifact = str(res.path || args.path) || handoffArtifact;
        break;
      }

      case 'inspect_binary_headers': {
        const p = shortPath(str(res.path || args.path), workspaceDir);
        const sigs = Array.isArray(res.signatures) ? res.signatures.length : 0;
        const elf = asRec(res.elf);
        const size = num(res.size_bytes);
        headline = elf
          ? `Inspected ${p} · ELF${String(elf.bits ?? '')} ${str(elf.machine)} (${sigs} signature${sigs === 1 ? '' : 's'})`
          : `Inspected ${p} · ${sigs} firmware signature${sigs === 1 ? '' : 's'}`;
        if (size !== null) metrics.push({ label: formatBytes(size) });
        if (res.overall_entropy !== undefined) metrics.push({ label: `H=${String(res.overall_entropy)}`, tone: 'cyan' });
        targetLabel = p;
        episodeKey = `triage:${p}`;
        episodeTitle = 'Firmware Triage';
        episodeSubtitle = p;
        handoffLabel = 'Open in Analysis';
        handoffArtifact = str(res.path || args.path) || handoffArtifact;
        break;
      }

      case 'scan_entropy': {
        const p = shortPath(str(res.path || args.path), workspaceDir);
        const regions = Array.isArray(res.regions) ? res.regions.length : 0;
        headline = `Scanned entropy of ${p} · H=${String(res.overall_entropy ?? '?')} across ${regions} region${regions === 1 ? '' : 's'}`;
        metrics.push({ label: `H=${String(res.overall_entropy ?? '?')}`, tone: 'cyan' });
        targetLabel = p;
        episodeKey = `triage:${p}`;
        episodeTitle = 'Firmware Triage';
        episodeSubtitle = p;
        handoffLabel = 'Open in Analysis';
        handoffArtifact = str(res.path || args.path) || handoffArtifact;
        break;
      }

      case 'extract_binary_strings': {
        const p = shortPath(str(res.path || args.path), workspaceDir);
        const q = str(args.filter_substring);
        const count = num(res.returned) ?? (Array.isArray(res.strings) ? res.strings.length : 0);
        headline = q
          ? `Found ${count} string${count === 1 ? '' : 's'} matching "${clipText(q, 24)}" in ${p}`
          : `Extracted ${count} string${count === 1 ? '' : 's'} from ${p}`;
        metrics.push({ label: `${count} hits`, tone: count > 0 ? 'emerald' : '' });
        targetLabel = p;
        episodeKey = `triage:${p}`;
        episodeTitle = 'Firmware Triage';
        episodeSubtitle = p;
        handoffLabel = 'Open in Analysis';
        handoffArtifact = str(res.path || args.path) || handoffArtifact;
        break;
      }

      case 'read_binary_slice': {
        const p = shortPath(str(res.path || args.path), workspaceDir);
        const off = str(res.offset_hex) || '0x0';
        const len = num(res.length) ?? 0;
        headline = `Read ${formatBytes(len)} hex slice from ${p} @ ${off}`;
        metrics.push({ label: off, tone: 'cyan' });
        targetLabel = p;
        episodeKey = `triage:${p}`;
        episodeTitle = 'Firmware Triage';
        episodeSubtitle = p;
        handoffTab = 'artifacts';
        handoffLabel = 'Open in Hex Viewer';
        handoffArtifact = str(res.path || args.path) || handoffArtifact;
        break;
      }

      case 'unpack_firmware_signatures': {
        const p = shortPath(str(res.source_path || args.path), workspaceDir);
        const count = num(res.file_count) ?? (Array.isArray(res.files) ? res.files.length : 0);
        headline = `Unpacked ${count} file${count === 1 ? '' : 's'} from ${p} via sandboxed binwalk`;
        metrics.push({ label: `${count} extracted`, tone: count > 0 ? 'emerald' : '' });
        targetLabel = p;
        episodeKey = `triage:${p}`;
        episodeTitle = 'Firmware Triage';
        episodeSubtitle = p;
        handoffLabel = 'Open in Analysis';
        handoffArtifact = str(res.source_path || args.path) || handoffArtifact;
        break;
      }

      case 'diff_workspace_binaries': {
        const a = baseName(pathA) || 'A';
        const b = baseName(pathB) || 'B';
        const changed = num(res.total_differing_bytes) ?? 0;
        const identical = res.identical === true;
        const exact = res.exact_same_bytes !== false;
        headline = identical
          ? `Verified ${a} and ${b} are ${exact ? 'byte-identical' : 'identical (padded)'}`
          : `Diffed ${a} vs ${b} · ${formatBytes(changed)} differ across ${num(res.total_regions) ?? 0} region(s)`;
        metrics.push({
          label: identical ? (exact ? 'identical' : 'padded match') : `${formatBytes(changed)} diff`,
          tone: identical ? 'emerald' : 'amber',
        });
        targetLabel = `${a} ↔ ${b}`;
        episodeKey = `triage:diff:${a}:${b}`;
        episodeTitle = 'Binary Diff';
        episodeSubtitle = targetLabel;
        handoffTab = 'artifacts';
        break;
      }

      case 'diff_can_logs': {
        const base = baseName(str(res.baseline_path || args.baseline_path)) || 'baseline';
        const act = baseName(str(res.action_path || args.action_path)) || 'action';
        const changed = Array.isArray(res.changed_candidates) ? res.changed_candidates.length : 0;
        const added = Array.isArray(res.only_in_action) ? res.only_in_action.length : 0;
        const cands = changed + added;
        headline = `CAN A/B diff (${base} vs ${act}) · ${cands} candidate ID${cands === 1 ? '' : 's'}`;
        metrics.push({ label: `${cands} candidates`, tone: cands > 0 ? 'emerald' : '' });
        targetLabel = `${base} ↔ ${act}`;
        episodeKey = `triage:candiff:${base}:${act}`;
        episodeTitle = 'CAN Differential Analysis';
        episodeSubtitle = targetLabel;
        handoffTab = 'can';
        handoffLabel = 'Open CAN A/B Diff';
        break;
      }

      case 'reconstruct_binary_dump': {
        const p = shortPath(str(res.source_path || args.path), workspaceDir);
        const fmt = str(res.detected_format || args.format);
        const bytes = num(res.span_bytes) ?? 0;
        const gaps = num(res.gap_count) ?? (Array.isArray(res.address_gaps) ? res.address_gaps.length : 0);
        headline = `Reconstructed ${formatBytes(bytes)} (${fmt}) from ${p}`;
        metrics.push({ label: formatBytes(bytes), tone: 'emerald' });
        if (gaps > 0) metrics.push({ label: `${gaps} gap${gaps === 1 ? '' : 's'}`, tone: 'amber' });
        targetLabel = p;
        episodeKey = `triage:${p}`;
        episodeTitle = 'Dump Reconstruction';
        episodeSubtitle = p;
        handoffTab = 'artifacts';
        handoffLabel = 'Inspect Output';
        handoffArtifact = str(res.output_path) || handoffArtifact;
        break;
      }

      case 'run_analysis_python': {
        const rawInputs = Array.isArray(args.input_files)
          ? args.input_files
          : Array.isArray(res.mounted_inputs)
            ? res.mounted_inputs
            : [];
        const inputs = rawInputs
          .map((x) => {
            if (typeof x === 'string') return baseName(x);
            const rec = asRec(x);
            return baseName(str(rec?.workspace_path || rec?.sandbox_path));
          })
          .filter(Boolean);
        const outs = Array.isArray(res.saved_outputs) ? res.saved_outputs : [];
        const code = num(res.exit_code);
        const target = inputs.length === 1 ? inputs[0] : inputs.length > 1 ? `${inputs.length} inputs` : 'workspace';
        const failed = isDisplayError(entry);
        headline = failed
          ? `Sandboxed Python script failed on ${target}`
          : outs.length > 0
            ? `Ran Python on ${target} → saved ${outs.length} file${outs.length === 1 ? '' : 's'}`
            : `Ran sandboxed Python script on ${target}`;
        if (code !== null || failed) {
          metrics.push({ label: code === null ? 'failed' : `exit ${code}`, tone: failed || code !== 0 ? 'crimson' : 'emerald' });
        }
        if (outs.length > 0) metrics.push({ label: `${outs.length} saved`, tone: 'cyan' });
        targetLabel = target;
        episodeKey = `sandbox:${target}`;
        episodeTitle = 'Python Sandbox';
        episodeSubtitle = target;
        handoffLabel = 'Open in Analysis';
        break;
      }

      case 're_list_languages': {
        const q = str(res.query || args.query);
        const count = num(res.total_matched) ?? (Array.isArray(res.languages) ? res.languages.length : 0);
        headline = q ? `Matched ${count} Ghidra architecture${count === 1 ? '' : 's'} for "${q}"` : `Listed ${count} Ghidra architectures`;
        metrics.push({ label: `${count} specs`, tone: 'violet' });
        targetLabel = 'Ghidra SLEIGH';
        episodeKey = 'ghidra:session';
        episodeTitle = 'Ghidra RE';
        episodeSubtitle = 'Architecture Lookup';
        handoffLabel = 'Open in Ghidra';
        break;
      }

      case 're_open_binary': {
        const p = shortPath(str(res.path || args.path), workspaceDir);
        const fns = num(res.function_count) ?? 0;
        const lang = str(res.language_id);
        const timedOut = res.analysis_timed_out === true;
        const analyzed = res.analyzed !== false;
        headline = `Opened ${p} in Ghidra${lang ? ` (${lang})` : ''} · ${fns} function${fns === 1 ? '' : 's'}`;
        if (timedOut) {
          metrics.push({ label: 'partial (timed out)', tone: 'amber' });
        } else if (!analyzed) {
          metrics.push({ label: 'unanalyzed', tone: 'cyan' });
        } else if (res.cached) {
          metrics.push({ label: 'cached', tone: 'emerald' });
        } else {
          metrics.push({ label: 'analyzed', tone: 'emerald' });
        }
        targetLabel = p;
        episodeKey = `ghidra:${str(res.program_id) || p}`;
        episodeTitle = 'Ghidra RE';
        episodeSubtitle = p;
        handoffLabel = 'Open in Ghidra';
        handoffArtifact = str(res.path || args.path) || handoffArtifact;
        break;
      }

      case 're_list_functions': {
        const nf = str(args.name_filter);
        const total = num(res.total_matched) ?? (Array.isArray(res.functions) ? res.functions.length : 0);
        headline = nf
          ? `Found ${total} Ghidra function${total === 1 ? '' : 's'} matching "${clipText(nf, 24)}"`
          : `Listed ${total} Ghidra function${total === 1 ? '' : 's'}`;
        metrics.push({ label: `${total} fns`, tone: 'violet' });
        const pid = str(res.program_id || args.program_id);
        targetLabel = pid ? `proj ${pid.slice(0, 8)}` : 'Ghidra';
        episodeKey = `ghidra:${pid || 'session'}`;
        episodeTitle = 'Ghidra RE';
        episodeSubtitle = targetLabel;
        handoffLabel = 'Open in Ghidra';
        break;
      }

      case 're_get_xrefs': {
        const fnName = str(res.resolved_function || res.target || args.address_or_name);
        const inc = Array.isArray(res.refs_to) ? res.refs_to.length : 0;
        const out = Array.isArray(res.refs_from) ? res.refs_from.length : 0;
        headline = `Traced xrefs for ${fnName || 'symbol'} · ${inc} incoming, ${out} outgoing`;
        metrics.push({ label: `${inc} in`, tone: 'emerald' });
        metrics.push({ label: `${out} out`, tone: 'cyan' });
        const pid = str(res.program_id || args.program_id);
        targetLabel = fnName || 'Ghidra';
        episodeKey = `ghidra:${pid || 'session'}`;
        episodeTitle = 'Ghidra RE';
        episodeSubtitle = pid ? `proj ${pid.slice(0, 8)}` : targetLabel;
        handoffLabel = 'Open in Ghidra';
        break;
      }

      case 're_decompile_function': {
        const name = str(res.name || args.address_or_name) || 'function';
        const addr = str(res.address);
        headline = `Decompiled ${name}${addr && addr !== name ? ` @ ${addr}` : ''}`;
        if (addr) metrics.push({ label: addr, tone: 'violet' });
        const pid = str(res.program_id || args.program_id);
        targetLabel = name;
        episodeKey = `ghidra:${pid || 'session'}`;
        episodeTitle = 'Ghidra RE';
        episodeSubtitle = pid ? `proj ${pid.slice(0, 8)}` : name;
        handoffLabel = 'Open in Ghidra';
        break;
      }

      case 're_disassemble_function': {
        const name = str(res.name || args.address_or_name) || 'function';
        const count = num(res.instruction_count) ?? (Array.isArray(res.instructions) ? res.instructions.length : 0);
        headline = `Disassembled ${name} · ${count} instruction${count === 1 ? '' : 's'}`;
        metrics.push({ label: `${count} insns`, tone: 'violet' });
        const pid = str(res.program_id || args.program_id);
        targetLabel = name;
        episodeKey = `ghidra:${pid || 'session'}`;
        episodeTitle = 'Ghidra RE';
        episodeSubtitle = pid ? `proj ${pid.slice(0, 8)}` : name;
        handoffLabel = 'Open in Ghidra';
        break;
      }

      case 're_get_strings_xrefs': {
        const q = str(args.filter_substring);
        const count = num(res.returned) ?? (Array.isArray(res.strings) ? res.strings.length : 0);
        headline = q
          ? `Found ${count} Ghidra string xref${count === 1 ? '' : 's'} for "${clipText(q, 24)}"`
          : `Found ${count} Ghidra string xref${count === 1 ? '' : 's'}`;
        metrics.push({ label: `${count} xrefs`, tone: 'violet' });
        const pid = str(res.program_id || args.program_id);
        targetLabel = q || 'Ghidra strings';
        episodeKey = `ghidra:${pid || 'session'}`;
        episodeTitle = 'Ghidra RE';
        episodeSubtitle = pid ? `proj ${pid.slice(0, 8)}` : 'Strings';
        handoffLabel = 'Open in Ghidra';
        break;
      }

      case 're_annotate_function': {
        const oldName = str(res.old_name);
        const newName = str(res.name);
        headline = oldName && newName && oldName !== newName ? `Renamed ${oldName} → ${newName} in Ghidra` : `Annotated ${newName || str(args.address_or_name) || 'function'} in Ghidra`;
        metrics.push({ label: 'saved', tone: 'emerald' });
        const pid = str(res.program_id || args.program_id);
        targetLabel = newName || oldName || 'Ghidra';
        episodeKey = `ghidra:${pid || 'session'}`;
        episodeTitle = 'Ghidra RE';
        episodeSubtitle = pid ? `proj ${pid.slice(0, 8)}` : targetLabel;
        handoffLabel = 'Open in Ghidra';
        break;
      }

      case 're_label_address': {
        const label = str(res.label || args.label);
        const addr = str(res.address || args.address);
        const dt = str(res.data_type);
        headline = `Labeled ${addr || 'address'} as ${label || 'symbol'}${dt ? ` (${dt})` : ''} in Ghidra`;
        metrics.push({ label: 'saved', tone: 'emerald' });
        const pid = str(res.program_id || args.program_id);
        targetLabel = label || addr || 'Ghidra';
        episodeKey = `ghidra:${pid || 'session'}`;
        episodeTitle = 'Ghidra RE';
        episodeSubtitle = pid ? `proj ${pid.slice(0, 8)}` : targetLabel;
        handoffLabel = 'Open in Ghidra';
        break;
      }

      case 're_define_struct': {
        const name = str(res.struct_name || args.name);
        const size = num(res.size_bytes);
        headline = `Defined struct ${name || 'type'}${size !== null ? ` (${size} B)` : ''} in Ghidra`;
        metrics.push({ label: 'saved', tone: 'emerald' });
        const pid = str(res.program_id || args.program_id);
        targetLabel = name || 'Ghidra';
        episodeKey = `ghidra:${pid || 'session'}`;
        episodeTitle = 'Ghidra RE';
        episodeSubtitle = pid ? `proj ${pid.slice(0, 8)}` : targetLabel;
        handoffLabel = 'Open in Ghidra';
        break;
      }

      case 're_retype_function': {
        const fn = str(res.name || args.address_or_name);
        const sig = str(res.signature);
        headline = `Retyped ${fn || 'function'} in Ghidra`;
        if (sig) detail = sig;
        metrics.push({ label: 'saved', tone: 'emerald' });
        const pid = str(res.program_id || args.program_id);
        targetLabel = fn || 'Ghidra';
        episodeKey = `ghidra:${pid || 'session'}`;
        episodeTitle = 'Ghidra RE';
        episodeSubtitle = pid ? `proj ${pid.slice(0, 8)}` : targetLabel;
        handoffLabel = 'Open in Ghidra';
        break;
      }

      case 're_define_function': {
        const name = str(res.name || args.name);
        const addr = str(res.address || args.address);
        const insns = num(res.instruction_count);
        const fnLabel = name && addr && name !== addr ? `${name} @ ${addr}` : name || addr || 'address';
        headline = `${res.created ? 'Defined' : 'Updated'} function ${fnLabel} in Ghidra`;
        if (insns !== null) metrics.push({ label: `${insns} insns`, tone: 'violet' });
        metrics.push({ label: 'saved', tone: 'emerald' });
        const pid = str(res.program_id || args.program_id);
        targetLabel = name || addr || 'Ghidra';
        episodeKey = `ghidra:${pid || 'session'}`;
        episodeTitle = 'Ghidra RE';
        episodeSubtitle = pid ? `proj ${pid.slice(0, 8)}` : targetLabel;
        handoffLabel = 'Open in Ghidra';
        break;
      }

      case 're_read_memory': {
        const addr = str(res.address || args.address);
        const len = num(res.length) ?? 0;
        const blk = str(res.block_name);
        headline = `Read ${formatBytes(len)} from Ghidra memory @ ${addr || 'address'}${blk ? ` (${blk})` : ''}`;
        if (addr) metrics.push({ label: addr, tone: 'violet' });
        const pid = str(res.program_id || args.program_id);
        targetLabel = addr || 'Ghidra';
        episodeKey = `ghidra:${pid || 'session'}`;
        episodeTitle = 'Ghidra RE';
        episodeSubtitle = pid ? `proj ${pid.slice(0, 8)}` : targetLabel;
        handoffLabel = 'Open in Ghidra';
        break;
      }

      case 're_search_bytes': {
        const pat = str(res.pattern || args.pattern_hex);
        const count = num(res.returned) ?? (Array.isArray(res.matches) ? res.matches.length : 0);
        headline = `Found ${count}${res.truncated ? '+' : ''} byte match${count === 1 ? '' : 'es'} for ${clipText(pat || 'pattern', 24)}`;
        metrics.push({ label: `${count} hits`, tone: count > 0 ? 'emerald' : '' });
        if (res.timed_out === true) metrics.push({ label: 'timed out', tone: 'amber' });
        const pid = str(res.program_id || args.program_id);
        targetLabel = clipText(pat || 'Ghidra', 20);
        episodeKey = `ghidra:${pid || 'session'}`;
        episodeTitle = 'Ghidra RE';
        episodeSubtitle = pid ? `proj ${pid.slice(0, 8)}` : 'Byte Search';
        handoffLabel = 'Open in Ghidra';
        break;
      }

      case 're_analyze_range': {
        const start = str(res.start_address || args.start_address);
        const rangeBytes = num(res.range_bytes) ?? 0;
        const added = num(res.functions_added) ?? 0;
        headline = `Analyzed ${formatBytes(rangeBytes)} at ${start || 'address'} · +${added} function${added === 1 ? '' : 's'}`;
        metrics.push({ label: `${num(res.functions_in_range) ?? 0} in range`, tone: 'violet' });
        if (res.timed_out === true) metrics.push({ label: 'timed out', tone: 'amber' });
        const pid = str(res.program_id || args.program_id);
        targetLabel = start || 'Ghidra';
        episodeKey = `ghidra:${pid || 'session'}`;
        episodeTitle = 'Ghidra RE';
        episodeSubtitle = pid ? `proj ${pid.slice(0, 8)}` : targetLabel;
        handoffLabel = 'Open in Ghidra';
        break;
      }
      default:
        break;
    }
  }

  if (entry.tool === 'diff_workspace_binaries') {
    handoffLabel = handoffDiff ? 'Open Binary Diff' : 'Open Artifacts';
    handoffArtifact = undefined;
  }

  const narrated: ActivityNarration = {
    headline,
    detail,
    targetLabel,
    metrics,
    domain,
    episodeKey,
    episodeTitle,
    episodeSubtitle,
    handoffTab,
    handoffLabel,
    handoffArtifact,
    handoffDiff,
    errorHeadline: errDesc?.headline ?? null,
    errorGuidance: errDesc?.guidance ?? null,
  };
  activityNarrationCache.set(entry, { wsDir: wsKey, value: narrated });
  return narrated;
}

export function groupIntoEpisodes(entries: ActivityEntry[], workspaceDir?: string): WorkflowEpisode[] {
  const episodes: WorkflowEpisode[] = [];
  for (const entry of entries) {
    const info = narrateActivity(entry, workspaceDir);
    const prev = episodes[episodes.length - 1];
    if (prev && prev.key === info.episodeKey) {
      prev.entries.push(entry);
      // Anchor episode ID to its oldest entry so arriving newer steps preserve expand/collapse state.
      prev.id = `${info.episodeKey}::${entry.op_id}`;
      if (isDisplayError(entry)) prev.errCount += 1;
      prev.totalDurationMs += Math.max(0, entry.duration_ms || 0);
      prev.artifactCount += entry.artifact_paths?.length ?? 0;
    } else {
      episodes.push({
        id: `${info.episodeKey}::${entry.op_id}`,
        key: info.episodeKey,
        domain: info.domain,
        title: info.episodeTitle,
        subtitle: info.episodeSubtitle,
        entries: [entry],
        errCount: isDisplayError(entry) ? 1 : 0,
        totalDurationMs: Math.max(0, entry.duration_ms || 0),
        artifactCount: entry.artifact_paths?.length ?? 0,
      });
    }
  }
  return episodes;
}

export function matchDeviceActiveCue(
  dev: HardwareDevice,
  activeOps: ActiveOperation[],
  wchLocked: boolean,
  workspaceDir?: string,
): DeviceLiveCue | null {
  for (const op of activeOps) {
    const args = asRec(op.arguments) ?? {};
    const aliasOrPort = str(args.device_alias_or_port);
    const narrated = narrateOperation(op, workspaceDir);

    if (dev.device_class === 'uart') {
      if (
        narrated.domain === 'uart' &&
        ((aliasOrPort && (aliasOrPort === dev.alias || aliasOrPort === dev.serial_port)) ||
          (!aliasOrPort && dev.alias === 'isolated_multibus'))
      ) {
        return { verb: narrated.busBadge, tone: narrated.busTone, opId: op.op_id, headline: narrated.headline };
      }
    } else if (dev.device_class === 'can') {
      if (
        narrated.domain === 'can' &&
        (!aliasOrPort || aliasOrPort === dev.alias || aliasOrPort === dev.serial_port)
      ) {
        return { verb: narrated.busBadge, tone: narrated.busTone, opId: op.op_id, headline: narrated.headline };
      }
    } else if (dev.device_class === 'ch347') {
      if (narrated.domain === 'spi' || narrated.domain === 'jtag') {
        return { verb: narrated.busBadge, tone: narrated.busTone, opId: op.op_id, headline: narrated.headline };
      }
    }
  }

  if (wchLocked && (dev.device_class === 'ch347' || dev.device_class === 'can')) {
    const firstWch = activeOps.find((o) => o.adapter_group === 'wch');
    if (firstWch) {
      return {
        verb: 'LOCKED · 1a86',
        tone: 'amber',
        opId: firstWch.op_id,
        headline: narrateOperation(firstWch, workspaceDir).headline,
      };
    }
  }

  return null;
}
