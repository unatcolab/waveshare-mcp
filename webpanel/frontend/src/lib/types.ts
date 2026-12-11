// TypeScript mirrors of waveshare_bench_mcp/models.py, errors.py, and panel API payloads.

export type TabId = 'live' | 'uart' | 'can' | 'spi' | 'jtag' | 'analysis' | 'artifacts' | 'audit';

export interface HardwareDevice {
  alias: string;
  description: string;
  vid: string;
  pid: string;
  device_class: string;
  serial_port: string | null;
  bus_type: string;
  status: string;
  mode: string | null;
  uart_available: boolean;
  spi_available: boolean;
  jtag_available: boolean;
  min_baudrate: number | null;
  max_baudrate: number | null;
  usb_location: string | null;
}

export interface ToolsAvailable {
  flashrom: boolean;
  openocd: boolean;
}

export interface ToolsDetail {
  flashrom_version: string | null;
  flashrom_ch347_spi: boolean;
  flashrom_installed: boolean;
  openocd_version: string | null;
  openocd_ch347: boolean;
  openocd_installed: boolean;
}

export interface HardwareInventory {
  devices: HardwareDevice[];
  tools_available: ToolsAvailable;
  tools_detail: ToolsDetail;
  workspace_dir: string;
  writes_enabled: boolean;
  write_capabilities: string[];
  write_audit_latched: boolean;
  effective_writes_enabled: boolean;
  effective_write_capabilities: string[];
  allow_unconfirmed_can_tx: boolean;
  resolve_indeterminate_on_startup: boolean;
  write_audit_log: string;
}

export interface McpSessionInfo {
  session_id: string;
  client_name: string | null;
  client_version: string | null;
  connected_at: string;
  last_seen_at: string;
  call_count: number;
}

export interface ActiveOperation {
  op_id: string;
  tool: string;
  source: 'web-ui' | 'mcp-client' | 'system' | string;
  adapter_group: string;
  started_at: string;
  elapsed_ms: number;
  summary: string;
  arguments?: unknown;
  arguments_truncated?: boolean;
  session_id?: string | null;
  _clientStartMs?: number;
}

export interface ActivityEntry {
  op_id: string;
  tool: string;
  source: string;
  adapter_group: string;
  started_at: string;
  finished_at: string;
  duration_ms: number;
  ok: boolean;
  error_code: string | null;
  error_message?: string | null;
  audit_id: string | null;
  summary: string;
  arguments?: unknown;
  arguments_truncated?: boolean;
  result?: unknown;
  result_truncated?: boolean;
  artifact_paths?: string[];
  session_id?: string | null;
}

export interface AuditSummary {
  epoch: string;
  revision: number;
  latched: boolean;
  unresolved_ids: string[];
  latched_ids: string[];
  total_transactions: number;
  ledger_exists: boolean;
  read_unavailable: boolean;
  malformed_lines: number;
  incomplete_trailing_line: boolean;
}

export interface PanelStatus {
  mode: 'bridge' | 'observer' | 'starting';
  connected: boolean;
  observe_only: boolean;
  bridge_error: string | null;
  bridge_warning: string | null;
  mcp_command: string | null;
  workspace_dir: string;
  devices_path: string | null;
  uptime_sec: number;
  registered_tools: string[];
  inventory: HardwareInventory | null;
  wch_lock_active: boolean;
  active_operations: ActiveOperation[];
  recent_activity: ActivityEntry[];
  mcp_sessions?: McpSessionInfo[];
  audit_summary: AuditSummary;
  auth_required: boolean;
  copilot_gate_enabled?: boolean;
  pending_approvals?: PendingApproval[];
  devices_map_preview?: Array<Record<string, unknown>>;
  analysis?: {
    status: string;
    connected: boolean;
    error: string | null;
    tools: string[];
    command: string | null;
  };
  resources?: Array<{
    uri: string;
    name: string;
    description?: string;
    mimeType?: string;
  }>;
}

export interface ToolCallResponse<T = Record<string, unknown>> {
  ok: boolean;
  op_id?: string;
  duration_ms?: number;
  result?: T;
  error_code?: string;
  message?: string;
  audit_id?: string | null;
}

export interface BenchErrorState {
  error_code: string;
  message: string;
  tool?: string;
  audit_id?: string | null;
}

// ── MCP Tool Result Models ──────────────────────────────────────────────────

export interface SerialCaptureResult {
  port: string;
  baudrate: number;
  bytes_captured: number;
  raw_path: string;
  workspace_rel_path?: string;
  preview_log_path: string;
  sha256: string;
  preview: string;
  capture_truncated: boolean;
  preview_truncated: boolean;
  stop_reason?: string;
}

export interface BaudCandidate {
  baud: number;
  bytes_seen: number;
  printable_ratio: number;
  sample_preview: string;
}

export interface BaudEstimateResult {
  best_baud: number | null;
  candidates: BaudCandidate[];
  rejected_bauds: number[];
}

export interface SerialWriteResult {
  bytes_written: number;
  payload_sha256: string;
  read_back_bytes: number;
  read_back_preview: string;
  read_back_notice: string | null;
  read_back_sha256: string | null;
  log_path: string | null;
  workspace_rel_path?: string | null;
  read_back_capture_truncated: boolean;
  read_back_preview_truncated: boolean;
  read_back_stop_reason?: string | null;
  audit_id: string;
}

export interface CanFrameSpec {
  id: string;
  extended: boolean;
  rtr: boolean;
  data_hex: string;
}

export interface CanFramePreview {
  timestamp: number;
  arbitration_id: string;
  extended: boolean;
  rtr: boolean;
  dlc: number;
  data_hex: string;
  decoded: Record<string, unknown> | null;
}

export interface CanIdSummary {
  arbitration_id: string;
  extended: boolean;
  count: number;
  first_ts: number;
  last_ts: number;
  avg_period_ms: number | null;
  frequency_hz: number | null;
  dlc_values: number[];
  sample_data_hex: string;
  changing_byte_mask: string;
}

export interface CanCaptureResult {
  bitrate: number;
  host_serial_baud: number;
  device_mode: string;
  total_frames: number;
  unique_arbitration_ids: string[];
  ids_truncated: boolean;
  id_summaries?: CanIdSummary[];
  log_path: string;
  log_sha256: string;
  decoded_preview: CanFramePreview[];
  capture_truncated: boolean;
  trailing_candidate_bytes: number;
  preview_truncated: boolean;
}

export interface CanWriteResult {
  bitrate: number;
  frames_submitted: number;
  frames_acked_by_adapter: number | null;
  log_path: string;
  adapter_restored_silent: boolean;
  mode_confirmed: boolean;
  audit_id: string;
}

export interface UdsRequestResult {
  tx_id: string;
  rx_id: string;
  service_id: string;
  positive_response: boolean;
  nrc_code: string | null;
  nrc_name: string | null;
  payload_hex: string;
  frames_tx: number;
  frames_rx: number;
  host_submission_complete?: boolean;
  transcript_truncated?: boolean;
  adapter_restored_silent: boolean;
  log_path: string;
  audit_id: string;
}

export interface ModbusPollResult {
  port: string;
  baudrate: number;
  slave_id: number;
  function_code: number;
  start_address: number;
  quantity: number;
  values: Array<number | boolean>;
  raw_tx_hex: string;
  raw_rx_hex: string;
  echo_stripped: boolean;
  crc_valid: boolean;
  exception_code: number | null;
  exception_name: string | null;
  log_path: string | null;
  audit_id: string;
}

export interface SpiChip {
  vendor: string;
  model: string;
  size_kb: number | null;
}

export interface SpiProbeResult {
  detected_chips: SpiChip[];
  adapter_pid: string;
  spispeed: string;
  raw_stdout_tail: string;
  voltage_warning: string;
}

export interface SpiDumpResult {
  verified: boolean;
  output_path: string;
  size_bytes: number;
  sha256: string;
  elapsed_sec: number;
  audit_id: string;
}

export interface SpiWriteResult {
  verified: boolean;
  image_path: string;
  image_sha256: string;
  readback_sha256: string;
  backup_path: string;
  backup_sha256: string;
  elapsed_sec: number;
  audit_id: string;
}

export interface SpiEraseResult {
  erased: boolean;
  blank_verified: boolean;
  backup_path: string;
  elapsed_sec: number;
  audit_id: string;
}

export interface JtagResult {
  mode: string;
  tap_ids: string[];
  tap_ids_truncated: boolean;
  output_path: string | null;
  sha256: string | null;
  target_state_before: string | null;
  target_left_halted: boolean;
  openocd_log_tail: string;
  audit_id: string | null;
}

export interface JtagWriteResult {
  verified: boolean;
  target_mode: string;
  image_sha256: string;
  start_address: string;
  implies_erase: boolean;
  reset_performed: boolean;
  openocd_log_tail: string;
  audit_id: string;
}

export interface JtagControlResult {
  action: string;
  ok: boolean;
  openocd_log_tail: string;
  audit_id: string;
}

// ── Workspace & Audit Models ────────────────────────────────────────────────

export interface WorkspaceArtifact {
  path: string;
  name: string;
  directory: string;
  kind: string;
  size_bytes: number;
  mtime: string;
  verification: Record<string, unknown> | null;
}

export interface VerifiedBackup {
  path: string;
  name: string;
  size_bytes: number;
  mtime: string;
  chip_name: string | null;
  vendor: string | null;
  sha256: string | null;
  verification: Record<string, unknown>;
}

export interface ArtifactsResponse {
  workspace_dir: string;
  workspace_exists: boolean;
  artifacts: WorkspaceArtifact[];
  verified_backups: VerifiedBackup[];
  dbc_files: string[];
  binary_images: Array<{
    path: string;
    name: string;
    size_bytes: number;
    mtime: string;
    verified: boolean;
  }>;
}

export interface HexSliceResponse {
  path: string;
  revision: string;
  total_size: number;
  offset: number;
  length: number;
  bytes: number[];
  slice_sha256: string;
}

export interface StringsResponse {
  path: string;
  revision: string;
  total_size: number;
  scanned_bytes: number;
  min_len: number;
  query: string;
  matches: Array<{ offset: number; text: string }>;
  truncated: boolean;
}

export interface CanLogPageResponse {
  path: string;
  size_bytes: number;
  revision: string;
  total_frames: number;
  total_matched: number;
  offset: number;
  limit: number;
  unique_arbitration_ids: string[];
  frames: Array<Omit<CanFramePreview, 'timestamp'> & { index: number; timestamp: number | null }>;
  dbc_applied: string | null;
}

export interface AuditTransaction {
  audit_id: string;
  tx_revision?: number;
  tool: string;
  capability: string | null;
  status: string;
  started_at: string | null;
  updated_at: string | null;
  outstanding_marker: boolean;
}

export interface AuditTransactionDetail {
  epoch: string;
  revision: number;
  tx_revision?: number;
  audit_id: string;
  target: unknown;
  input_sha256: string | null;
  invocations: unknown[];
  error: string | null;
  note: string | null;
  phases: string[];
  total_records: number;
}

export interface AuditSnapshot extends AuditSummary {
  ledger_path: string;
  transactions: AuditTransaction[];
  total_records: number;
  outstanding_markers: string[];
  offset: number;
  limit: number;
  total_matched: number;
}

// ── Analysis, Headless PyGhidra & Sandbox Models ────────────────────────────

export interface InspectSignature {
  offset: number;
  offset_hex: string;
  kind: string;
  description: string;
  details?: Record<string, unknown>;
  initial_sp?: string;
  reset_handler?: string;
  suggested_language_id?: string;
}

export interface InspectHeadersResult {
  path: string;
  size_bytes: number;
  sha256: string;
  overall_entropy: number;
  scanned_bytes: number;
  elf: {
    bits: number;
    endianness: string;
    type: string;
    machine: string;
    entry_point: string;
  } | null;
  signatures: InspectSignature[];
  file_output: string | null;
  readelf_output: string | null;
  binwalk_output: string | null;
}

export interface EntropyRegion {
  start: number;
  start_hex: string;
  end: number;
  end_hex: string;
  length: number;
  classification: string;
  min_entropy: number;
  max_entropy: number;
  avg_entropy: number;
}

export interface EntropyWindow {
  offset: number;
  offset_hex: string;
  length: number;
  entropy: number;
  classification: string;
}

export interface EntropyScanResult {
  path: string;
  size_bytes: number;
  window_size: number;
  effective_step: number;
  overall_entropy: number;
  windows_sampled: number;
  windows: EntropyWindow[];
  regions: EntropyRegion[];
}

export interface ExtractedBinaryString {
  offset: number;
  offset_hex: string;
  length: number;
  encoding: string;
  text: string;
}

export interface ExtractStringsResult {
  path: string;
  size_bytes: number;
  encoding: string;
  min_len: number;
  filter_substring: string | null;
  offset: number;
  returned: number;
  has_more: boolean;
  strings: ExtractedBinaryString[];
}

export interface UnpackSignaturesResult {
  source_path: string;
  source_size_bytes: number;
  source_sha256: string;
  extracted_dir: string;
  file_count: number;
  files: Array<{
    rel_path: string;
    size_bytes: number;
    sha256: string;
    magic: string | null;
    entropy: number;
  }>;
  binwalk_stdout: string;
  binwalk_stderr: string;
}

export interface GhidraLanguageEntry {
  language_id: string;
  processor: string;
  endianness: string;
  bits: number;
  variant: string;
  description: string;
}

export interface GhidraLanguageListResult {
  query: string;
  total_matched: number;
  returned: number;
  languages: GhidraLanguageEntry[];
}

export interface GhidraOpenBinaryResult {
  program_id: string;
  path: string;
  cached: boolean;
  analyzed?: boolean;
  analysis_timed_out?: boolean;
  language_id: string;
  compiler_spec: string;
  executable_format: string;
  image_base: string;
  function_count: number;
  memory_blocks: Array<{
    name: string;
    start: string;
    end: string;
    size: number;
    permissions: string;
  }>;
  entry_points: string[];
}

export interface GhidraFunctionItem {
  address: string;
  name: string;
  qualified_name: string;
  size: number;
  signature: string;
  is_thunk: boolean;
  incoming_xref_count: number;
}

export interface GhidraFunctionListResult {
  program_id: string;
  total_matched: number;
  offset: number;
  returned: number;
  sort_by: string;
  functions: GhidraFunctionItem[];
}

export interface GhidraXrefsResult {
  program_id: string;
  target: string;
  resolved_address: string;
  resolved_function: string | null;
  direction: string;
  refs_to: Array<{
    from_address: string;
    from_function: string | null;
    to_address: string;
    ref_type: string;
  }>;
  refs_from: Array<{
    from_address: string;
    to_address: string;
    to_function: string | null;
    ref_type: string;
  }>;
  refs_to_truncated: boolean;
  refs_from_truncated: boolean;
}

export interface GhidraDecompileResult {
  program_id: string;
  name: string;
  address: string;
  signature: string;
  comment: string | null;
  parameters: Array<{ name: string; type: string; storage: string }>;
  called_functions: Array<{ name: string; address: string }>;
  called_functions_truncated: boolean;
  c_code: string;
  c_code_truncated?: boolean;
}

export interface GhidraDisassembleResult {
  program_id: string;
  name: string;
  address: string;
  instruction_count: number;
  truncated: boolean;
  instructions: Array<{
    address: string;
    bytes: string;
    text: string;
    comment: string | null;
  }>;
}

export interface GhidraStringsXrefsResult {
  program_id: string;
  returned: number;
  has_more?: boolean;
  strings: Array<{
    address: string;
    length_bytes: number;
    text: string;
    text_truncated: boolean;
    xrefs_truncated: boolean;
    xrefs: Array<{
      from_address: string;
      to_address: string;
      offset_bytes: number;
      function: string | null;
      function_address: string | null;
    }>;
  }>;
}

export interface GhidraAnnotateResult {
  program_id: string;
  address: string;
  old_name: string;
  name: string;
  comment: string | null;
  saved: boolean;
}

export interface GhidraDefineFunctionResult {
  program_id: string;
  address: string;
  name: string;
  qualified_name: string;
  size: number;
  signature: string;
  created: boolean;
  instruction_count: number;
  saved: boolean;
}

export interface GhidraReadMemoryResult {
  program_id: string;
  address: string;
  block_name: string;
  permissions: string;
  requested_length: number;
  length: number;
  truncated_at_block_end: boolean;
  raw_hex: string;
  ascii_preview: string;
  hex_dump: string[];
}

export interface GhidraSearchBytesResult {
  program_id: string;
  pattern: string;
  length_bytes: number;
  alignment: number;
  returned: number;
  truncated: boolean;
  timed_out: boolean;
  matches: Array<{
    address: string;
    block_name: string | null;
    function: string | null;
    function_address: string | null;
  }>;
}

export interface GhidraAnalyzeRangeResult {
  program_id: string;
  start_address: string;
  end_address: string;
  range_bytes: number;
  disassembled: boolean;
  timed_out: boolean;
  functions_in_range: number;
  functions_added: number;
  total_functions: number;
  saved: boolean;
}

export interface SandboxPythonResult {
  exit_code: number;
  ok: boolean;
  elapsed_sec: number;
  stdout: string;
  stderr: string;
  stdout_truncated: boolean;
  stderr_truncated: boolean;
  mounted_inputs: Array<{ workspace_path: string; sandbox_path: string }>;
  saved_outputs: Array<{ rel_path: string; size_bytes: number; sha256: string }>;
  output_dir: string | null;
}

export interface ReadResourceResponse {
  ok: boolean;
  op_id?: string;
  duration_ms?: number;
  contents?: Array<{ uri: string; mimeType?: string; text?: string; blob?: string }>;
  error_code?: string;
  message?: string;
}

// ── New Feature Models (Diff, CAN A/B, UDS Sweep, Rich Ghidra, Reconstruct, Co-Pilot Gate) ──

export interface PendingApproval {
  approval_id: string;
  tool: string;
  capability: string;
  session_id: string | null;
  created_at: string;
  timeout_sec: number;
  remaining_sec: number;
  summary: string;
  arguments: unknown;
  arguments_truncated: boolean;
  image_preview: {
    ok: true;
    path: string;
    size_bytes: number;
    sha256: string;
    head_hex?: string;
  } | null;
}

export interface BinaryDiffRegion {
  offset: number;
  offset_hex: string;
  end_offset: number;
  end_hex: string;
  length: number;
  kind: string;
  a_preview_hex: string;
  b_preview_hex: string;
}

export interface BinaryDiffResponse {
  path_a: string;
  path_b: string;
  revision: string;
  size_a: number;
  size_b: number;
  size_delta: number;
  sha256_a: string;
  sha256_b: string;
  entropy_a: number;
  entropy_b: number;
  entropy_delta: number;
  pad_byte: number | null;
  identical: boolean;
  exact_same_bytes: boolean;
  total_differing_bytes: number;
  differing_ratio: number;
  total_regions: number;
  returned_regions: number;
  regions_truncated: boolean;
  regions: BinaryDiffRegion[];
}

export interface HexDiffSliceResponse {
  path_a: string;
  path_b: string;
  revision: string;
  size_a: number;
  size_b: number;
  offset: number;
  length: number;
  pad_byte: number | null;
  bytes_a: number[];
  bytes_b: number[];
  diff_indices: number[];
  diff_count: number;
}

export interface CanCounterHint {
  byte: number;
  kind: string;
  confidence: number;
}

export interface CanDiffCandidate {
  arbitration_id: string;
  extended: boolean;
  status: string;
  score?: number;
  baseline_count?: number;
  action_count?: number;
  baseline_hz?: number | null;
  action_hz?: number | null;
  hz_delta?: number | null;
  dlc_changed?: boolean;
  rtr_changed?: boolean;
  baseline_sample_hex?: string;
  action_sample_hex?: string;
  baseline_changing_mask?: string;
  action_changing_mask?: string;
  novel_bit_mask?: string;
  novel_byte_positions?: number[];
  constant_byte_positions?: number[];
  counters?: CanCounterHint[];
}

export interface CanLogDiffResponse {
  baseline_path: string;
  action_path: string;
  baseline_frames: number;
  action_frames: number;
  baseline_unique_ids: number;
  action_unique_ids: number;
  truncated: boolean;
  only_in_action: CanDiffCandidate[];
  only_in_baseline: CanDiffCandidate[];
  changed_candidates: CanDiffCandidate[];
  unchanged_count: number;
  unchanged_ids: string[];
}

export interface UdsDidSweepEntry {
  did: string;
  rx_id: string | null;
  status: 'positive' | 'nrc' | 'timeout';
  nrc_code: string | null;
  nrc_name: string | null;
  payload_hex: string;
  ascii_preview: string;
}

export interface UdsDidSweepResult {
  tx_id: string;
  rx_ids: string[];
  service_id: string;
  dids_requested: number;
  dids_attempted: number;
  positive_count: number;
  nrc_count: number;
  timeout_count: number;
  aborted_early: boolean;
  abort_reason: string | null;
  entries: UdsDidSweepEntry[];
  frames_tx: number;
  frames_rx: number;
  adapter_restored_silent: boolean;
  log_path: string;
  transcript_truncated: boolean;
  audit_id: string;
}

export interface GhidraLabelAddressResult {
  program_id: string;
  address: string;
  label: string | null;
  comment: string | null;
  comment_type: string;
  data_type: string | null;
  saved: boolean;
}

export interface GhidraDefineStructResult {
  program_id: string;
  struct_name: string;
  category: string;
  path: string;
  size_bytes: number;
  field_count: number;
  fields: Array<{
    name: string;
    offset: number;
    offset_hex: string;
    length: number;
    type: string;
    comment: string | null;
  }>;
  saved: boolean;
}

export interface GhidraRetypeFunctionResult {
  program_id: string;
  address: string;
  name: string;
  signature: string;
  calling_convention: string;
  return_type: string;
  parameters: Array<{ name: string; type: string; storage: string }>;
  local_rename_results: Array<{ old_name: string; new_name: string; ok: boolean; error: string | null }>;
  saved: boolean;
}

export interface ReconstructBinaryResult {
  source_path: string;
  detected_format: string;
  word_endianness: string;
  word_size_detected: number | null;
  checksum_verified: boolean;
  checksum_errors: number;
  eof_seen: boolean;
  parsed_lines: number;
  skipped_lines: number;
  min_address: string;
  max_address: string;
  start_address_hint: string | null;
  fill_byte: number;
  span_bytes: number;
  covered_bytes: number;
  coverage_ratio: number;
  gap_count: number;
  gaps_truncated: boolean;
  address_gaps: Array<{ start: number; start_hex: string; end: number; end_hex: string; length: number }>;
  output_path: string;
  sha256: string;
}
