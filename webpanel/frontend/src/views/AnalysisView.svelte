<script lang="ts">
  import { untrack } from 'svelte';
  import { slide } from 'svelte/transition';
  import { api, formatBytes, shortSha } from '../lib/api';
  import { bench } from '../lib/store.svelte';
  import type {
    EntropyScanResult,
    ExtractStringsResult,
    GhidraAnalyzeRangeResult,
    GhidraAnnotateResult,
    GhidraDecompileResult,
    GhidraDefineFunctionResult,
    GhidraDefineStructResult,
    GhidraDisassembleResult,
    GhidraFunctionListResult,
    GhidraLabelAddressResult,
    GhidraLanguageListResult,
    GhidraOpenBinaryResult,
    GhidraReadMemoryResult,
    GhidraRetypeFunctionResult,
    GhidraSearchBytesResult,
    GhidraStringsXrefsResult,
    GhidraXrefsResult,
    InspectHeadersResult,
    ReconstructBinaryResult,
    SandboxPythonResult,
    UnpackSignaturesResult,
  } from '../lib/types';

  // Target binary selection
  let targetPath = $state('');
  let configPreview = $state<Record<string, unknown> | null>(null);
  let loadingConfig = $state(false);

  // Triage state
  let runBinwalk = $state(true);
  let inspectingHeaders = $state(false);
  let headersRes = $state<InspectHeadersResult | null>(null);
  let showRawTools = $state(false);

  let scanningEntropy = $state(false);
  let entropyRes = $state<EntropyScanResult | null>(null);

  let strEncoding = $state<'ascii' | 'utf16le' | 'ascii_and_utf16le'>('ascii_and_utf16le');
  let strMinLen = $state(6);
  let strFilter = $state('');
  let extractingStrings = $state(false);
  let stringsRes = $state<ExtractStringsResult | null>(null);

  let unpacking = $state(false);
  let unpackRes = $state<UnpackSignaturesResult | null>(null);

  // Bootloader / HEX dump reconstructor
  let reconFormat = $state<'auto' | 'ihex' | 'srec' | 'uboot_md' | 'cisco' | 'hexdump'>('auto');
  let reconEndian = $state<'big' | 'little'>('big');
  let reconstructing = $state(false);
  let reconRes = $state<ReconstructBinaryResult | null>(null);

  // Rich Ghidra annotations (re_label_address, re_define_struct, re_retype_function)
  let lblAddr = $state('');
  let lblName = $state('');
  let lblType = $state('');
  let lblComment = $state('');
  let structName = $state('UART_Regs');
  let structFieldsJson = $state(
    '[{"name":"cr","type":"uint32_t","offset":0},{"name":"sr","type":"uint32_t","offset":4},{"name":"dr","type":"uint32_t","offset":20}]',
  );
  let retypeReturn = $state('');
  let retypeParamsJson = $state('[{"name":"regs","type":"UART_Regs *"}]');
  let richMsg = $state<string | null>(null);
  let runningRich = $state(false);

  // Headless PyGhidra state
  let langQuery = $state('');
  let searchingLangs = $state(false);
  let langRes = $state<GhidraLanguageListResult | null>(null);
  let languageId = $state('');
  let baseAddress = $state('');
  let languageFromHeader = false;
  let baseFromHeader = false;
  let forceReanalyze = $state(false);
  let analyzeOnOpen = $state(true);
  let analysisTimeoutSec = $state(120);
  let openingGhidra = $state(false);
  let ghidraProg = $state<GhidraOpenBinaryResult | null>(null);
  let ghidraOpenGen = 0;

  const FUNCTION_PAGE_SIZE = 100;
  let ghidraListMode = $state<'functions' | 'strings'>('functions');
  let fnFilter = $state('');
  let fnSort = $state<'address' | 'size' | 'xrefs'>('address');
  let appliedFnFilter = $state('');
  let loadingFns = $state(false);
  let fnList = $state<GhidraFunctionListResult | null>(null);
  let fnOffset = $derived(fnList?.offset ?? 0);
  let fnPageMatchesControls = $derived(fnList?.sort_by === fnSort && appliedFnFilter === fnFilter.trim());

  let ghidraStrFilter = $state('');
  let loadingGhidraStrs = $state(false);
  let ghidraStrs = $state<GhidraStringsXrefsResult | null>(null);

  let selectedFn = $state<{ address: string } | null>(null);
  let fnDetailTab = $state<'decompile' | 'disasm' | 'xrefs'>('decompile');
  let loadingDetail = $state(false);
  let decompileRes = $state<GhidraDecompileResult | null>(null);
  let disasmRes = $state<GhidraDisassembleResult | null>(null);
  let xrefsRes = $state<GhidraXrefsResult | null>(null);

  let renameInput = $state('');
  let commentInput = $state('');
  let savingAnnotation = $state(false);
  let annotationSavedMsg = $state<string | null>(null);

  // On-demand raw firmware Ghidra tools (re_define_function, re_read_memory, re_search_bytes, re_analyze_range)
  let rawToolAddr = $state('');
  let rawToolName = $state('');
  let rawToolPattern = $state('');
  let rawToolLen = $state(256);
  let runningRawTool = $state<string | null>(null);
  let memReadRes = $state<GhidraReadMemoryResult | null>(null);
  let byteSearchRes = $state<GhidraSearchBytesResult | null>(null);
  let rangeAnalyzeRes = $state<GhidraAnalyzeRangeResult | null>(null);
  let hasAutoSelectedTarget = false;

  // Target transitions retire all triage requests; list/detail requests can also supersede one another.
  let triageSeq = 0;
  let langSearchSeq = 0;
  let fnReqSeq = 0;
  let ghidraStrReqSeq = 0;
  let detailReqSeq = 0;

  // Sandboxed Python runner state
  const PY_PRESETS: Array<{ label: string; code: string }> = [
    {
      label: 'Header & SHA-256',
      code: `import hashlib\nfor name, path in INPUTS.items():\n    data = path.read_bytes()\n    print(f"{name}: {len(data)} bytes, sha256={hashlib.sha256(data).hexdigest()[:16]}")\n    print("  head:", data[:32].hex(" "))\n`,
    },
    {
      label: 'XOR Key Sweep',
      code: `path = next(iter(INPUTS.values()))\ndata = path.read_bytes()[:4096]\nfor key in range(1, 256):\n    dec = bytes(b ^ key for b in data)\n    if b"http" in dec.lower() or b"boot" in dec.lower() or b"elf" in dec.lower():\n        print(f"key=0x{key:02x}: {dec[:64]!r}")\n`,
    },
    {
      label: 'Capstone ARM Thumb',
      code: `from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB\npath = next(iter(INPUTS.values()))\ncode = path.read_bytes()[:128]\nmd = Cs(CS_ARCH_ARM, CS_MODE_THUMB)\nfor insn in md.disasm(code, 0x08000000):\n    print(f"0x{insn.address:08x}: {insn.mnemonic} {insn.op_str}")\n`,
    },
  ];
  let pyDefaultInput = $state('');
  let pyExtraInputs = $state<string[]>([]);
  const pyInputs = $derived(
    pyDefaultInput ? [pyDefaultInput, ...pyExtraInputs.filter((path) => path !== pyDefaultInput)] : pyExtraInputs,
  );
  let pyTimeout = $state(10);
  let pySaveOutputs = $state(false);
  let pyCode = $state(PY_PRESETS[0].code);
  let runningPy = $state(false);
  let pyRes = $state<SandboxPythonResult | null>(null);

  const artifacts = $derived(bench.artifacts?.artifacts ?? []);
  const canRun = $derived(bench.canInvokeAnalysis);
  const canUseProgram = $derived(canRun && !openingGhidra && ghidraProg !== null);
  const baseAddressError = $derived.by((): string | null => {
    const raw = baseAddress.trim();
    if (!raw) return null;
    return /^(?:0[xX])?[0-9a-fA-F]{1,16}$/.test(raw) ? null : 'Base address must be valid hex (e.g. 0x08000000)';
  });

  $effect(() => {
    const incoming = bench.selectedAnalysisFile;
    if (incoming) {
      untrack(() => {
        selectTarget(incoming);
        bench.selectedAnalysisFile = null;
      });
      return;
    }
    const first = artifacts[0]?.path;
    if (!hasAutoSelectedTarget && first) {
      untrack(() => selectTarget(first));
    }
  });

  $effect(() => () => {
    ghidraOpenGen += 1;
    triageSeq += 1;
  });

  function sampledEntropyBytes(result: EntropyScanResult & { sampled_bytes?: number }): number {
    let bytes = 0;
    let end = 0;
    // Regions are ordered by offset, but the final window can overlap the preceding region.
    for (const region of result.regions) {
      bytes += region.end - Math.max(end, region.start);
      end = region.end;
    }
    return Math.min(bytes, result.sampled_bytes ?? bytes);
  }

  function entropyColor(cls: string): string {
    switch (cls) {
      case 'empty_or_padding':
        return 'var(--bg-2)';
      case 'plaintext_or_code':
        return 'var(--cyan)';
      case 'compressed_or_dense':
        return 'var(--violet)';
      case 'high_entropy_encrypted_or_compressed':
        return 'var(--amber)';
      default:
        return 'var(--text-2)';
    }
  }

  function selectTarget(relPath: string): void {
    if (relPath === targetPath) return;
    targetPath = relPath;
    hasAutoSelectedTarget = true;
    pyDefaultInput = relPath;
    triageSeq += 1;
    inspectingHeaders = false;
    scanningEntropy = false;
    extractingStrings = false;
    unpacking = false;
    reconstructing = false;
    headersRes = null;
    entropyRes = null;
    stringsRes = null;
    unpackRes = null;
    reconRes = null;
    showRawTools = false;
    if (languageFromHeader) languageId = '';
    if (baseFromHeader) baseAddress = '';
    languageFromHeader = false;
    baseFromHeader = false;
  }

  function togglePyInput(relPath: string): void {
    if (pyInputs.includes(relPath)) {
      if (pyDefaultInput === relPath) pyDefaultInput = '';
      pyExtraInputs = pyExtraInputs.filter((path) => path !== relPath);
    } else if (relPath === targetPath) {
      pyDefaultInput = relPath;
    } else if (pyExtraInputs.length < 63) {
      // Leave a slot for the default mount on the next target transition.
      pyExtraInputs = [...pyExtraInputs, relPath];
    }
  }

  async function loadBenchConfig(): Promise<void> {
    if (configPreview) {
      configPreview = null;
      return;
    }
    loadingConfig = true;
    try {
      const res = await api.readResource('bench://config');
      if (res.ok && res.contents?.[0]?.text) {
        configPreview = JSON.parse(res.contents[0].text) as Record<string, unknown>;
      } else if (!res.ok) {
        bench.reportError(res.error_code || 'resource_not_found', res.message || 'Failed to read bench://config', 'resource:bench://config');
      }
    } catch (e) {
      bench.reportException(e, 'resource:bench://config');
    } finally {
      loadingConfig = false;
    }
  }

  // ── Triage Actions ──────────────────────────────────────────────────────────

  async function runInspectHeaders(): Promise<void> {
    if (!bench.canInvokeAnalysis || !targetPath || inspectingHeaders) return;
    const reqId = triageSeq;
    inspectingHeaders = true;
    try {
      const res = await bench.callTool<InspectHeadersResult>('inspect_binary_headers', {
        path: targetPath,
        run_binwalk: runBinwalk,
      });
      if (reqId === triageSeq && res.ok && res.result) headersRes = res.result;
    } finally {
      if (reqId === triageSeq) inspectingHeaders = false;
    }
  }

  async function runEntropyScan(): Promise<void> {
    if (!bench.canInvokeAnalysis || !targetPath || scanningEntropy) return;
    const reqId = triageSeq;
    scanningEntropy = true;
    try {
      const res = await bench.callTool<EntropyScanResult>('scan_entropy', {
        path: targetPath,
        window_size: 4096,
        step: 4096,
        max_windows: 512,
      });
      if (reqId === triageSeq && res.ok && res.result) entropyRes = res.result;
    } finally {
      if (reqId === triageSeq) scanningEntropy = false;
    }
  }

  async function runExtractStrings(): Promise<void> {
    if (!bench.canInvokeAnalysis || !targetPath || extractingStrings) return;
    const reqId = triageSeq;
    extractingStrings = true;
    try {
      const args: Record<string, unknown> = {
        path: targetPath,
        min_len: Math.max(3, Math.min(128, Math.trunc(Number(strMinLen) || 6))),
        encoding: strEncoding,
        limit: 200,
      };
      if (strFilter.trim()) args.filter_substring = strFilter.trim();
      const res = await bench.callTool<ExtractStringsResult>('extract_binary_strings', args);
      if (reqId === triageSeq && res.ok && res.result) stringsRes = res.result;
    } finally {
      if (reqId === triageSeq) extractingStrings = false;
    }
  }

  async function runUnpackSignatures(): Promise<void> {
    if (!bench.canInvokeAnalysis || !targetPath || unpacking) return;
    const reqId = triageSeq;
    unpacking = true;
    try {
      const res = await bench.callTool<UnpackSignaturesResult>('unpack_firmware_signatures', {
        path: targetPath,
        max_extract_mb: 64,
      });
      if (res.ok && res.result) {
        if (reqId === triageSeq) unpackRes = res.result;
        void bench.refreshArtifacts();
      }
    } finally {
      if (reqId === triageSeq) unpacking = false;
    }
  }

  // ── Headless Ghidra Actions ─────────────────────────────────────────────────

  async function runSearchLanguages(): Promise<void> {
    if (!bench.canInvokeAnalysis || searchingLangs) return;
    const reqId = ++langSearchSeq;
    searchingLangs = true;
    try {
      const res = await bench.callTool<GhidraLanguageListResult>('re_list_languages', {
        query: langQuery.trim(),
        limit: 25,
      });
      if (reqId === langSearchSeq && res.ok && res.result) langRes = res.result;
    } finally {
      if (reqId === langSearchSeq) searchingLangs = false;
    }
  }

  async function runOpenBinary(): Promise<void> {
    if (!bench.canInvokeAnalysis || !targetPath || openingGhidra || baseAddressError) return;
    const openGen = ++ghidraOpenGen;
    openingGhidra = true;
    loadingFns = false;
    loadingGhidraStrs = false;
    loadingDetail = false;
    runningRawTool = null;
    runningRich = false;
    savingAnnotation = false;
    try {
      const clampedTimeout = Math.max(5, Math.min(600, Math.trunc(Number(analysisTimeoutSec) || 120)));
      const args: Record<string, unknown> = {
        path: targetPath,
        force_reanalyze: forceReanalyze,
        analyze: analyzeOnOpen,
        analysis_timeout_sec: clampedTimeout,
      };
      if (languageId.trim()) args.language_id = languageId.trim();
      if (baseAddress.trim()) args.base_address = baseAddress.trim();
      const res = await bench.callTool<GhidraOpenBinaryResult>('re_open_binary', args);
      if (openGen !== ghidraOpenGen || !res.ok || !res.result) return;
      ghidraProg = res.result;
      fnList = null;
      appliedFnFilter = '';
      ghidraListMode = 'functions';
      selectedFn = null;
      fnDetailTab = 'decompile';
      decompileRes = null;
      disasmRes = null;
      xrefsRes = null;
      ghidraStrs = null;
      memReadRes = null;
      byteSearchRes = null;
      rangeAnalyzeRes = null;
      renameInput = '';
      commentInput = '';
      annotationSavedMsg = null;
      richMsg = null;
      lblAddr = '';
      rawToolAddr = res.result.image_base || '';
      rawToolName = '';
      rawToolPattern = '';
    } finally {
      if (openGen === ghidraOpenGen) {
        ghidraOpenGen += 1;
        openingGhidra = false;
      }
    }
    return runListFunctions();
  }

  function isCurrentProgram(openGen: number, progId: string): boolean {
    return openGen === ghidraOpenGen && ghidraProg?.program_id === progId;
  }

  async function runListFunctions(nextOffset = 0): Promise<void> {
    if (openingGhidra || !ghidraProg) return;
    if (!bench.canInvokeAnalysis || loadingFns) return;
    return loadFunctions(nextOffset);
  }

  async function loadFunctions(nextOffset = 0): Promise<void> {
    if (openingGhidra || !ghidraProg) return;
    if (!bench.canInvokeAnalysis) return;
    const openGen = ghidraOpenGen;
    const reqId = ++fnReqSeq;
    const progId = ghidraProg.program_id;
    loadingFns = true;
    const filter = fnFilter.trim();
    try {
      const args: Record<string, unknown> = {
        program_id: progId,
        offset: Math.max(0, nextOffset),
        limit: FUNCTION_PAGE_SIZE,
        sort_by: fnSort,
      };
      if (filter) args.name_filter = filter;
      const res = await bench.callTool<GhidraFunctionListResult>('re_list_functions', args);
      if (reqId === fnReqSeq && isCurrentProgram(openGen, progId) && res.ok && res.result) {
        fnList = res.result;
        appliedFnFilter = filter;
      }
    } finally {
      if (reqId === fnReqSeq && isCurrentProgram(openGen, progId)) loadingFns = false;
    }
  }

  async function loadGhidraStrings(): Promise<void> {
    if (openingGhidra || !ghidraProg) return;
    if (!bench.canInvokeAnalysis || loadingGhidraStrs) return;
    const openGen = ghidraOpenGen;
    const reqId = ++ghidraStrReqSeq;
    const progId = ghidraProg.program_id;
    loadingGhidraStrs = true;
    try {
      const args: Record<string, unknown> = {
        program_id: progId,
        limit: 100,
      };
      if (ghidraStrFilter) args.filter_substring = ghidraStrFilter;
      const res = await bench.callTool<GhidraStringsXrefsResult>('re_get_strings_xrefs', args);
      if (reqId === ghidraStrReqSeq && isCurrentProgram(openGen, progId) && res.ok && res.result) {
        ghidraStrs = res.result;
      }
    } finally {
      if (reqId === ghidraStrReqSeq && isCurrentProgram(openGen, progId)) loadingGhidraStrs = false;
    }
  }

  async function runDefineFunction(addrOverride?: string): Promise<void> {
    if (openingGhidra || !ghidraProg) return;
    if (!bench.canInvokeAnalysis || runningRawTool !== null) return;
    const addr = (addrOverride ?? rawToolAddr).trim();
    if (!addr) return;
    const openGen = ghidraOpenGen;
    const progId = ghidraProg.program_id;
    const detailId = detailReqSeq;
    runningRawTool = 'define';
    try {
      const args: Record<string, unknown> = { program_id: progId, address: addr };
      if (!addrOverride && rawToolName.trim()) args.name = rawToolName.trim();
      const res = await bench.callTool<GhidraDefineFunctionResult>('re_define_function', args);
      if (!isCurrentProgram(openGen, progId)) return;
      if (res.ok && res.result) {
        await loadFunctions(0);
        if (!isCurrentProgram(openGen, progId)) return;
        if (detailId === detailReqSeq) await inspectFunction(res.result.address, 'decompile');
      }
    } finally {
      if (isCurrentProgram(openGen, progId)) runningRawTool = null;
    }
  }

  async function runReadMemory(addrOverride?: string): Promise<void> {
    if (openingGhidra || !ghidraProg) return;
    if (!bench.canInvokeAnalysis || runningRawTool !== null) return;
    const addr = (addrOverride ?? rawToolAddr).trim();
    if (!addr) return;
    const openGen = ghidraOpenGen;
    const progId = ghidraProg.program_id;
    runningRawTool = 'read';
    try {
      const len = Math.max(1, Math.min(4096, Math.trunc(Number(rawToolLen) || 256)));
      const res = await bench.callTool<GhidraReadMemoryResult>('re_read_memory', {
        program_id: progId,
        address: addr,
        length: len,
      });
      if (isCurrentProgram(openGen, progId) && res.ok && res.result) memReadRes = res.result;
    } finally {
      if (isCurrentProgram(openGen, progId)) runningRawTool = null;
    }
  }

  async function runSearchBytes(): Promise<void> {
    if (openingGhidra || !ghidraProg) return;
    if (!bench.canInvokeAnalysis || runningRawTool !== null || !rawToolPattern.trim()) return;
    const openGen = ghidraOpenGen;
    const progId = ghidraProg.program_id;
    runningRawTool = 'search';
    try {
      const res = await bench.callTool<GhidraSearchBytesResult>('re_search_bytes', {
        program_id: progId,
        pattern_hex: rawToolPattern.trim(),
        limit: 50,
      });
      if (isCurrentProgram(openGen, progId) && res.ok && res.result) byteSearchRes = res.result;
    } finally {
      if (isCurrentProgram(openGen, progId)) runningRawTool = null;
    }
  }

  async function runAnalyzeRange(): Promise<void> {
    if (openingGhidra || !ghidraProg) return;
    if (!bench.canInvokeAnalysis || runningRawTool !== null || !rawToolAddr.trim()) return;
    const openGen = ghidraOpenGen;
    const progId = ghidraProg.program_id;
    runningRawTool = 'range';
    try {
      const len = Math.max(16, Math.min(4194304, Math.trunc(Number(rawToolLen) || 4096)));
      const res = await bench.callTool<GhidraAnalyzeRangeResult>('re_analyze_range', {
        program_id: progId,
        start_address: rawToolAddr.trim(),
        length: len,
        disassemble: true,
        timeout_sec: 60,
      });
      if (openGen !== ghidraOpenGen || ghidraProg?.program_id !== progId) return;
      if (res.ok && res.result) {
        rangeAnalyzeRes = res.result;
        ghidraProg = { ...ghidraProg, function_count: res.result.total_functions };
        await loadFunctions(0);
      }
    } finally {
      if (isCurrentProgram(openGen, progId)) runningRawTool = null;
    }
  }

  async function inspectFunction(addressOrName: string, tab: 'decompile' | 'disasm' | 'xrefs' = fnDetailTab): Promise<void> {
    if (openingGhidra || !ghidraProg) return;
    if (!bench.canInvokeAnalysis) return;
    const openGen = ghidraOpenGen;
    const reqId = ++detailReqSeq;
    const progId = ghidraProg.program_id;
    if (selectedFn?.address !== addressOrName) {
      decompileRes = null;
      disasmRes = null;
      xrefsRes = null;
    }
    selectedFn = { address: addressOrName };
    fnDetailTab = tab;
    annotationSavedMsg = null;
    loadingDetail = true;
    try {
      if (tab === 'decompile') {
        const res = await bench.callTool<GhidraDecompileResult>('re_decompile_function', {
          program_id: progId,
          address_or_name: addressOrName,
          timeout_sec: 30,
        });
        if (reqId === detailReqSeq && isCurrentProgram(openGen, progId) && res.ok && res.result) {
          decompileRes = res.result;
          selectedFn = { address: res.result.address };
          renameInput = res.result.name;
          commentInput = res.result.comment ?? '';
        }
      } else if (tab === 'disasm') {
        const res = await bench.callTool<GhidraDisassembleResult>('re_disassemble_function', {
          program_id: progId,
          address_or_name: addressOrName,
          max_instructions: 250,
        });
        if (reqId === detailReqSeq && isCurrentProgram(openGen, progId) && res.ok && res.result) {
          disasmRes = res.result;
        }
      } else {
        const res = await bench.callTool<GhidraXrefsResult>('re_get_xrefs', {
          program_id: progId,
          address_or_name: addressOrName,
          direction: 'both',
          limit: 100,
        });
        if (reqId === detailReqSeq && isCurrentProgram(openGen, progId) && res.ok && res.result) {
          xrefsRes = res.result;
        }
      }
    } finally {
      if (reqId === detailReqSeq && isCurrentProgram(openGen, progId)) loadingDetail = false;
    }
  }

  async function saveAnnotation(): Promise<void> {
    if (openingGhidra || !ghidraProg) return;
    if (!bench.canInvokeAnalysis || savingAnnotation || !decompileRes) return;
    const openGen = ghidraOpenGen;
    const progId = ghidraProg.program_id;
    const address = decompileRes.address;
    const detailId = detailReqSeq;
    const newName = renameInput.trim();
    const comment = commentInput;
    savingAnnotation = true;
    annotationSavedMsg = null;
    try {
      const args: Record<string, unknown> = {
        program_id: progId,
        address_or_name: address,
      };
      if (newName && newName !== decompileRes?.name) args.new_name = newName;
      if (comment !== (decompileRes?.comment ?? '')) args.comment = comment;
      if (!args.new_name && args.comment === undefined) return;
      const res = await bench.callTool<GhidraAnnotateResult>('re_annotate_function', args);
      if (!isCurrentProgram(openGen, progId)) return;
      if (res.ok && res.result) {
        if (args.new_name) void loadFunctions(0);
        if (detailId === detailReqSeq) {
          const expectedDetailId = detailReqSeq + 1;
          await inspectFunction(res.result.address, 'decompile');
          if (!isCurrentProgram(openGen, progId)) return;
          if (expectedDetailId === detailReqSeq) {
            annotationSavedMsg = `Saved ${res.result.old_name} → ${res.result.name}`;
          }
        }
      }
    } finally {
      if (isCurrentProgram(openGen, progId)) savingAnnotation = false;
    }
  }

  // ── Sandboxed Python Action ─────────────────────────────────────────────────

  async function runSandboxPython(): Promise<void> {
    if (!bench.canInvokeAnalysis || runningPy || !pyCode.trim()) return;
    runningPy = true;
    try {
      const res = await bench.callTool<SandboxPythonResult>('run_analysis_python', {
        code: pyCode,
        input_files: pyInputs,
        timeout_sec: Number(pyTimeout),
        allow_save_outputs: pySaveOutputs,
      });
      if (res.ok && res.result) {
        pyRes = res.result;
        if (res.result.saved_outputs.length > 0) void bench.refreshArtifacts();
      }
    } finally {
      runningPy = false;
    }
  }

  function applyHeaderHint(lang: string, baseHint?: string): void {
    languageId = lang;
    languageFromHeader = true;
    if (baseHint) {
      baseAddress = baseHint;
      baseFromHeader = true;
    }
  }

  async function runReconstructDump(): Promise<void> {
    if (!bench.canInvokeAnalysis || !targetPath || reconstructing) return;
    const reqId = triageSeq;
    reconstructing = true;
    try {
      const res = await bench.callTool<ReconstructBinaryResult>('reconstruct_binary_dump', {
        path: targetPath,
        format: reconFormat,
        word_endianness: reconEndian,
      });
      if (res.ok && res.result) {
        if (reqId === triageSeq) reconRes = res.result;
        void bench.refreshArtifacts();
      }
    } finally {
      if (reqId === triageSeq) reconstructing = false;
    }
  }

  async function runLabelAddress(): Promise<void> {
    if (openingGhidra || !ghidraProg) return;
    if (!bench.canInvokeAnalysis || runningRich || !lblAddr.trim()) return;
    const openGen = ghidraOpenGen;
    const progId = ghidraProg.program_id;
    const targetAddr = selectedFn?.address ?? null;
    const detailId = detailReqSeq;
    const detailTab = fnDetailTab;
    runningRich = true;
    richMsg = null;
    try {
      const args: Record<string, unknown> = {
        program_id: progId,
        address: lblAddr.trim(),
      };
      if (lblName.trim()) args.label = lblName.trim();
      if (lblType.trim()) args.data_type = lblType.trim();
      if (lblComment.trim()) args.comment = lblComment.trim();
      const res = await bench.callTool<GhidraLabelAddressResult>('re_label_address', args);
      if (!isCurrentProgram(openGen, progId)) return;
      if (res.ok && res.result) {
        richMsg = `Labeled ${res.result.address}${res.result.label ? ` as ${res.result.label}` : ''}${res.result.data_type ? ` (${res.result.data_type})` : ''}`;
        if (targetAddr && detailId === detailReqSeq && selectedFn?.address === targetAddr && fnDetailTab === detailTab) {
          void inspectFunction(targetAddr, detailTab);
        }
      }
    } finally {
      if (isCurrentProgram(openGen, progId)) runningRich = false;
    }
  }

  async function runDefineStruct(): Promise<void> {
    if (openingGhidra || !ghidraProg) return;
    if (!bench.canInvokeAnalysis || runningRich || !structName.trim()) return;
    const openGen = ghidraOpenGen;
    const progId = ghidraProg.program_id;
    runningRich = true;
    richMsg = null;
    try {
      let fields: unknown;
      try {
        fields = JSON.parse(structFieldsJson);
      } catch (e) {
        bench.reportError('tool_input_error', `Invalid struct fields JSON: ${String(e)}`, 're_define_struct');
        return;
      }
      const res = await bench.callTool<GhidraDefineStructResult>('re_define_struct', {
        program_id: progId,
        name: structName.trim(),
        fields,
      });
      if (isCurrentProgram(openGen, progId) && res.ok && res.result) {
        richMsg = `Defined struct ${res.result.path} (${res.result.size_bytes} B, ${res.result.field_count} fields)`;
      }
    } finally {
      if (isCurrentProgram(openGen, progId)) runningRich = false;
    }
  }

  async function runRetypeSelectedFn(): Promise<void> {
    if (openingGhidra || !ghidraProg) return;
    const targetFn = selectedFn;
    if (!bench.canInvokeAnalysis || runningRich || !targetFn) return;
    const openGen = ghidraOpenGen;
    const progId = ghidraProg.program_id;
    const detailId = detailReqSeq;
    const detailTab = fnDetailTab;
    runningRich = true;
    richMsg = null;
    try {
      const args: Record<string, unknown> = {
        program_id: progId,
        address_or_name: targetFn.address,
      };
      if (retypeReturn.trim()) args.return_type = retypeReturn.trim();
      if (retypeParamsJson.trim()) {
        try {
          args.parameters = JSON.parse(retypeParamsJson);
        } catch (e) {
          bench.reportError('tool_input_error', `Invalid parameters JSON: ${String(e)}`, 're_retype_function');
          return;
        }
      }
      const res = await bench.callTool<GhidraRetypeFunctionResult>('re_retype_function', args);
      if (!isCurrentProgram(openGen, progId)) return;
      if (res.ok && res.result) {
        richMsg = `Retyped → ${res.result.signature}`;
        if (detailId === detailReqSeq && selectedFn?.address === targetFn.address && fnDetailTab === detailTab) {
          void inspectFunction(targetFn.address, detailTab);
        }
      }
    } finally {
      if (isCurrentProgram(openGen, progId)) runningRich = false;
    }
  }
</script>

<div class="view-stack">
  <!-- Companion Status & Target Binary Bar -->
  <section class="card">
    <div class="card-header">
      <div class="card-title">
        <span>FIRMWARE ANALYSIS & HEADLESS GHIDRA</span>
        {#if bench.analysisConnected}
          <span class="pill violet mono">UNPRIVILEGED RE · {bench.analysisTools.length} TOOLS</span>
        {:else}
          <span class="pill crimson mono">ANALYSIS OFFLINE ({bench.status?.analysis?.status || 'unavailable'})</span>
        {/if}
      </div>
      <div class="row-actions">
        <button class="tiny" disabled={!bench.canInvokeRead || loadingConfig} onclick={() => void loadBenchConfig()}>
          {configPreview ? 'Hide bench://config' : loadingConfig ? 'Reading…' : 'bench://config'}
        </button>
        {#if bench.canReconnectAnalysis}
          <button
            class="tiny amber"
            disabled={bench.reconnectingAnalysis}
            onclick={() => void bench.reconnectAnalysis()}
          >
            {bench.reconnectingAnalysis ? 'Reconnecting…' : 'Reconnect Analysis'}
          </button>
        {/if}
      </div>
    </div>

    {#if !bench.analysisConnected && bench.status?.analysis?.error}
      <div class="notice amber mono" style="margin-bottom: 8px; font-size: 11px">
        {bench.status.analysis.error}
      </div>
    {/if}

    <div class="field-grid">
      <div class="field" style="flex: 1; min-width: 240px">
        <label for="an-path">Target Workspace Binary / Dump</label>
        <input
          id="an-path"
          list="an-artifact-list"
          class="mono"
          type="text"
          value={targetPath}
          oninput={(e) => selectTarget(e.currentTarget.value)}
          placeholder="dumps/firmware.bin"
        />
        <datalist id="an-artifact-list">
          {#each artifacts as a (a.path)}
            <option value={a.path}></option>
          {/each}
        </datalist>
      </div>

      <button class="tiny" onclick={() => void bench.refreshArtifacts()}>Refresh Files</button>
      <button
        class="tiny"
        disabled={!targetPath}
        onclick={() => targetPath && bench.openArtifactInHex(targetPath)}
      >
        Open in Hex Viewer
      </button>
    </div>

    {#if configPreview}
      <div class="sub-panel" transition:slide={{ duration: 150 }}>
        <div class="sub-head">
          <span class="mono pill cyan">bench://config</span>
          <span class="mono muted">Live hardware adapters, devices.yaml metadata, toolchain & safety policy</span>
        </div>
        <pre class="code-box" style="max-height: 240px">{JSON.stringify(configPreview, null, 2)}</pre>
      </div>
    {/if}
  </section>

  <!-- Section 1: Zero-JVM Firmware Triage -->
  <section class="card">
    <div class="card-header">
      <div class="card-title">
        <span>1 · ZERO-JVM FIRMWARE TRIAGE</span>
        <span class="pill cyan">SUB-SECOND</span>
      </div>
      <label class="chk">
        <input type="checkbox" bind:checked={runBinwalk} />
        Include <code>binwalk</code> scan
      </label>
    </div>

    <div class="field-grid">
      <button class="primary" disabled={!canRun || !targetPath || inspectingHeaders} onclick={() => void runInspectHeaders()}>
        {inspectingHeaders ? 'Inspecting…' : 'Inspect Headers'}
      </button>
      <button class="primary" disabled={!canRun || !targetPath || scanningEntropy} onclick={() => void runEntropyScan()}>
        {scanningEntropy ? 'Scanning…' : 'Scan Entropy'}
      </button>
      <button disabled={!canRun || !targetPath || unpacking} onclick={() => void runUnpackSignatures()}>
        {unpacking ? 'Unpacking…' : 'Unpack Signatures (bwrap)'}
      </button>

      <div class="sep"></div>

      <div class="field" style="width: 118px">
        <label for="str-enc">Encoding</label>
        <select id="str-enc" bind:value={strEncoding}>
          <option value="ascii_and_utf16le">ASCII + UTF-16LE</option>
          <option value="ascii">ASCII only</option>
          <option value="utf16le">UTF-16LE only</option>
        </select>
      </div>
      <div class="field" style="width: 68px">
        <label for="str-min">Min len</label>
        <input id="str-min" class="mono" type="number" min="3" max="128" bind:value={strMinLen} />
      </div>
      <div class="field" style="width: 150px">
        <label for="str-q">Filter substring</label>
        <input id="str-q" class="mono" type="text" bind:value={strFilter} placeholder="password, http…" />
      </div>
      <button disabled={!canRun || !targetPath || extractingStrings} onclick={() => void runExtractStrings()}>
        {extractingStrings ? 'Scanning…' : 'Extract Strings'}
      </button>

      <div class="sep"></div>

      <div class="field" style="width: 112px">
        <label for="rec-fmt">Dump Format</label>
        <select id="rec-fmt" bind:value={reconFormat}>
          <option value="auto">Auto (HEX/md)</option>
          <option value="ihex">Intel HEX</option>
          <option value="srec">Motorola SREC</option>
          <option value="uboot_md">U-Boot md</option>
          <option value="cisco">Cisco ROMMON</option>
          <option value="hexdump">hexdump -C</option>
        </select>
      </div>
      <div class="field" style="width: 82px">
        <label for="rec-end">Word Endian</label>
        <select id="rec-end" bind:value={reconEndian}>
          <option value="big">Big</option>
          <option value="little">Little</option>
        </select>
      </div>
      <button disabled={!canRun || !targetPath || reconstructing} onclick={() => void runReconstructDump()}>
        {reconstructing ? 'Reconstructing…' : 'Reconstruct .bin'}
      </button>
    </div>

    {#if reconRes}
      <div class="sub-panel" in:slide={{ duration: 150 }}>
        <div class="meta-bar" style="margin-top:0">
          <span class="pill cyan mono">RECONSTRUCTED ({reconRes.detected_format})</span>
          <span class="pill {reconRes.checksum_verified ? 'emerald' : 'amber'} mono">
            {reconRes.checksum_verified ? 'CHECKSUM VERIFIED' : 'UNVERIFIED TEXT DUMP'}
          </span>
          <span class="pill mono">{reconRes.min_address}..{reconRes.max_address} ({formatBytes(reconRes.span_bytes)})</span>
          <span class="pill mono">coverage {(reconRes.coverage_ratio * 100).toFixed(1)}% · {reconRes.gap_count} gaps</span>
          <button
            class="tiny"
            style="margin-left:auto"
            onclick={() => reconRes && selectTarget(reconRes.output_path)}
          >
            Select {reconRes.output_path.split('/').pop()}
          </button>
        </div>
      </div>
    {/if}

    <!-- Headers & Magic Signatures -->
    {#if headersRes}
      <div class="sub-panel" in:slide={{ duration: 160 }}>
        <div class="meta-bar">
          <span class="pill cyan mono">{headersRes.path}</span>
          <span class="pill mono">{formatBytes(headersRes.size_bytes)}</span>
          <span class="pill mono">H={headersRes.overall_entropy.toFixed(3)} / 8.0</span>
          <span class="pill mono" title={headersRes.sha256}>sha {shortSha(headersRes.sha256)}</span>
          {#if headersRes.elf}
            <span class="pill violet mono">
              ELF{headersRes.elf.bits} {headersRes.elf.machine} ({headersRes.elf.endianness}) · entry {headersRes.elf.entry_point}
            </span>
          {/if}
          {#if headersRes.file_output || headersRes.readelf_output || headersRes.binwalk_output}
            <button class="tiny" style="margin-left:auto" onclick={() => (showRawTools = !showRawTools)}>
              {showRawTools ? 'Hide file/readelf/binwalk' : 'Show file/readelf/binwalk'}
            </button>
          {/if}
        </div>

        {#if headersRes.file_output}
          <div class="mono file-magic">file: {headersRes.file_output}</div>
        {/if}

        {#if headersRes.signatures.length > 0}
          <div class="table-wrap">
            <table class="data-table mono">
              <thead>
                <tr>
                  <th>Offset</th>
                  <th>Kind</th>
                  <th>Description</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {#each headersRes.signatures as sig, idx (`${sig.offset}-${sig.kind}-${idx}`)}
                  <tr>
                    <td class="c-cyan">{sig.offset_hex}</td>
                    <td><span class="pill">{sig.kind}</span></td>
                    <td>{sig.description}</td>
                    <td>
                      {#if sig.suggested_language_id}
                        {@const suggestedLanguageId = sig.suggested_language_id}
                        <button
                          class="tiny"
                          onclick={() =>
                            applyHeaderHint(
                              suggestedLanguageId,
                              sig.reset_handler
                                ? `0x${((Number.parseInt(sig.reset_handler, 16) & 0xffff0000) >>> 0).toString(16)}`
                                : undefined,
                            )}
                        >
                          Use {sig.suggested_language_id}
                        </button>
                      {/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}

        {#if showRawTools}
          {#if headersRes.binwalk_output}
            <pre class="code-box" style="max-height: 180px">{headersRes.binwalk_output}</pre>
          {/if}
          {#if headersRes.readelf_output}
            <pre class="code-box" style="max-height: 200px">{headersRes.readelf_output}</pre>
          {/if}
        {/if}
      </div>
    {/if}

    <!-- Visual Shannon Entropy Bar & Coalesced Regions -->
    {#if entropyRes}
      {@const totalSize = entropyRes.size_bytes}
      {@const sampledBytes = sampledEntropyBytes(entropyRes)}
      {@const partial = sampledBytes < totalSize}
      <div class="sub-panel" in:slide={{ duration: 160 }}>
        <div class="meta-bar">
          <span class="pill cyan mono">ENTROPY MAP · {entropyRes.path}</span>
          <span class="pill mono">
            {partial ? 'Sampled entropy' : 'Overall entropy'} · H = {entropyRes.overall_entropy.toFixed(3)} / 8.0
          </span>
          {#if partial}
            <span class="pill mono">
              {Math.floor(sampledBytes * 1000 / totalSize) / 10}% coverage · {sampledBytes.toLocaleString()} / {totalSize.toLocaleString()} bytes sampled
            </span>
          {/if}
          <span class="pill mono">{entropyRes.regions.length} semantic region(s)</span>
          <div class="legend mono">
            <span><i class="sw" style="background:var(--bg-2)"></i>padding</span>
            <span><i class="sw" style="background:var(--cyan)"></i>code/text</span>
            <span><i class="sw" style="background:var(--violet)"></i>dense</span>
            <span><i class="sw" style="background:var(--amber)"></i>encrypted/compressed</span>
            {#if partial}
              <span><i class="sw entropy-unsampled"></i>unsampled</span>
            {/if}
          </div>
        </div>

        {#if totalSize > 0}
          <div class="entropy-bar entropy-unsampled" role="img" aria-label="Firmware entropy distribution; hatched gaps are unsampled">
            {#each entropyRes.regions as reg (`${reg.start}-${reg.end}`)}
              {@const length = reg.end - reg.start}
              <div
                class="ent-seg"
                style="left: {(reg.start / totalSize) * 100}%; width: {(length / totalSize) * 100}%; background: {entropyColor(reg.classification)}"
                title="Offset {reg.start_hex} · {formatBytes(length)} · {reg.classification} · avg H={reg.avg_entropy.toFixed(2)}"
              ></div>
            {/each}
          </div>
        {/if}

        {#if entropyRes.regions.length > 0}
          <div class="table-wrap" style="max-height: 180px">
            <table class="data-table mono">
              <thead>
                <tr>
                  <th>Range</th>
                  <th>Size</th>
                  <th>Classification</th>
                  <th>Avg H</th>
                  <th>Min / Max</th>
                </tr>
              </thead>
              <tbody>
                {#each entropyRes.regions as reg (`${reg.start}-${reg.end}`)}
                  <tr>
                    <td class="c-cyan">{reg.start_hex} .. {reg.end_hex}</td>
                    <td>{formatBytes(reg.length)}</td>
                    <td>
                      <span
                        class="pill {reg.classification === 'high_entropy_encrypted_or_compressed'
                          ? 'amber'
                          : reg.classification === 'plaintext_or_code'
                            ? 'cyan'
                            : reg.classification === 'compressed_or_dense'
                              ? 'violet'
                              : ''}"
                      >
                        {reg.classification}
                      </span>
                    </td>
                    <td>{reg.avg_entropy.toFixed(3)}</td>
                    <td class="muted">{reg.min_entropy.toFixed(2)} / {reg.max_entropy.toFixed(2)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>
    {/if}

    <!-- Extracted Strings -->
    {#if stringsRes}
      <div class="sub-panel" in:slide={{ duration: 160 }}>
        <div class="meta-bar">
          <span class="pill cyan mono">STRINGS · {stringsRes.returned} shown{stringsRes.has_more ? '+' : ''}</span>
          <span class="pill mono">{stringsRes.encoding} · min {stringsRes.min_len}</span>
        </div>
        <div class="table-wrap" style="max-height: 200px">
          <table class="data-table mono">
            <thead>
              <tr>
                <th>Offset</th>
                <th>Enc</th>
                <th>String</th>
              </tr>
            </thead>
            <tbody>
              {#each stringsRes.strings as st (`${st.offset}-${st.encoding}`)}
                <tr>
                  <td class="c-cyan">{st.offset_hex}</td>
                  <td class="muted">{st.encoding}</td>
                  <td class="str-cell">{st.text}</td>
                </tr>
              {:else}
                <tr><td colspan="3" class="muted" style="text-align:center">No matching strings.</td></tr>
              {/each}
            </tbody>
          </table>
        </div>
      </div>
    {/if}

    <!-- Binwalk Extracted Files -->
    {#if unpackRes}
      <div class="sub-panel" in:slide={{ duration: 160 }}>
        <div class="meta-bar">
          <span class="pill emerald mono">UNPACKED · {unpackRes.file_count} file(s)</span>
          <span class="mono muted">{unpackRes.extracted_dir}</span>
        </div>
        {#if unpackRes.files.length > 0}
          <div class="table-wrap" style="max-height: 180px">
            <table class="data-table mono">
              <thead>
                <tr>
                  <th>Path</th>
                  <th>Size</th>
                  <th>Entropy</th>
                  <th>Magic</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {#each unpackRes.files as f (f.rel_path)}
                  <tr>
                    <td class="c-cyan">{f.rel_path}</td>
                    <td>{formatBytes(f.size_bytes)}</td>
                    <td>{f.entropy.toFixed(2)}</td>
                    <td class="muted">{f.magic || '—'}</td>
                    <td>
                      <button class="tiny" onclick={() => selectTarget(f.rel_path)}>Analyze</button>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>
    {/if}
  </section>

  <!-- Section 2: Headless PyGhidra Decompiler & Explorer -->
  <section class="card">
    <div class="card-header">
      <div class="card-title">
        <span>2 · HEADLESS GHIDRA (PYGHIDRA) DECOMPILER</span>
        <span class="pill violet">ON-DEMAND · ADAPTIVE HEAP (4-8G) · 10M IDLE EXIT</span>
      </div>
      {#if ghidraProg}
        <span class="pill {ghidraProg.cached ? 'emerald' : 'amber'} mono">
          {ghidraProg.cached ? 'DISK CACHE HIT' : 'FRESH IMPORT'} · {ghidraProg.program_id}
        </span>
      {/if}
    </div>

    <div class="field-grid">
      <div class="field" style="width: 195px">
        <label for="gh-lang">SLEIGH Language ID (optional)</label>
        <input
          id="gh-lang"
          class="mono"
          type="text"
          bind:value={languageId}
          oninput={() => (languageFromHeader = false)}
          placeholder="auto (e.g. ARM:LE:32:Cortex)"
        />
      </div>

      <div class="field" style="width: 130px">
        <label for="gh-base">Base Addr (optional)</label>
        <input
          id="gh-base"
          class="mono"
          type="text"
          bind:value={baseAddress}
          oninput={() => (baseFromHeader = false)}
          placeholder="0x08000000"
        />
      </div>

      <div class="field" style="width: 112px">
        <label for="gh-timeout">Analysis Cap (s)</label>
        <input id="gh-timeout" class="mono" type="number" min="5" max="600" bind:value={analysisTimeoutSec} />
      </div>

      <label class="chk">
        <input type="checkbox" bind:checked={analyzeOnOpen} />
        Auto-analyze
      </label>

      <label class="chk">
        <input type="checkbox" bind:checked={forceReanalyze} />
        Force re-analyze
      </label>

      <button class="primary" disabled={!canRun || !targetPath || openingGhidra || Boolean(baseAddressError)} onclick={() => void runOpenBinary()}>
        {openingGhidra ? 'Opening in Ghidra…' : analyzeOnOpen ? 'Open & Analyze in Ghidra' : 'Fast Import (No Analysis)'}
      </button>
      {#if baseAddressError}
        <span class="pill crimson">{baseAddressError}</span>
      {/if}

      <div class="sep"></div>

      <div class="field" style="width: 150px">
        <label for="gh-ls">Search SLEIGH CPUs</label>
        <input
          id="gh-ls"
          class="mono"
          type="text"
          bind:value={langQuery}
          placeholder="cortex, mips, tricore…"
          onkeydown={(e) => e.key === 'Enter' && void runSearchLanguages()}
        />
      </div>
      <button disabled={!canRun || searchingLangs} onclick={() => void runSearchLanguages()}>
        {searchingLangs ? 'Searching…' : 'Find ISA'}
      </button>
    </div>

    {#if langRes}
      <div class="lang-chips" transition:slide={{ duration: 140 }}>
        <span class="mono muted" style="font-size:11px">{langRes.total_matched} match(es):</span>
        {#each langRes.languages as l (l.language_id)}
          <button
            class="chip mono"
            class:sel={languageId === l.language_id}
            title={l.description}
            onclick={() => {
              languageId = l.language_id;
              languageFromHeader = false;
            }}
          >
            {l.language_id}
          </button>
        {/each}
      </div>
    {/if}

    {#if ghidraProg}
      <div class="sub-panel" transition:slide={{ duration: 160 }}>
        <div class="mono ghidra-source"><span class="muted">Loaded program:</span> {ghidraProg.path}</div>
        <div class="meta-bar">
          <span class="pill violet mono">{ghidraProg.language_id}</span>
          <span class="pill mono">base {ghidraProg.image_base}</span>
          <span class="pill cyan mono">{ghidraProg.function_count} functions</span>
          {#if ghidraProg.analysis_timed_out}
            <span class="pill amber mono" title="Auto-analysis reached analysis_timeout_sec; partial database saved to cache">
              PARTIAL ANALYSIS (TIMED OUT)
            </span>
          {:else if ghidraProg.analyzed === false}
            <span class="pill amber mono">IMPORTED ONLY (NOT ANALYZED)</span>
          {/if}
          {#each ghidraProg.memory_blocks.slice(0, 8) as blk (blk.name)}
            <span class="pill mono" title="{blk.start}..{blk.end} ({formatBytes(blk.size)})">
              {blk.name} [{blk.permissions}]
            </span>
          {/each}
        </div>

        <!-- On-Demand Raw Firmware Tools: Define Function, Read Memory, Search Bytes, Analyze Range -->
        <div class="raw-tools-bar">
          <input class="mono" style="width: 130px" type="text" bind:value={rawToolAddr} placeholder="0x01000000" aria-label="Target virtual address" />
          <input class="mono" style="width: 130px" type="text" bind:value={rawToolName} placeholder="fn name (opt)" aria-label="Optional function name" />
          <input class="mono" style="width: 82px" type="number" min="1" max="4194304" bind:value={rawToolLen} aria-label="Byte length" title="Length in bytes (Read Mem ≤4096, Analyze Range ≤4 MiB)" />
          <button class="tiny primary" disabled={!canUseProgram || !rawToolAddr.trim() || runningRawTool !== null} onclick={() => void runDefineFunction()}>
            {runningRawTool === 'define' ? 'Defining…' : 'Define Fn'}
          </button>
          <button class="tiny" disabled={!canUseProgram || !rawToolAddr.trim() || runningRawTool !== null} onclick={() => void runReadMemory()}>
            {runningRawTool === 'read' ? 'Reading…' : 'Read Mem'}
          </button>
          <button class="tiny" disabled={!canUseProgram || !rawToolAddr.trim() || runningRawTool !== null} onclick={() => void runAnalyzeRange()}>
            {runningRawTool === 'range' ? 'Analyzing…' : 'Analyze Range'}
          </button>
          <input
            class="mono"
            style="flex: 1; min-width: 160px"
            type="text"
            bind:value={rawToolPattern}
            placeholder="Hex pattern e.g. 94 21 ?? 80"
            aria-label="Hex byte search pattern"
            onkeydown={(e) => e.key === 'Enter' && void runSearchBytes()}
          />
          <button class="tiny" disabled={!canUseProgram || !rawToolPattern.trim() || runningRawTool !== null} onclick={() => void runSearchBytes()}>
            {runningRawTool === 'search' ? 'Searching…' : 'Search Bytes'}
          </button>
        </div>

        {#if rangeAnalyzeRes}
          <div class="notice cyan mono" style="font-size: 11px; margin-bottom: 8px">
            Analyzed {rangeAnalyzeRes.start_address}..{rangeAnalyzeRes.end_address} ({formatBytes(rangeAnalyzeRes.range_bytes)}) · +{rangeAnalyzeRes.functions_added} new ({rangeAnalyzeRes.functions_in_range} in range){rangeAnalyzeRes.timed_out ? ' · timed out' : ''}
          </div>
        {/if}

        {#if byteSearchRes}
          <div class="raw-tool-out" in:slide={{ duration: 140 }}>
            <div class="meta-bar" style="margin-top:0">
              <span class="pill violet mono">SEARCH · {byteSearchRes.pattern}</span>
              <span class="pill mono">{byteSearchRes.returned}{byteSearchRes.truncated ? '+' : ''} match(es)</span>
              <button class="tiny" style="margin-left:auto" onclick={() => (byteSearchRes = null)}>Close</button>
            </div>
            <div class="lang-chips">
              {#each byteSearchRes.matches.slice(0, 30) as hit (hit.address)}
                <button
                  class="chip mono"
                  disabled={!canUseProgram || (!hit.function_address && runningRawTool !== null)}
                  title={`${hit.block_name || ''} ${hit.function ? `in ${hit.function}` : '(no function — click to inspect memory)'}`}
                  onclick={() => {
                    rawToolAddr = hit.address;
                    if (hit.function_address) void inspectFunction(hit.function_address, 'decompile');
                    else void runReadMemory(hit.address);
                  }}
                >
                  {hit.address}{hit.function ? ` (${hit.function})` : ''}
                </button>
              {:else}
                <span class="muted mono" style="font-size:11px">No matches in initialized memory.</span>
              {/each}
            </div>
          </div>
        {/if}

        {#if memReadRes}
          <div class="raw-tool-out" in:slide={{ duration: 140 }}>
            <div class="meta-bar" style="margin-top:0">
              <span class="pill cyan mono">MEM · {memReadRes.address} ({memReadRes.block_name} [{memReadRes.permissions}])</span>
              <span class="pill mono">{memReadRes.length} B</span>
              <button class="tiny" disabled={!canUseProgram || runningRawTool !== null} onclick={() => memReadRes && void runDefineFunction(memReadRes.address)}>Define Fn Here</button>
              <button class="tiny" style="margin-left:auto" onclick={() => (memReadRes = null)}>Close</button>
            </div>
            <pre class="code-box" style="max-height: 180px">{memReadRes.hex_dump.join('\n')}</pre>
          </div>
        {/if}

        <details class="rich-annot-box">
          <summary class="mono">Rich Ghidra Annotations (MMIO Labels, Structs &amp; Function Retyping)</summary>
          <div class="rich-grid">
            <div class="field-grid">
              <input class="mono" style="width:120px" bind:value={lblAddr} placeholder="0x4000c000" />
              <input class="mono" style="width:140px" bind:value={lblName} placeholder="UART0_BASE" />
              <input class="mono" style="width:120px" bind:value={lblType} placeholder="uint32_t / struct" />
              <input class="mono" style="flex:1; min-width:140px" bind:value={lblComment} placeholder="Comment…" />
              <button class="tiny primary" disabled={!canUseProgram || runningRich || !lblAddr.trim()} onclick={() => void runLabelAddress()}>
                Label Address
              </button>
            </div>
            <div class="field-grid">
              <input class="mono" style="width:130px" bind:value={structName} placeholder="Struct name" />
              <input class="mono" style="flex:1; min-width:220px" bind:value={structFieldsJson} placeholder="JSON fields…" />
              <button class="tiny primary" disabled={!canUseProgram || runningRich || !structName.trim()} onclick={() => void runDefineStruct()}>
                Define Struct
              </button>
            </div>
            <div class="field-grid">
              <input class="mono" style="width:130px" bind:value={retypeReturn} placeholder="Return (uint32_t)" />
              <input class="mono" style="flex:1; min-width:220px" bind:value={retypeParamsJson} placeholder="Params JSON…" />
              <button
                class="tiny primary"
                disabled={!canUseProgram || runningRich || !selectedFn}
                onclick={() => void runRetypeSelectedFn()}
              >
                Retype Selected Fn
              </button>
            </div>
            {#if richMsg}
              <div class="notice emerald mono" style="font-size:11px">{richMsg}</div>
            {/if}
          </div>
        </details>

        <div class="ghidra-split">
          <!-- Left Pane: Functions / String Xrefs -->
          <div class="gh-left">
            <div class="sub-tabs">
              <button
                class="chip"
                class:sel={ghidraListMode === 'functions'}
                onclick={() => (ghidraListMode = 'functions')}
              >
                Functions ({fnList?.total_matched ?? ghidraProg.function_count})
              </button>
              <button
                class="chip"
                class:sel={ghidraListMode === 'strings'}
                disabled={!canUseProgram}
                onclick={() => {
                  ghidraListMode = 'strings';
                  if (!ghidraStrs) void loadGhidraStrings();
                }}
              >
                String Xrefs
              </button>
            </div>

            {#if ghidraListMode === 'functions'}
              <div class="mini-filter">
                <input
                  class="mono"
                  type="text"
                  bind:value={fnFilter}
                  placeholder="Filter function…"
                  style="flex:1"
                  onkeydown={(e) => e.key === 'Enter' && void runListFunctions()}
                />
                <select class="mono" bind:value={fnSort} disabled={!canUseProgram || loadingFns} onchange={() => void runListFunctions()}>
                  <option value="address">Addr</option>
                  <option value="size">Size</option>
                  <option value="xrefs">Xrefs</option>
                </select>
                <button class="tiny" disabled={!canUseProgram || loadingFns} onclick={() => void runListFunctions()}>Go</button>
              </div>

              <div class="fn-scroll">
                {#each fnList?.functions ?? [] as fn (fn.address)}
                  <button
                    class="fn-row mono"
                    class:active={selectedFn?.address === fn.address}
                    aria-pressed={selectedFn?.address === fn.address}
                    disabled={!canUseProgram}
                    onclick={() => void inspectFunction(fn.address)}
                  >
                    <span class="fn-name">{fn.qualified_name}</span>
                    <span class="fn-meta">{fn.address} · {fn.size}B · {fn.incoming_xref_count} xrefs</span>
                  </button>
                {:else}
                  <div class="muted" style="padding: 12px; font-size: 11.5px">
                    {loadingFns ? 'Loading functions…' : 'No functions matched.'}
                  </div>
                {/each}
              </div>

              {#if fnList && fnList.total_matched > FUNCTION_PAGE_SIZE}
                <div class="pager mono">
                  <button
                    class="tiny"
                    disabled={!canUseProgram || loadingFns || !fnPageMatchesControls || fnOffset <= 0}
                    onclick={() => void runListFunctions(fnOffset - FUNCTION_PAGE_SIZE)}
                  >
                    Previous
                  </button>
                  <span>{fnOffset + 1}–{fnOffset + fnList.returned} / {fnList.total_matched}</span>
                  <button
                    class="tiny"
                    disabled={!canUseProgram || loadingFns || !fnPageMatchesControls || fnOffset + FUNCTION_PAGE_SIZE >= fnList.total_matched}
                    onclick={() => void runListFunctions(fnOffset + FUNCTION_PAGE_SIZE)}
                  >
                    Next
                  </button>
                </div>
              {/if}
            {:else}
              <div class="mini-filter">
                <input
                  class="mono"
                  type="text"
                  bind:value={ghidraStrFilter}
                  placeholder="Filter defined string…"
                  style="flex:1"
                  onkeydown={(e) => e.key === 'Enter' && void loadGhidraStrings()}
                />
                <button class="tiny" disabled={!canUseProgram || loadingGhidraStrs} onclick={() => void loadGhidraStrings()}>Go</button>
              </div>

              <div class="fn-scroll">
                {#each ghidraStrs?.strings ?? [] as s (`${s.address}-${s.text}`)}
                  <div class="sref-row mono">
                    <div class="sref-txt" title={s.text}>"{s.text}{s.text_truncated ? '…' : ''}"</div>
                    <div class="sref-links">
                      <span class="muted">{s.address} · {s.length_bytes}B</span>
                      {#each s.xrefs.slice(0, 4) as xr}
                        {@const location = `${xr.from_address} → ${xr.to_address}`}
                        {@const suffix = xr.offset_bytes ? ` +0x${xr.offset_bytes.toString(16)}` : ''}
                        {#if xr.function_address && xr.function}
                          {@const address = xr.function_address}
                          <button class="chip mono" disabled={!canUseProgram} title={location} onclick={() => void inspectFunction(address, 'decompile')}>
                            {xr.function}{suffix}
                          </button>
                        {:else}
                          <span class="muted" title={location}>{xr.from_address}{suffix}</span>
                        {/if}
                      {/each}
                      {#if s.xrefs.length > 4}
                        <span class="muted">4 of {s.xrefs.length}{s.xrefs_truncated ? '+' : ''} refs</span>
                      {/if}
                    </div>
                  </div>
                {:else}
                  <div class="muted" style="padding: 12px; font-size: 11.5px">
                    {loadingGhidraStrs ? 'Loading string xrefs…' : 'No defined strings matched.'}
                  </div>
                {/each}
              </div>
            {/if}
          </div>

          <!-- Right Pane: Decompiler / Disasm / Xrefs / Annotate -->
          <div class="gh-right">
            {#if !selectedFn}
              <div class="empty-detail">Select a function on the left to decompile C pseudocode, inspect disassembly, or view cross-references.</div>
            {:else}
              <div class="detail-head">
                <div class="sub-tabs">
                  <button
                    class="chip"
                    class:sel={fnDetailTab === 'decompile'}
                    disabled={!canUseProgram}
                    onclick={() => selectedFn && void inspectFunction(selectedFn.address, 'decompile')}
                  >
                    Decompiled C
                  </button>
                  <button
                    class="chip"
                    class:sel={fnDetailTab === 'disasm'}
                    disabled={!canUseProgram}
                    onclick={() => selectedFn && void inspectFunction(selectedFn.address, 'disasm')}
                  >
                    Disassembly
                  </button>
                  <button
                    class="chip"
                    class:sel={fnDetailTab === 'xrefs'}
                    disabled={!canUseProgram}
                    onclick={() => selectedFn && void inspectFunction(selectedFn.address, 'xrefs')}
                  >
                    Cross-References
                  </button>
                </div>
                {#if loadingDetail}
                  <span class="pill cyan mono">Loading…</span>
                {/if}
              </div>

              {#if fnDetailTab === 'decompile' && decompileRes}
                <div class="meta-bar" style="margin-top:0">
                  <span class="pill violet mono">{decompileRes.address}</span>
                  <span class="mono" style="font-weight:600">{decompileRes.signature}</span>
                </div>

                {#if decompileRes.called_functions.length > 0}
                  <div class="callee-bar mono">
                    <span class="muted">Calls:</span>
                    {#each decompileRes.called_functions.slice(0, 12) as c (`${c.address}-${c.name}`)}
                      <button class="chip mono" disabled={!canUseProgram} onclick={() => void inspectFunction(c.address, 'decompile')}>{c.name}</button>
                    {/each}
                    {#if decompileRes.called_functions.length > 12}
                      <span class="muted">12 of {decompileRes.called_functions.length}{decompileRes.called_functions_truncated ? '+' : ''}</span>
                    {/if}
                  </div>
                {/if}

                {#if decompileRes.c_code_truncated}
                  <div class="notice amber" role="status">Decompiled C output was truncated at the worker size limit.</div>
                {/if}
                <pre class="code-box decomp-code">{decompileRes.c_code}</pre>

                <!-- Persistent Function Annotation -->
                <div class="annotate-bar">
                  <input class="mono" style="width: 190px" type="text" bind:value={renameInput} placeholder="Rename function…" />
                  <input class="mono" style="flex: 1" type="text" bind:value={commentInput} placeholder="Persistent plate comment…" />
                  <button class="primary" disabled={!canUseProgram || savingAnnotation} onclick={() => void saveAnnotation()}>
                    {savingAnnotation ? 'Saving…' : 'Save Annotation'}
                  </button>
                  {#if annotationSavedMsg}
                    <span class="pill emerald mono">{annotationSavedMsg}</span>
                  {/if}
                </div>
              {:else if fnDetailTab === 'disasm' && disasmRes}
                <div class="meta-bar" style="margin-top:0">
                  <span class="pill violet mono">{disasmRes.name} @ {disasmRes.address}</span>
                  <span class="pill mono">{disasmRes.instruction_count} instructions{disasmRes.truncated ? ' (capped)' : ''}</span>
                </div>
                <pre class="code-box decomp-code">{disasmRes.instructions.map((ins) => `${ins.address}  ${ins.bytes.padEnd(20)}  ${ins.text}${ins.comment ? `  ; ${ins.comment}` : ''}`).join('\n')}</pre>
              {:else if fnDetailTab === 'xrefs' && xrefsRes}
                <div class="meta-bar" style="margin-top:0">
                  <span class="pill violet mono">{xrefsRes.resolved_function || xrefsRes.target} @ {xrefsRes.resolved_address}</span>
                  <span class="pill emerald mono">{xrefsRes.refs_to.length}{xrefsRes.refs_to_truncated ? '+' : ''} incoming</span>
                  <span class="pill cyan mono">{xrefsRes.refs_from.length}{xrefsRes.refs_from_truncated ? '+' : ''} outgoing</span>
                </div>
                <div class="xref-grid">
                  <div>
                    <div class="sub-lbl">INCOMING CALLERS / REFS TO</div>
                    <div class="table-wrap" style="max-height: 260px">
                      <table class="data-table mono">
                        <thead><tr><th>From</th><th>Function</th><th>Type</th></tr></thead>
                        <tbody>
                          {#each xrefsRes.refs_to as r, i (`to-${i}`)}
                            <tr>
                              <td class="c-cyan">{r.from_address}</td>
                              <td>
                                {#if r.from_function}
                                  <button class="chip mono" disabled={!canUseProgram} onclick={() => void inspectFunction(r.from_address, 'decompile')}>
                                    {r.from_function}
                                  </button>
                                {:else}
                                  <span class="muted">—</span>
                                {/if}
                              </td>
                              <td class="muted">{r.ref_type}</td>
                            </tr>
                          {:else}
                            <tr><td colspan="3" class="muted">None</td></tr>
                          {/each}
                        </tbody>
                      </table>
                    </div>
                  </div>
                  <div>
                    <div class="sub-lbl">OUTGOING CALLEES / REFS FROM</div>
                    <div class="table-wrap" style="max-height: 260px">
                      <table class="data-table mono">
                        <thead><tr><th>To</th><th>Target</th><th>Type</th></tr></thead>
                        <tbody>
                          {#each xrefsRes.refs_from as r, i (`from-${i}`)}
                            <tr>
                              <td class="c-cyan">{r.to_address}</td>
                              <td>
                                {#if r.to_function}
                                  <button class="chip mono" disabled={!canUseProgram} onclick={() => void inspectFunction(r.to_address, 'decompile')}>
                                    {r.to_function}
                                  </button>
                                {:else}
                                  <span class="muted">—</span>
                                {/if}
                              </td>
                              <td class="muted">{r.ref_type}</td>
                            </tr>
                          {:else}
                            <tr><td colspan="3" class="muted">None</td></tr>
                          {/each}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              {/if}
            {/if}
          </div>
        </div>
      </div>
    {/if}
  </section>

  <!-- Section 3: Kernel-Enforced bwrap Python Sandbox -->
  <section class="card">
    <div class="card-header">
      <div class="card-title">
        <span>3 · SANDBOXED PYTHON RUNNER (BWRAP)</span>
        <span class="pill emerald">NO NET · RO /in/* · 128 MiB /work · 512 MiB RAM</span>
      </div>
      <div class="preset-row">
        {#each PY_PRESETS as p (p.label)}
          <button class="chip" onclick={() => (pyCode = p.code)}>{p.label}</button>
        {/each}
      </div>
    </div>

    {#if targetPath || artifacts.length > 0 || pyExtraInputs.length > 0}
      <div class="mount-row">
        <span class="sub-lbl" style="margin:0">MOUNT READ-ONLY AT /in/* ({pyInputs.length}/64):</span>
        {#if targetPath}
          <button
            class="chip mono mount-target"
            class:sel={Boolean(pyDefaultInput)}
            aria-pressed={Boolean(pyDefaultInput)}
            onclick={() => togglePyInput(targetPath)}
          >
            Target: {targetPath}
          </button>
        {/if}
        {#each pyExtraInputs.filter((p) => p !== targetPath) as extraPath (extraPath)}
          <button
            class="chip mono sel"
            aria-pressed={true}
            onclick={() => togglePyInput(extraPath)}
          >
            {extraPath}
          </button>
        {/each}
        {#each artifacts.slice(0, 24).filter((artifact) => artifact.path !== targetPath && !pyExtraInputs.includes(artifact.path)) as a (a.path)}
          <button
            class="chip mono"
            aria-pressed={false}
            disabled={pyExtraInputs.length >= 63}
            onclick={() => togglePyInput(a.path)}
          >
            {a.path}
          </button>
        {/each}
      </div>
    {/if}

    <textarea
      class="mono py-editor"
      rows="7"
      bind:value={pyCode}
      spellcheck="false"
      placeholder="# INPUTS maps workspace paths/basenames -> Path('/in/...')&#10;# Write validated outputs to OUT_DIR (/work/out/) when Save Outputs is checked"
    ></textarea>

    <div class="py-footer">
      <div class="field" style="width: 100px">
        <label for="py-to">Timeout (s)</label>
        <input id="py-to" class="mono" type="number" min="1" max="30" step="1" bind:value={pyTimeout} />
      </div>
      <label class="chk">
        <input type="checkbox" bind:checked={pySaveOutputs} />
        Save <code>/work/out/*</code> to <code>analysis_cache/scripts/</code>
      </label>
      <button
        class="primary"
        style="margin-left:auto"
        disabled={!canRun || !pyCode.trim() || runningPy}
        onclick={() => void runSandboxPython()}
      >
        {runningPy ? 'Running in bwrap…' : 'Run Sandboxed Python'}
      </button>
    </div>

    {#if pyRes}
      <div class="sub-panel" transition:slide={{ duration: 160 }}>
        <div class="meta-bar">
          <span class="pill {pyRes.ok ? 'emerald' : 'crimson'} mono">exit {pyRes.exit_code}</span>
          <span class="pill mono">{pyRes.elapsed_sec.toFixed(2)}s</span>
          {#if pyRes.stdout_truncated || pyRes.stderr_truncated}
            <span class="pill amber mono">output capped at 64 KiB</span>
          {/if}
          {#each pyRes.saved_outputs as out (out.rel_path)}
            <button class="chip mono" onclick={() => selectTarget(out.rel_path)}>
              Saved: {out.rel_path} ({formatBytes(out.size_bytes)})
            </button>
          {/each}
        </div>
        {#if pyRes.stdout}
          <div class="sub-lbl">STDOUT</div>
          <pre class="code-box" style="max-height: 220px">{pyRes.stdout}</pre>
        {/if}
        {#if pyRes.stderr}
          <div class="sub-lbl">STDERR</div>
          <pre class="code-box" style="max-height: 180px; border-color: rgba(248,113,113,0.4)">{pyRes.stderr}</pre>
        {/if}
      </div>
    {/if}
  </section>
</div>

<style>
  .view-stack {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .row-actions,
  .preset-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .sep {
    width: 1px;
    height: 26px;
    background: var(--border);
    margin: 0 4px;
  }
  .sub-panel {
    margin-top: 10px;
    padding-top: 10px;
    border-top: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .sub-head,
  .meta-bar {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .sub-lbl {
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.08em;
    color: var(--text-2);
    margin-bottom: 4px;
  }
  .file-magic {
    font-size: 11.5px;
    color: var(--text-1);
    padding: 4px 8px;
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }
  .entropy-bar {
    position: relative;
    width: 100%;
    height: 16px;
    border-radius: var(--radius-sm);
    overflow: hidden;
    border: 1px solid var(--border);
  }
  .entropy-unsampled {
    background: repeating-linear-gradient(135deg, var(--bg-0) 0 3px, var(--border) 3px 4px);
  }
  .ent-seg {
    position: absolute;
    inset-block: 0;
  }
  .legend {
    margin-left: auto;
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px;
    font-size: 10.5px;
    color: var(--text-2);
  }
  .sw {
    display: inline-block;
    width: 8px;
    height: 8px;
    border-radius: 2px;
    margin-right: 4px;
    vertical-align: middle;
  }
  .ghidra-source,
  .mount-target {
    overflow-wrap: anywhere;
  }
  .table-wrap {
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    max-height: 240px;
    overflow: auto;
    background: var(--bg-0);
  }
  .data-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 11.5px;
  }
  .data-table th {
    position: sticky;
    top: 0;
    background: var(--bg-2);
    text-align: left;
    padding: 5px 8px;
    border-bottom: 1px solid var(--border);
    color: var(--text-2);
    font-weight: 600;
  }
  .data-table td {
    padding: 4px 8px;
    border-bottom: 1px solid rgba(35, 44, 59, 0.55);
  }
  .str-cell {
    max-width: 520px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .lang-chips,
  .mount-row,
  .callee-bar {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
    margin-top: 8px;
  }
  .chip {
    padding: 2px 7px;
    font-size: 11px;
    border-radius: 99px;
    background: var(--bg-0);
  }
  .chip.sel {
    background: var(--cyan-dim);
    border-color: var(--cyan);
    color: var(--cyan);
  }
  .chk {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 12px;
    color: var(--text-1);
  }
  .tiny {
    padding: 2px 8px;
    font-size: 11px;
  }
  .c-cyan {
    color: var(--cyan);
  }
  .muted {
    color: var(--text-2);
  }
  .ghidra-split {
    display: grid;
    grid-template-columns: 310px 1fr;
    gap: 10px;
    min-height: 360px;
  }
  .gh-left,
  .gh-right {
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg-0);
    padding: 8px;
    display: flex;
    flex-direction: column;
    gap: 7px;
    min-width: 0;
  }
  .sub-tabs,
  .detail-head,
  .mini-filter,
  .pager,
  .annotate-bar,
  .py-footer {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .detail-head {
    justify-content: space-between;
  }
  .fn-scroll {
    flex: 1 1 auto;
    max-height: 380px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  .fn-row {
    width: 100%;
    text-align: left;
    justify-content: space-between;
    flex-direction: column;
    align-items: flex-start;
    padding: 5px 7px;
    background: var(--bg-1);
    border: 1px solid var(--border);
    gap: 2px;
  }
  .fn-row:hover {
    border-color: var(--border-strong);
  }
  .fn-row.active {
    background: var(--violet-dim, rgba(167, 139, 250, 0.14));
    border-color: var(--violet);
  }
  .fn-name {
    color: var(--text-0);
    font-weight: 600;
    font-size: 11.5px;
    word-break: break-all;
  }
  .fn-meta {
    font-size: 10px;
    color: var(--text-2);
  }
  .sref-row {
    padding: 6px 7px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg-1);
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .sref-txt {
    font-size: 11px;
    color: var(--text-0);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .sref-links {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
    font-size: 10px;
  }
  .empty-detail {
    margin: auto;
    color: var(--text-2);
    font-size: 12px;
    text-align: center;
    padding: 24px;
  }
  .decomp-code {
    margin: 0;
    max-height: 360px;
    font-size: 11.5px;
    line-height: 1.45;
  }
  .xref-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 8px;
  }
  .py-editor {
    width: 100%;
    margin-top: 8px;
    font-size: 12px;
    line-height: 1.45;
    resize: vertical;
  }
  .py-footer {
    margin-top: 8px;
    align-items: flex-end;
  }
  .raw-tools-bar {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    margin: 8px 0;
    padding: 8px;
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }
  .raw-tool-out {
    margin-bottom: 8px;
    padding: 8px;
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }
  .rich-annot-box {
    margin-bottom: 8px;
    padding: 7px 9px;
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }
  .rich-annot-box summary {
    font-size: 11.5px;
    color: var(--cyan);
    cursor: pointer;
  }
  .rich-grid {
    display: flex;
    flex-direction: column;
    gap: 6px;
    margin-top: 8px;
  }
  @media (max-width: 980px) {
    .ghidra-split,
    .xref-grid {
      grid-template-columns: 1fr;
    }
  }
</style>
