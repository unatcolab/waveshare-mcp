<script lang="ts">
  import { slide } from 'svelte/transition';
  import { formatBytes, shortSha } from '../lib/api';
  import { bench } from '../lib/store.svelte';
  import type { JtagControlResult, JtagResult, JtagWriteResult, ToolCallResponse } from '../lib/types';

  const COMMON_TARGETS = [
    'target/nrf52.cfg',
    'target/nordic/nrf52.cfg',
    'target/stm32f1x.cfg',
    'target/stm32f4x.cfg',
    'target/st/stm32f1x.cfg',
    'target/rp2040.cfg',
    'target/esp32.cfg',
  ];

  const MAX_IMAGE_BYTES = 16 * 1024 * 1024;
  const ADDRESS_SPACE_END = 0x100000000n;
  const NRF_FLASH = { name: 'nRF52832', base: 0n, end: 0x00080000n, alignment: 4 };
  const STM_FLASH = { name: 'STM32F1x', base: 0x08000000n, end: 0x08080000n, alignment: 2 };

  function validDumpName(name: string): boolean {
    return name.length <= 241 && /^[A-Za-z0-9._-]+$/.test(name)
      && name !== '.' && name !== '..' && !name.endsWith('.verified.json');
  }

  function parseAddress(value: string): bigint | null {
    const text = value.trim();
    if (!/^0x[0-9a-fA-F]{1,16}$/.test(text)) return null;
    const address = BigInt(text);
    return address < ADDRESS_SPACE_END ? address : null;
  }

  function formatAddress(address: bigint): string {
    return `0x${address.toString(16).toUpperCase().padStart(8, '0')}`;
  }

  // Probe & Dump
  let mode = $state<'probe_only' | 'dump_memory'>('probe_only');
  let transport = $state<'swd' | 'jtag'>('swd');
  let speedKhz = $state(1000);
  let targetCfg = $state('');
  let startAddr = $state('0x00000000');
  let lengthBytes = $state(65536);
  let dumpFilename = $state('');
  let runningProbe = $state(false);
  let jtagRes = $state<JtagResult | null>(null);

  // Target Control (jtag_control)
  let controlling = $state(false);
  let ctrlRes = $state<JtagControlResult | null>(null);

  // Write Image (jtag_program)
  let writeMode = $state<'flash_program' | 'ram_download'>('flash_program');
  let writeImage = $state('');
  let writeAddr = $state('0x00000000');
  let writeAddrEdited = $state(false);
  let resetAfter = $state(false);
  let writing = $state(false);
  let writeOutcome = $state.raw<{ image: string; response: ToolCallResponse<JtagWriteResult> } | null>(null);

  const binImages = $derived(bench.artifacts?.binary_images ?? []);
  const needsJtagControlForProbe = $derived(mode === 'dump_memory' || targetCfg.trim().length > 0);
  const target = $derived(targetCfg.trim());
  const flashProfile = $derived(
    target === 'target/nrf52.cfg' || target === 'target/nordic/nrf52.cfg' ? NRF_FLASH
      : target === 'target/stm32f1x.cfg' || target === 'target/st/stm32f1x.cfg' ? STM_FLASH
      : null,
  );
  const jtagBusy = $derived(runningProbe || controlling || writing);
  const speedValid = $derived(Number.isInteger(speedKhz) && speedKhz >= 100 && speedKhz <= (transport === 'swd' ? 5000 : 60000));
  const dumpError = $derived.by(() => {
    if (mode !== 'dump_memory') return null;
    if (!target) return 'Enter a target profile to dump memory.';
    const start = parseAddress(startAddr);
    if (start === null) return 'Enter a 32-bit hex start address (0x00000000–0xFFFFFFFF).';
    if (!Number.isInteger(lengthBytes) || lengthBytes < 1 || lengthBytes > MAX_IMAGE_BYTES) {
      return 'Length must be 1–16,777,216 bytes.';
    }
    if (start + BigInt(lengthBytes) > ADDRESS_SPACE_END) return 'The dump extends beyond the 32-bit address space.';
    if (dumpFilename && !validDumpName(dumpFilename)) {
      return 'Use 1–241 ASCII letters, digits, dots, dashes or underscores. “.”, “..” and .verified.json are reserved.';
    }
    return null;
  });
  const writeError = $derived.by(() => {
    if (!speedValid) return 'Enter a valid whole-number adapter speed above.';
    if (!target) return 'Enter a target profile above.';
    if (writeMode === 'flash_program' && (transport !== 'swd' || !flashProfile)) {
      return 'Flash programming requires SWD and a qualified nRF52832 or STM32F1x target profile.';
    }
    const start = parseAddress(writeAddr);
    if (start === null) return 'Enter a 32-bit hex start address (0x00000000–0xFFFFFFFF).';
    if (!writeImage) return 'Select a workspace .bin image.';
    const image = binImages.find((img) => img.path === writeImage);
    if (!image) return 'The selected image is no longer in the artifact catalog.';
    const size = image.size_bytes;
    if (!Number.isInteger(size) || size < 1 || size > MAX_IMAGE_BYTES) return 'Image must be 1–16,777,216 bytes.';
    const end = start + BigInt(size);
    if (end > ADDRESS_SPACE_END) return 'The image extends beyond the 32-bit address space.';
    if (writeMode === 'flash_program' && flashProfile) {
      const { name, base, end: limit, alignment } = flashProfile;
      if (start < base || end > limit) {
        return `${name} image must fit in main flash [${formatAddress(base)}, ${formatAddress(limit)}).`;
      }
      if (start % BigInt(alignment) !== 0n || size % alignment !== 0) {
        return `${name} flash address and image length must be ${alignment}-byte aligned.`;
      }
    }
    return null;
  });
  const canRunProbe = $derived(
    bench.canInvokeRead && !jtagBusy && speedValid && !dumpError &&
      (!needsJtagControlForProbe || bench.canInvokeWrite('control_jtag_target')),
  );
  const canRunControl = $derived(bench.canInvokeWrite('control_jtag_target') && !jtagBusy && speedValid && Boolean(target));
  const canRunWrite = $derived(bench.canInvokeWrite('jtag_write_image') && !jtagBusy && !writeError);

  $effect(() => {
    const profileBase = flashProfile?.base ?? 0n;
    const modeNow = writeMode;
    if (!writeAddrEdited) {
      writeAddr = formatAddress(modeNow === 'ram_download' ? 0x20000000n : profileBase);
    }
  });

  function setWriteMode(next: typeof writeMode): void {
    if (next === writeMode) return;
    writeMode = next;
  }

  async function runProbeOrDump(): Promise<void> {
    if (!canRunProbe) return;
    runningProbe = true;
    jtagRes = null;
    try {
      const args: Record<string, unknown> = {
        mode,
        transport,
        adapter_speed_khz: speedKhz,
      };
      if (target) args.target_cfg = target;
      if (mode === 'dump_memory') {
        args.start_address = startAddr.trim();
        args.length_bytes = lengthBytes;
        if (dumpFilename) args.output_filename = dumpFilename;
      }
      const res = await bench.callTool<JtagResult>('jtag_probe_and_dump', args);
      if (res.ok && res.result) {
        jtagRes = res.result;
        if (res.result.output_path) void bench.refreshArtifacts();
      }
    } finally {
      runningProbe = false;
    }
  }

  async function runControl(action: 'halt' | 'resume' | 'reset' | 'reset_halt'): Promise<void> {
    if (!canRunControl) return;
    controlling = true;
    ctrlRes = null;
    try {
      const res = await bench.callTool<JtagControlResult>('control_jtag_target', {
        action,
        target_cfg: target,
        transport,
        adapter_speed_khz: speedKhz,
      });
      if (res.ok && res.result) ctrlRes = res.result;
    } finally {
      controlling = false;
    }
  }

  async function runWriteImage(): Promise<void> {
    if (!canRunWrite) return;
    const targetImage = writeImage;
    writing = true;
    writeOutcome = null;
    try {
      const res = await bench.callTool<JtagWriteResult>('jtag_write_image', {
        image_path: targetImage,
        target_cfg: target,
        start_address: writeAddr.trim(),
        target_mode: writeMode,
        transport,
        adapter_speed_khz: speedKhz,
        reset_after: resetAfter,
      });
      writeOutcome = { image: targetImage, response: res };
    } finally {
      writing = false;
    }
  }
</script>

<div class="view-stack">
  <section class="card">
    <div class="card-header">
      <div class="card-title">
        <span>JTAG / SWD PROBE & MEMORY DUMP (CH347 M3 / CH347F)</span>
        <span class="pill cyan">OpenOCD · pidfd supervised</span>
      </div>
      <div class="seg">
        <button class:active={transport === 'swd'} onclick={() => { transport = 'swd'; if (speedKhz > 5000) speedKhz = 5000; }}>SWD</button>
        <button class:active={transport === 'jtag'} onclick={() => (transport = 'jtag')}>JTAG</button>
      </div>
    </div>

    <div class="field-grid">
      <div class="field" style="width: 145px">
        <label for="jtag-mode">Operation</label>
        <select id="jtag-mode" bind:value={mode}>
          <option value="probe_only">probe_only</option>
          <option value="dump_memory">dump_memory (halts)</option>
        </select>
      </div>

      <div class="field" style="width: 120px">
        <label for="jtag-spd">Speed kHz {transport === 'swd' ? '(≤5000)' : ''}</label>
        <input
          id="jtag-spd"
          class="mono"
          type="number"
          min="100"
          max={transport === 'swd' ? 5000 : 60000}
          step="100"
          bind:value={speedKhz}
        />
      </div>

      <div class="field" style="min-width: 210px; flex: 1">
        <label for="jtag-cfg">Target Profile (empty = hardware-free config check)</label>
        <input id="jtag-cfg" class="mono" list="jtag-cfgs" type="text" bind:value={targetCfg} placeholder="target/nrf52.cfg" />
        <datalist id="jtag-cfgs">
          {#each COMMON_TARGETS as t}
            <option value={t}></option>
          {/each}
        </datalist>
      </div>

      {#if mode === 'dump_memory'}
        <div class="field" style="width: 125px">
          <label for="jtag-addr">Start Address</label>
          <input id="jtag-addr" class="mono" type="text" bind:value={startAddr} placeholder="0x00000000" />
        </div>
        <div class="field" style="width: 125px">
          <label for="jtag-len">Length (bytes)</label>
          <input id="jtag-len" class="mono" type="number" min="1" max="16777216" bind:value={lengthBytes} />
        </div>
        <div class="field" style="width: 165px">
          <label for="jtag-out">Output Name (optional)</label>
          <input id="jtag-out" class="mono" type="text" bind:value={dumpFilename} placeholder="auto-generated" />
        </div>
      {/if}

      <button
        class={needsJtagControlForProbe ? 'amber' : 'primary'}
        disabled={!canRunProbe}
        onclick={() => void runProbeOrDump()}
      >
        {runningProbe ? 'Running OpenOCD…' : mode === 'dump_memory' ? 'Halt & Dump Memory' : targetCfg.trim() ? 'Scan Target' : 'Verify Config'}
      </button>
      {#if !speedValid || dumpError}
        <span class="pill crimson">{!speedValid ? 'Enter a valid whole-number adapter speed.' : dumpError}</span>
      {/if}
    </div>

    {#if needsJtagControlForProbe && !bench.hasTool('control_jtag_target')}
      <div class="notice amber" style="margin-top: 8px">
        Loading a <code>target_cfg</code> or running <code>dump_memory</code> requires startup capability <code>jtag_control</code>. Leave <code>target_cfg</code> blank for a read-only config/attachment check.
      </div>
    {/if}

    {#if jtagRes}
      <div class="result-block" transition:slide={{ duration: 180 }}>
        <div class="res-meta">
          <span class="pill cyan mono">{jtagRes.mode}</span>
          {#if jtagRes.target_state_before}
            <span class="pill mono">before: {jtagRes.target_state_before}</span>
          {/if}
          {#if jtagRes.target_left_halted}
            <span class="pill amber">TARGET LEFT HALTED</span>
          {/if}
          {#if jtagRes.sha256}
            <span class="pill emerald mono" title={jtagRes.sha256}>sha {shortSha(jtagRes.sha256)}</span>
          {/if}
          {#if jtagRes.output_path}
            <button onclick={() => jtagRes?.output_path && bench.openArtifactInHex(jtagRes.output_path)}>Inspect Dump</button>
            {#if bench.analysisConnected}
              <button onclick={() => jtagRes?.output_path && bench.openInAnalysis(jtagRes.output_path)}>Analyze</button>
            {/if}
          {/if}
          {#if jtagRes.audit_id}
            <button onclick={() => bench.jumpToAudit(jtagRes?.audit_id)}>Audit</button>
          {/if}
        </div>

        {#if jtagRes.tap_ids.length > 0 || jtagRes.tap_ids_truncated}
          <div class="tap-row">
            <span class="muted">TAP IDs:</span>
            {#each jtagRes.tap_ids as tid}
              <span class="pill mono cyan">{tid}</span>
            {/each}
            {#if jtagRes.tap_ids_truncated}
              <span class="pill amber">TAP list truncated</span>
            {/if}
          </div>
        {/if}

        {#if jtagRes.openocd_log_tail}
          <details open>
            <summary class="mono muted">OpenOCD log tail</summary>
            <pre class="code-box" style="margin-top:6px; max-height:190px">{jtagRes.openocd_log_tail}</pre>
          </details>
        {/if}
      </div>
    {/if}
  </section>

  <!-- Target Control & Programming -->
  <div class="two-col">
    <section class="card">
      <div class="card-header">
        <div class="card-title">
          <span>TARGET CONTROL</span>
          <span class="pill {bench.hasTool('control_jtag_target') ? 'amber' : ''}">jtag_control</span>
        </div>
      </div>

      {#if !bench.hasTool('control_jtag_target')}
        <div class="gated-lock">
          <span><code>control_jtag_target</code> not registered.</span>
          <span class="mono">jtag_control</span>
        </div>
      {:else}
        <div class="ctrl-strip">
          <button class="amber" disabled={!canRunControl} onclick={() => void runControl('halt')}>Halt</button>
          <button class="primary" disabled={!canRunControl} onclick={() => void runControl('resume')}>Resume</button>
          <button class="amber" disabled={!canRunControl} onclick={() => void runControl('reset')}>Reset Run</button>
          <button class="amber" disabled={!canRunControl} onclick={() => void runControl('reset_halt')}>Reset Halt</button>
        </div>
        {#if !targetCfg.trim()}
          <div class="muted" style="margin-top: 6px; font-size: 11px;">Enter a <code>target_cfg</code> above to enable target controls.</div>
        {/if}
        {#if ctrlRes}
          <div class="result-block" transition:slide={{ duration: 160 }}>
            <div class="res-meta">
              <span class="pill {ctrlRes.ok ? 'emerald' : 'crimson'} mono">{ctrlRes.action} · {ctrlRes.ok ? 'OK' : 'FAILED'}</span>
              <button onclick={() => ctrlRes && bench.jumpToAudit(ctrlRes.audit_id)}>Audit</button>
            </div>
            {#if ctrlRes.openocd_log_tail}
              <pre class="code-box" style="max-height:130px">{ctrlRes.openocd_log_tail}</pre>
            {/if}
          </div>
        {/if}
      {/if}
    </section>

    <section class="card">
      <div class="card-header">
        <div class="card-title">
          <span>JTAG / SWD IMAGE WRITE</span>
          <span class="pill {bench.hasTool('jtag_write_image') ? 'crimson' : ''}">jtag_program</span>
        </div>
      </div>

      {#if !bench.hasTool('jtag_write_image')}
        <div class="gated-lock">
          <span><code>jtag_write_image</code> not registered.</span>
          <span class="mono">jtag_program</span>
        </div>
      {:else}
        {#if writeMode === 'flash_program'}
          <div class="notice crimson" style="margin-bottom: 8px">
            <strong>Flash programming erases every page the image touches.</strong>
            This can wipe existing bytes outside the image on those pages. Readback verifies only the written image extent.
          </div>
        {:else}
          <div class="notice amber" style="margin-bottom: 8px">
            RAM copy does not erase flash. The image must fit the bench’s configured RAM range.
          </div>
        {/if}
        <div class="field-grid">
          <div class="field" style="width: 135px">
            <label for="jw-mode">Target Mode</label>
            <select id="jw-mode" value={writeMode} onchange={(e) => setWriteMode(e.currentTarget.value as typeof writeMode)}>
              <option value="flash_program">flash_program</option>
              <option value="ram_download">ram_download</option>
            </select>
          </div>
          <div class="field" style="flex: 1; min-width: 160px">
            <label for="jw-img">Workspace .bin</label>
            <select id="jw-img" class="mono" bind:value={writeImage}>
              <option value="">Select .bin image…</option>
              {#each binImages as img (img.path)}
                <option value={img.path}>{img.path} ({formatBytes(img.size_bytes)})</option>
              {/each}
            </select>
          </div>
          <div class="field" style="width: 118px">
            <label for="jw-addr">Start Address</label>
            <input id="jw-addr" class="mono" type="text" bind:value={writeAddr} oninput={() => (writeAddrEdited = true)} />
          </div>
          <label class="chk">
            <input type="checkbox" bind:checked={resetAfter} />
            Reset after verify
          </label>
          <button
            class="danger"
            disabled={!canRunWrite}
            onclick={() => void runWriteImage()}
          >
            {writing ? 'Writing & Verifying…' : 'Write + Readback'}
          </button>
          {#if writeError}
            <span class="pill crimson">{writeError}</span>
          {/if}
        </div>
      {/if}
      {#if writeOutcome}
        {@const result = writeOutcome.response.result}
        {@const auditId = result?.audit_id ?? writeOutcome.response.audit_id}
        <div class="res-meta" role="status">
          {#if writeOutcome.response.ok && result}
            <span class="pill {result.verified ? 'emerald' : 'crimson'}">
              {result.verified ? 'HOST READBACK MATCH ✓' : 'VERIFY FAILED'}
            </span>
            <span class="pill mono">{result.start_address}</span>
            {#if result.implies_erase}
              <span class="pill amber">Intersecting flash pages erased</span>
            {/if}
            <span>Readback covers only the written image extent.</span>
          {:else}
            <span class="pill crimson">WRITE NOT CONFIRMED</span>
            <span>{writeOutcome.response.message || 'No write result was returned.'}</span>
          {/if}
          <code class="result-image">{writeOutcome.image}</code>
          {#if auditId}
            <button onclick={() => bench.jumpToAudit(auditId)}>Audit</button>
          {/if}
        </div>
      {/if}
    </section>
  </div>
</div>

<style>
  .view-stack {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .seg {
    display: inline-flex;
    gap: 3px;
  }
  .seg button {
    padding: 3px 9px;
    font-size: 11px;
    background: var(--bg-0);
  }
  .seg button.active {
    background: var(--cyan-dim);
    border-color: var(--cyan);
    color: var(--cyan);
  }
  .result-block {
    margin-top: 10px;
    display: flex;
    flex-direction: column;
    gap: 7px;
  }
  .res-meta {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .tap-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .ctrl-strip {
    display: flex;
    gap: 7px;
    flex-wrap: wrap;
  }
  .two-col {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
    gap: 10px;
  }
  .chk {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 12px;
    color: var(--text-1);
    padding-bottom: 5px;
  }
  .muted {
    color: var(--text-2);
    font-size: 11.5px;
    cursor: pointer;
  }
</style>
