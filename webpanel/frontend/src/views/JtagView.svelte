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
    'target/rp2040.cfg',
    'target/esp32.cfg',
  ];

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
  let resetAfter = $state(false);
  let writing = $state(false);
  let writeOutcome = $state.raw<{ image: string; response: ToolCallResponse<JtagWriteResult> } | null>(null);

  const binImages = $derived(bench.artifacts?.binary_images ?? []);
  const needsJtagControlForProbe = $derived(mode === 'dump_memory' || targetCfg.trim().length > 0);
  const dumpAddrError = $derived(
    mode === 'dump_memory' && !/^0x[0-9a-fA-F]{1,16}$/.test(startAddr.trim())
      ? 'Start address must be hex (e.g. 0x00000000)'
      : null,
  );
  const writeAddrError = $derived(
    !/^0x[0-9a-fA-F]{1,16}$/.test(writeAddr.trim()) ? 'Start address must be hex (e.g. 0x00000000)' : null,
  );
  const canRunProbe = $derived(
    bench.canInvokeRead &&
      !dumpAddrError &&
      (!needsJtagControlForProbe || bench.canInvokeWrite('control_jtag_target')),
  );

  async function runProbeOrDump(): Promise<void> {
    runningProbe = true;
    jtagRes = null;
    try {
      const args: Record<string, unknown> = {
        mode,
        transport,
        adapter_speed_khz: Number(speedKhz),
      };
      if (targetCfg.trim()) args.target_cfg = targetCfg.trim();
      if (mode === 'dump_memory') {
        args.start_address = startAddr.trim();
        args.length_bytes = Number(lengthBytes);
        if (dumpFilename.trim()) args.output_filename = dumpFilename.trim();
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
    controlling = true;
    ctrlRes = null;
    try {
      const res = await bench.callTool<JtagControlResult>('control_jtag_target', {
        action,
        target_cfg: targetCfg.trim(),
        transport,
        adapter_speed_khz: Number(speedKhz),
      });
      if (res.ok && res.result) ctrlRes = res.result;
    } finally {
      controlling = false;
    }
  }

  async function runWriteImage(): Promise<void> {
    const targetImage = writeImage;
    writing = true;
    writeOutcome = null;
    try {
      const res = await bench.callTool<JtagWriteResult>('jtag_write_image', {
        image_path: targetImage,
        target_cfg: targetCfg.trim(),
        start_address: writeAddr.trim(),
        target_mode: writeMode,
        transport,
        adapter_speed_khz: Number(speedKhz),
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
        disabled={!canRunProbe || runningProbe || (mode === 'dump_memory' && !targetCfg.trim())}
        onclick={() => void runProbeOrDump()}
      >
        {runningProbe ? 'Running OpenOCD…' : mode === 'dump_memory' ? 'Halt & Dump Memory' : targetCfg.trim() ? 'Scan Target' : 'Verify Config'}
      </button>
      {#if dumpAddrError}
        <span class="pill crimson">{dumpAddrError}</span>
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

        {#if jtagRes.tap_ids.length > 0}
          <div class="tap-row">
            <span class="muted">TAP IDs:</span>
            {#each jtagRes.tap_ids as tid}
              <span class="pill mono cyan">{tid}</span>
            {/each}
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
          <button class="amber" disabled={!bench.canInvokeWrite('control_jtag_target') || controlling || !targetCfg.trim()} onclick={() => void runControl('halt')}>Halt</button>
          <button class="primary" disabled={!bench.canInvokeWrite('control_jtag_target') || controlling || !targetCfg.trim()} onclick={() => void runControl('resume')}>Resume</button>
          <button class="amber" disabled={!bench.canInvokeWrite('control_jtag_target') || controlling || !targetCfg.trim()} onclick={() => void runControl('reset')}>Reset Run</button>
          <button class="amber" disabled={!bench.canInvokeWrite('control_jtag_target') || controlling || !targetCfg.trim()} onclick={() => void runControl('reset_halt')}>Reset Halt</button>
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
        <div class="notice amber" style="margin-bottom: 8px">
          Raw <code>.bin</code> only. Flash programming supports qualified SWD profiles: <strong>nRF52832 (512 KiB, 0x00000000)</strong> and <strong>STM32F1x MD/HD (0x08000000)</strong> with work-area disabled and host debugger readback.
        </div>
        <div class="field-grid">
          <div class="field" style="width: 135px">
            <label for="jw-mode">Target Mode</label>
            <select id="jw-mode" bind:value={writeMode}>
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
            <input id="jw-addr" class="mono" type="text" bind:value={writeAddr} />
          </div>
          <label class="chk">
            <input type="checkbox" bind:checked={resetAfter} />
            Reset after verify
          </label>
          <button
            class="danger"
            disabled={!bench.canInvokeWrite('jtag_write_image') || writing || !writeImage || !targetCfg.trim() || Boolean(writeAddrError)}
            onclick={() => void runWriteImage()}
          >
            {writing ? 'Writing & Verifying…' : 'Write + Readback'}
          </button>
          {#if writeAddrError}
            <span class="pill crimson">{writeAddrError}</span>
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
