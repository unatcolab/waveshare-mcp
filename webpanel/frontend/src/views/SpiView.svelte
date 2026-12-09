<script lang="ts">
  import { slide } from 'svelte/transition';
  import { formatBytes, shortSha } from '../lib/api';
  import { bench } from '../lib/store.svelte';
  import type { SpiDumpResult, SpiEraseResult, SpiProbeResult, SpiWriteResult, ToolCallResponse } from '../lib/types';

  const SPISPEEDS = ['468.75K', '937.5K', '1.875M', '3.75M', '7.5M', '15M', '30M', '60M'] as const;

  let readSpeed = $state<(typeof SPISPEEDS)[number]>('1.875M');
  let writeSpeed = $state<(typeof SPISPEEDS)[number]>('937.5K');
  let selectedChip = $state('');

  // Probe
  let probing = $state(false);
  let probeRes = $state<SpiProbeResult | null>(null);

  // Verified dual-read dump (spi_acquire)
  let dumpFilename = $state('spi_dump.bin');
  let dumping = $state(false);
  let dumpRes = $state<SpiDumpResult | null>(null);

  // Program (spi_program)
  let writeImagePath = $state('');
  let programming = $state(false);
  let writeOutcome = $state.raw<{ image: string; response: ToolCallResponse<SpiWriteResult> } | null>(null);

  // Erase (spi_erase)
  let eraseBackupSha = $state('');
  let erasing = $state(false);
  let eraseRes = $state<SpiEraseResult | null>(null);

  const binImages = $derived(bench.artifacts?.binary_images ?? []);
  const verifiedBackups = $derived(bench.artifacts?.verified_backups ?? []);

  async function runProbe(): Promise<void> {
    probing = true;
    probeRes = null;
    selectedChip = '';
    try {
      const res = await bench.callTool<SpiProbeResult>('probe_spi_flash', {
        programmer: 'ch347_spi',
        spispeed: readSpeed,
      });
      if (res.ok && res.result) {
        probeRes = res.result;
        if (res.result.detected_chips.length === 1) {
          selectedChip = res.result.detected_chips[0].model;
        }
      }
    } finally {
      probing = false;
    }
  }

  async function runDump(): Promise<void> {
    dumping = true;
    dumpRes = null;
    try {
      const args: Record<string, unknown> = {
        output_filename: dumpFilename.trim(),
        programmer: 'ch347_spi',
        spispeed: readSpeed,
      };
      if (selectedChip.trim()) args.chip_name = selectedChip.trim();
      const res = await bench.callTool<SpiDumpResult>('dump_spi_flash_verified', args);
      if (res.ok && res.result) {
        dumpRes = res.result;
        void bench.refreshArtifacts();
      }
    } finally {
      dumping = false;
    }
  }

  async function runWrite(): Promise<void> {
    const targetImage = writeImagePath;
    programming = true;
    writeOutcome = null;
    try {
      const args: Record<string, unknown> = {
        image_path: targetImage,
        programmer: 'ch347_spi',
        spispeed: writeSpeed,
      };
      if (selectedChip.trim()) args.chip_name = selectedChip.trim();
      const res = await bench.callTool<SpiWriteResult>('write_spi_flash_verified', args);
      writeOutcome = { image: targetImage, response: res };
      if (res.ok) void bench.refreshArtifacts();
    } finally {
      programming = false;
    }
  }

  async function runErase(): Promise<void> {
    erasing = true;
    eraseRes = null;
    try {
      const res = await bench.callTool<SpiEraseResult>('erase_spi_flash_chip', {
        chip_name: selectedChip.trim(),
        pre_erase_dump_sha256: eraseBackupSha.trim().toLowerCase(),
        programmer: 'ch347_spi',
        spispeed: writeSpeed,
      });
      if (res.ok && res.result) {
        eraseRes = res.result;
        void bench.refreshArtifacts();
      }
    } finally {
      erasing = false;
    }
  }
</script>

<div class="view-stack">
  <!-- Probe -->
  <section class="card">
    <div class="card-header">
      <div class="card-title">
        <span>SPI NOR FLASH PROBE (CH347 M1 / CH347F)</span>
        <span class="pill cyan">flashrom --flash-name</span>
      </div>
      <div class="speed-strip">
        {#each SPISPEEDS as spd}
          <button
            class="spd-btn mono"
            class:active={readSpeed === spd}
            onclick={() => (readSpeed = spd)}
          >
            {spd}
          </button>
        {/each}
      </div>
    </div>

    <div class="field-grid">
      <div class="field" style="min-width: 210px">
        <label for="spi-chip">Selected Chip (-c, optional unless ambiguous)</label>
        <input id="spi-chip" class="mono" type="text" bind:value={selectedChip} placeholder="e.g. W25Q64.V" />
      </div>
      <button class="primary" disabled={!bench.canInvokeRead || probing} onclick={() => void runProbe()}>
        {probing ? 'Probing SPI…' : `Probe Flash @ ${readSpeed}`}
      </button>
    </div>

    {#if probeRes}
      <div class="result-block" transition:slide={{ duration: 180 }}>
        {#if probeRes.voltage_warning}
          <div class="notice amber">{probeRes.voltage_warning}</div>
        {/if}

        <div class="res-meta">
          <span class="pill cyan mono">PID {probeRes.adapter_pid}</span>
          <span class="pill mono">{probeRes.spispeed}</span>
          <span class="pill mono">{probeRes.detected_chips.length} chip candidate(s)</span>
        </div>

        {#if probeRes.detected_chips.length > 0}
          <div class="chip-grid">
            {#each probeRes.detected_chips as chip (chip.model)}
              <button
                class="chip-card"
                class:picked={selectedChip === chip.model}
                onclick={() => (selectedChip = chip.model)}
              >
                <span class="mono chip-model">{chip.model}</span>
                <span class="chip-vendor">{chip.vendor}</span>
                <span class="mono chip-size">{chip.size_kb ? `${chip.size_kb} KiB` : 'size n/a'}</span>
              </button>
            {/each}
          </div>
        {/if}

        {#if probeRes.raw_stdout_tail}
          <details>
            <summary class="mono muted">flashrom output tail</summary>
            <pre class="code-box" style="margin-top:6px; max-height:170px">{probeRes.raw_stdout_tail}</pre>
          </details>
        {/if}
      </div>
    {/if}
  </section>

  <!-- Verified Dual-Read Acquisition -->
  <section class="card">
    <div class="card-header">
      <div class="card-title">
        <span>VERIFIED DUAL-READ DUMP</span>
        <span class="pill {bench.hasTool('dump_spi_flash_verified') ? 'amber' : ''}">capability: spi_acquire</span>
      </div>
      <span class="head-note">Two full reads + SHA-256 compare; flashrom -r may alter chip protection</span>
    </div>

    {#if !bench.hasTool('dump_spi_flash_verified')}
      <div class="gated-lock">
        <span><code>dump_spi_flash_verified</code> is not registered.</span>
        <span class="mono">Restart with --allow-writes --write-capabilities spi_acquire</span>
      </div>
    {:else}
      <div class="field-grid">
        <div class="field" style="min-width: 240px">
          <label for="spi-dump-name">Output Filename (in workspace/dumps/)</label>
          <input id="spi-dump-name" class="mono" type="text" bind:value={dumpFilename} />
        </div>
        <button
          class="amber"
          disabled={!bench.canInvokeWrite('dump_spi_flash_verified') || dumping || !dumpFilename.trim()}
          onclick={() => void runDump()}
        >
          {dumping ? 'Dual-Reading & Hashing…' : `Dump Verified @ ${readSpeed}`}
        </button>
      </div>

      {#if dumpRes}
        <div class="res-meta" style="margin-top: 10px" transition:slide={{ duration: 160 }}>
          <span class="pill {dumpRes.verified ? 'emerald' : 'crimson'}">
            {dumpRes.verified ? 'DUAL-READ SHA VERIFIED ✓' : 'MISMATCH'}
          </span>
          <span class="pill mono">{formatBytes(dumpRes.size_bytes)}</span>
          <span class="pill mono" title={dumpRes.sha256}>sha {shortSha(dumpRes.sha256)}</span>
          <span class="pill mono">{dumpRes.elapsed_sec.toFixed(1)}s</span>
          <button onclick={() => dumpRes && bench.openArtifactInHex(dumpRes.output_path)}>Inspect Hex</button>
          {#if bench.analysisConnected}
            <button onclick={() => dumpRes && bench.openInAnalysis(dumpRes.output_path)}>Analyze</button>
          {/if}
          <button onclick={() => dumpRes && bench.jumpToAudit(dumpRes.audit_id)}>Audit</button>
        </div>
      {/if}
    {/if}
  </section>

  <!-- Program & Erase Row -->
  <div class="two-col">
    <section class="card">
      <div class="card-header">
        <div class="card-title">
          <span>PROGRAM FLASH</span>
          <span class="pill {bench.hasTool('write_spi_flash_verified') ? 'crimson' : ''}">spi_program</span>
        </div>
      </div>

      {#if !bench.hasTool('write_spi_flash_verified')}
        <div class="gated-lock">
          <span><code>write_spi_flash_verified</code> not armed.</span>
          <span class="mono">spi_program</span>
        </div>
      {:else}
        <div class="notice amber" style="margin-bottom: 8px">
          Always takes a mandatory verified pre-write backup first. Short images pad remainder with <code>0xFF</code>.
        </div>
        <div class="field-grid">
          <div class="field" style="flex:1; min-width: 170px">
            <label for="spi-img">Workspace .bin Image</label>
            <select id="spi-img" class="mono" bind:value={writeImagePath}>
              <option value="">Select workspace image…</option>
              {#each binImages as img (img.path)}
                <option value={img.path}>{img.path} ({formatBytes(img.size_bytes)})</option>
              {/each}
            </select>
          </div>
          <div class="field" style="width: 96px">
            <label for="spi-wspd">Write Speed</label>
            <select id="spi-wspd" class="mono" bind:value={writeSpeed}>
              {#each SPISPEEDS as spd}
                <option value={spd}>{spd}</option>
              {/each}
            </select>
          </div>
          <button
            class="danger"
            disabled={!bench.canInvokeWrite('write_spi_flash_verified') || programming || !writeImagePath}
            onclick={() => void runWrite()}
          >
            {programming ? 'Programming…' : 'Program + Verify'}
          </button>
        </div>
      {/if}
      {#if writeOutcome}
        {@const result = writeOutcome.response.result}
        {@const auditId = result?.audit_id ?? writeOutcome.response.audit_id}
        <div class="res-meta" role="status">
          {#if writeOutcome.response.ok && result}
            <span class="pill {result.verified ? 'emerald' : 'crimson'}">
              {result.verified ? 'READBACK MATCH ✓' : 'VERIFY FAILED'}
            </span>
            <span class="pill mono">backup {shortSha(result.backup_sha256)}</span>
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

    <section class="card">
      <div class="card-header">
        <div class="card-title">
          <span>ERASE CHIP</span>
          <span class="pill {bench.hasTool('erase_spi_flash_chip') ? 'crimson' : ''}">spi_erase</span>
        </div>
      </div>

      {#if !bench.hasTool('erase_spi_flash_chip')}
        <div class="gated-lock">
          <span><code>erase_spi_flash_chip</code> not armed.</span>
          <span class="mono">spi_erase</span>
        </div>
      {:else}
        <div class="notice crimson" style="margin-bottom: 8px">
          Allowlisted ≤16 MiB linear SPI NOR main arrays (<code>SST25VF016B</code>, <code>W25Q16/32/64</code>, <code>MX25L64/128</code>, <code>GD25Q16/32/64/128</code>). Ambiguous probes are refused; requires matching verified backup in <code>dumps/</code>.
        </div>
        <div class="field-grid">
          {#if verifiedBackups.length > 0}
            <div class="field" style="width: 100%">
              <label for="spi-bk">Auto-fill from Verified Backup</label>
              <select
                id="spi-bk"
                class="mono"
                onchange={(e) => {
                  const sel = verifiedBackups.find((b) => b.path === (e.currentTarget as HTMLSelectElement).value);
                  if (sel) {
                    if (sel.sha256) eraseBackupSha = sel.sha256;
                    if (sel.chip_name) selectedChip = sel.chip_name;
                  }
                }}
              >
                <option value="">Choose verified backup in dumps/…</option>
                {#each verifiedBackups as bk (bk.path)}
                  <option value={bk.path}>{bk.name} · {bk.chip_name || '?'} · {shortSha(bk.sha256)}</option>
                {/each}
              </select>
            </div>
          {/if}
          <div class="field" style="flex:1; min-width: 180px">
            <label for="spi-sha">Pre-Erase Backup SHA-256 (64 hex chars)</label>
            <input id="spi-sha" class="mono" type="text" bind:value={eraseBackupSha} placeholder="64-char lowercase sha256" />
          </div>
          <button
            class="danger"
            disabled={!bench.canInvokeWrite('erase_spi_flash_chip') || erasing || !selectedChip.trim() || !/^[0-9a-fA-F]{64}$/.test(eraseBackupSha.trim())}
            onclick={() => void runErase()}
          >
            {erasing ? 'Erasing…' : 'Erase + Blank Check'}
          </button>
        </div>

        {#if eraseRes}
          <div class="res-meta" style="margin-top: 8px" transition:slide={{ duration: 160 }}>
            <span class="pill {eraseRes.blank_verified ? 'emerald' : 'crimson'}">
              {eraseRes.blank_verified ? 'BLANK 0xFF VERIFIED ✓' : 'BLANK CHECK FAILED'}
            </span>
            <span class="pill mono">{eraseRes.elapsed_sec.toFixed(1)}s</span>
            <button onclick={() => eraseRes && bench.jumpToAudit(eraseRes.audit_id)}>Audit</button>
          </div>
        {/if}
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
  .head-note {
    font-size: 11px;
    color: var(--text-2);
  }
  .speed-strip {
    display: flex;
    gap: 3px;
    flex-wrap: wrap;
  }
  .spd-btn {
    padding: 2px 6px;
    font-size: 10.5px;
    background: var(--bg-0);
  }
  .spd-btn.active {
    background: var(--cyan-dim);
    border-color: var(--cyan);
    color: var(--cyan);
  }
  .result-block {
    margin-top: 10px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .res-meta {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .chip-grid {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .chip-card {
    flex-direction: column;
    align-items: flex-start;
    padding: 7px 10px;
    background: var(--bg-0);
    gap: 2px;
  }
  .chip-card.picked {
    border-color: var(--cyan);
    background: var(--cyan-dim);
  }
  .chip-model {
    font-weight: 700;
    color: var(--text-0);
  }
  .chip-vendor {
    font-size: 11px;
    color: var(--text-2);
  }
  .chip-size {
    font-size: 11px;
    color: var(--cyan);
  }
  .two-col {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
    gap: 10px;
  }
  .muted {
    color: var(--text-2);
    font-size: 11.5px;
    cursor: pointer;
  }
</style>
