<script lang="ts">
  import { untrack } from 'svelte';
  import { slide } from 'svelte/transition';
  import { formatBytes, shortSha } from '../lib/api';
  import { bench } from '../lib/store.svelte';
  import type {
    BaudEstimateResult,
    ModbusPollResult,
    SerialCaptureResult,
    SerialWriteResult,
  } from '../lib/types';

  const STD_BAUDS = [300, 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600, 1000000, 2000000];

  const uartOptions = $derived.by(() => {
    const devs = (bench.inventory?.devices ?? []).filter((d) => d.device_class === 'uart');
    const aliases = devs.map((d) => d.alias);
    if (aliases.length === 0) return ['isolated_multibus', 'ch347_uart'];
    return Array.from(new Set(aliases));
  });

  // Capture state
  let device = $state('isolated_multibus');
  let baudrate = $state(115200);
  let durationSec = $state(3.0);
  let bytesize = $state<7 | 8>(8);
  let parity = $state<'N' | 'E' | 'O'>('N');
  let stopbits = $state<1 | 2>(1);
  let encodingPreview = $state<'utf8' | 'hex'>('utf8');
  let capturing = $state(false);
  let captureRes = $state<SerialCaptureResult | null>(null);

  // Auto-baud state
  let sampleSec = $state(1.0);
  let estimating = $state(false);
  let baudRes = $state<BaudEstimateResult | null>(null);

  // TX state (serial_tx gated)
  let txEncoding = $state<'utf8' | 'hex'>('utf8');
  let txPayload = $state('');
  let txAppendNewline = $state(true);
  let txReadBackSec = $state(0.5);
  let transmitting = $state(false);
  let txRes = $state<SerialWriteResult | null>(null);

  // Modbus RTU Poller state (serial_tx gated)
  let mbSlaveId = $state(1);
  let mbFunctionCode = $state<1 | 2 | 3 | 4>(3);
  let mbStartAddr = $state(0);
  let mbQuantity = $state(4);
  let mbTimeoutSec = $state(0.5);
  let mbEchoMode = $state<'auto' | 'on' | 'off'>('auto');
  let pollingModbus = $state(false);
  let mbRes = $state<ModbusPollResult | null>(null);

  const mbMaxQuantity = $derived(mbFunctionCode === 1 || mbFunctionCode === 2 ? 2000 : 125);

  $effect(() => {
    if (mbQuantity > mbMaxQuantity) {
      mbQuantity = mbMaxQuantity;
    }
  });

  const mbError = $derived.by((): string | null => {
    const slave = Number(mbSlaveId);
    if (!Number.isInteger(slave) || slave < 1 || slave > 247) return 'Slave ID must be 1–247';
    const start = Number(mbStartAddr);
    if (!Number.isInteger(start) || start < 0 || start > 65535) return 'Start address must be 0–65535';
    const qty = Number(mbQuantity);
    if (!Number.isInteger(qty) || qty < 1 || qty > mbMaxQuantity) return `Quantity must be 1–${mbMaxQuantity}`;
    if (start + qty > 65536) return 'start_address + quantity exceeds 65536';
    const to = Number(mbTimeoutSec);
    if (!Number.isFinite(to) || to < 0.05 || to > 5.0) return 'Timeout must be 0.05–5.0 s';
    return null;
  });

  $effect(() => {
    const preferred = bench.preferredUartAlias;
    if (!preferred) return;
    untrack(() => {
      device = preferred;
      bench.preferredUartAlias = '';
    });
  });

  const txHexError = $derived.by((): string | null => {
    if (txEncoding !== 'hex' || !txPayload.trim()) return null;
    const compact = txPayload.replace(/\s+/g, '');
    if (!/^[0-9a-fA-F]+$/.test(compact)) return 'Non-hex characters in payload';
    if (compact.length % 2 !== 0) return 'Odd number of hex digits';
    return null;
  });

  const txByteEstimate = $derived.by(() => {
    if (txEncoding === 'hex') {
      const clean = txPayload.replace(/\s+/g, '');
      return Math.floor(clean.length / 2);
    }
    const base = new TextEncoder().encode(txPayload).length;
    return base + (txAppendNewline ? 2 : 0);
  });

  async function runCapture(): Promise<void> {
    capturing = true;
    try {
      const res = await bench.callTool<SerialCaptureResult>('capture_serial', {
        device_alias_or_port: device,
        baudrate: Number(baudrate),
        duration_sec: Number(durationSec),
        bytesize: Number(bytesize),
        parity,
        stopbits: Number(stopbits),
        encoding_preview: encodingPreview,
      });
      if (res.ok && res.result) {
        captureRes = res.result;
        void bench.refreshArtifacts();
      }
    } finally {
      capturing = false;
    }
  }

  async function runBaudEstimate(): Promise<void> {
    estimating = true;
    try {
      const res = await bench.callTool<BaudEstimateResult>('estimate_uart_baud', {
        device_alias_or_port: device,
        sample_sec_per_rate: Number(sampleSec),
      });
      if (res.ok && res.result) {
        baudRes = res.result;
      }
    } finally {
      estimating = false;
    }
  }

  async function runWrite(): Promise<void> {
    transmitting = true;
    try {
      const res = await bench.callTool<SerialWriteResult>('write_serial', {
        device_alias_or_port: device,
        baudrate: Number(baudrate),
        payload: txPayload,
        encoding: txEncoding,
        bytesize: Number(bytesize),
        parity,
        stopbits: Number(stopbits),
        append_newline: txEncoding === 'utf8' ? txAppendNewline : false,
        read_back_sec: Number(txReadBackSec),
      });
      if (res.ok && res.result) {
        txRes = res.result;
        void bench.refreshArtifacts();
      }
    } finally {
      transmitting = false;
    }
  }

  async function runModbusPoll(): Promise<void> {
    if (mbError) return;
    pollingModbus = true;
    try {
      const args: Record<string, unknown> = {
        device_alias_or_port: device,
        baudrate: Number(baudrate),
        slave_id: Number(mbSlaveId),
        function_code: Number(mbFunctionCode),
        start_address: Number(mbStartAddr),
        quantity: Number(mbQuantity),
        parity,
        stopbits: Number(stopbits),
        timeout_sec: Number(mbTimeoutSec),
      };
      if (mbEchoMode === 'on') args.strip_local_echo = true;
      else if (mbEchoMode === 'off') args.strip_local_echo = false;
      const res = await bench.callTool<ModbusPollResult>('modbus_rtu_poll', args);
      if (res.ok && res.result) {
        mbRes = res.result;
        void bench.refreshArtifacts();
      }
    } finally {
      pollingModbus = false;
    }
  }

  function toSigned16(val: number): number {
    return val >= 0x8000 ? val - 0x10000 : val;
  }

  function toBin16(val: number): string {
    const s = (val & 0xffff).toString(2).padStart(16, '0');
    return `${s.slice(0, 8)} ${s.slice(8)}`;
  }
</script>

<div class="view-stack">
  <!-- Passive Capture & Auto-Baud -->
  <section class="card">
    <div class="card-header">
      <div class="card-title">
        <span>UART / RS232 / RS485 CAPTURE</span>
        <span class="pill cyan">PASSIVE RX</span>
      </div>
      <div class="head-note">Opening a tty may toggle DTR/RTS on attached MCUs</div>
    </div>

    <div class="field-grid">
      <div class="field" style="min-width: 170px">
        <label for="uart-dev">Device Alias / Port</label>
        <input id="uart-dev" list="uart-aliases" type="text" class="mono" bind:value={device} />
        <datalist id="uart-aliases">
          {#each uartOptions as opt}
            <option value={opt}></option>
          {/each}
        </datalist>
      </div>

      <div class="field" style="width: 115px">
        <label for="uart-baud">Baudrate</label>
        <select id="uart-baud" class="mono" bind:value={baudrate}>
          {#each STD_BAUDS as b}
            <option value={b}>{b}</option>
          {/each}
        </select>
      </div>

      <div class="field" style="width: 96px">
        <label for="uart-dur">Duration (s)</label>
        <input id="uart-dur" class="mono" type="number" min="0.5" max="60" step="0.5" bind:value={durationSec} />
      </div>

      <div class="field">
        <label for="uart-bits">Framing</label>
        <div class="frame-row">
          <select id="uart-bits" class="mono" bind:value={bytesize} style="width:48px">
            <option value={8}>8</option>
            <option value={7}>7</option>
          </select>
          <select class="mono" bind:value={parity} style="width:46px" aria-label="Parity">
            <option value="N">N</option>
            <option value="E">E</option>
            <option value="O">O</option>
          </select>
          <select class="mono" bind:value={stopbits} style="width:46px" aria-label="Stop bits">
            <option value={1}>1</option>
            <option value={2}>2</option>
          </select>
        </div>
      </div>

      <div class="field" style="width: 96px">
        <label for="uart-enc">Preview</label>
        <select id="uart-enc" bind:value={encodingPreview}>
          <option value="utf8">UTF-8</option>
          <option value="hex">Hex</option>
        </select>
      </div>

      <button class="primary" disabled={!bench.canInvokeRead || capturing} onclick={() => void runCapture()}>
        {capturing ? 'Capturing…' : 'Capture UART'}
      </button>

      <div class="sep"></div>

      <div class="field" style="width: 96px">
        <label for="baud-sample">Scan (s/rate)</label>
        <input id="baud-sample" class="mono" type="number" min="0.5" max="3" step="0.5" bind:value={sampleSec} />
      </div>

      <button disabled={!bench.canInvokeRead || estimating} onclick={() => void runBaudEstimate()}>
        {estimating ? 'Estimating…' : 'Auto-Baud Scan'}
      </button>
    </div>

    {#if baudRes}
      <div class="baud-panel" transition:slide={{ duration: 180 }}>
        <div class="sub-head">
          <span class="mono">
            Auto-Baud Result:
            {#if baudRes.best_baud}
              <strong class="emerald">{baudRes.best_baud} bps</strong>
            {:else}
              <strong class="amber">No confident text-like rate</strong>
            {/if}
          </span>
          {#if baudRes.best_baud}
            <button class="primary" onclick={() => { if (baudRes?.best_baud) baudrate = baudRes.best_baud; }}>
              Use {baudRes.best_baud} bps
            </button>
          {/if}
        </div>
        <div class="baud-bars">
          {#each baudRes.candidates as c (c.baud)}
            <div class="baud-row" class:best={c.baud === baudRes.best_baud}>
              <span class="mono b-rate">{c.baud}</span>
              <div class="bar-track">
                <div class="bar-fill" style="width: {Math.round(c.printable_ratio * 100)}%"></div>
              </div>
              <span class="mono b-pct">{Math.round(c.printable_ratio * 100)}%</span>
              <span class="mono b-bytes">{c.bytes_seen} B</span>
              <span class="mono b-sample">{c.sample_preview || '—'}</span>
            </div>
          {/each}
        </div>
      </div>
    {/if}

    {#if captureRes}
      <div class="result-block" transition:slide={{ duration: 180 }}>
        <div class="res-meta">
          <span class="pill cyan mono">{captureRes.port} · {captureRes.baudrate}</span>
          <span class="pill mono">{formatBytes(captureRes.bytes_captured)}</span>
          <span class="pill mono" title={captureRes.sha256}>sha256 {shortSha(captureRes.sha256)}</span>
          {#if captureRes.capture_truncated}
            <span class="pill amber">CAPTURE TRUNCATED</span>
          {/if}
          {#if captureRes.preview_truncated}
            <span class="pill">PREVIEW CLIPPED</span>
          {/if}
          <button style="margin-left:auto" onclick={() => captureRes && bench.openArtifactInHex(captureRes.raw_path)}>
            Open Raw in Hex Viewer
          </button>
        </div>
        <pre class="code-box" style="max-height: 260px">{captureRes.preview || '(no bytes captured)'}</pre>
      </div>
    {/if}
  </section>

  <!-- Gated UART Transmit -->
  <section class="card">
    <div class="card-header">
      <div class="card-title">
        <span>UART TRANSMIT</span>
        <span class="pill {bench.hasTool('write_serial') ? 'amber' : ''}">capability: serial_tx</span>
      </div>
    </div>

    {#if !bench.hasTool('write_serial')}
      <div class="gated-lock">
        <span><code>write_serial</code> is not registered (read-only startup policy).</span>
        <span class="mono">Restart with --allow-writes --write-capabilities serial_tx</span>
      </div>
    {:else}
      <div class="field-grid">
        <div class="field" style="width: 100px">
          <label for="tx-enc">Encoding</label>
          <select id="tx-enc" bind:value={txEncoding}>
            <option value="utf8">UTF-8</option>
            <option value="hex">Hex bytes</option>
          </select>
        </div>

        <div class="field" style="width: 118px">
          <label for="tx-rb">Read-back (0–5 s)</label>
          <input id="tx-rb" class="mono" type="number" min="0" max="5" step="0.25" bind:value={txReadBackSec} />
        </div>

        {#if txEncoding === 'utf8'}
          <label class="chk">
            <input type="checkbox" bind:checked={txAppendNewline} />
            Append <code>\r\n</code>
          </label>
        {/if}

        {#if txHexError}
          <span class="pill crimson">{txHexError}</span>
        {/if}

        <span class="mono byte-count" class:over={txByteEstimate > 4096}>
          {txByteEstimate} / 4096 B
        </span>
      </div>

      <div style="margin-top: 8px; display: flex; gap: 8px; align-items: flex-end;">
        <textarea
          class="mono"
          rows="2"
          style="flex: 1"
          bind:value={txPayload}
          placeholder={txEncoding === 'hex' ? 'AA 55 01 02' : 'AT+INFO'}
        ></textarea>
        <button
          class="amber"
          disabled={!bench.canInvokeWrite('write_serial') || transmitting || !txPayload || Boolean(txHexError) || txByteEstimate > 4096}
          onclick={() => void runWrite()}
        >
          {transmitting ? 'Sending…' : 'Transmit'}
        </button>
      </div>

      {#if txRes}
        <div class="result-block" transition:slide={{ duration: 180 }}>
          <div class="res-meta">
            <span class="pill emerald mono">{txRes.bytes_written} B written</span>
            <span class="pill mono">tx {shortSha(txRes.payload_sha256)}</span>
            <span class="pill mono">rx {txRes.read_back_bytes} B</span>
            {#if txRes.workspace_rel_path || txRes.log_path}
              <button
                class="tiny"
                style="margin-left:auto"
                onclick={() => txRes && bench.openArtifactInHex(txRes.workspace_rel_path || txRes.log_path || '')}
              >
                Open Read-Back
              </button>
            {/if}
            <button
              style={txRes.workspace_rel_path || txRes.log_path ? '' : 'margin-left:auto'}
              onclick={() => txRes && bench.jumpToAudit(txRes.audit_id)}
            >
              Audit {txRes.audit_id.slice(0, 8)}
            </button>
          </div>
          {#if txRes.read_back_notice}
            <div class="notice amber">{txRes.read_back_notice}</div>
          {/if}
          {#if txRes.read_back_preview}
            <pre class="code-box" style="max-height: 160px">{txRes.read_back_preview}</pre>
          {/if}
        </div>
      {/if}
    {/if}
  </section>

  <!-- Gated Modbus RTU Poller (Read-Only FC 0x01..0x04) -->
  <section class="card">
    <div class="card-header">
      <div class="card-title">
        <span>MODBUS RTU POLLER (FC 0x01–0x04 · RS485 / UART)</span>
        <span class="pill {bench.hasTool('modbus_rtu_poll') ? 'amber' : ''}">capability: serial_tx</span>
      </div>
      <div class="head-note">Uses active port, baudrate, parity & stopbits above · reflected CRC-16 (0xA001)</div>
    </div>

    {#if !bench.hasTool('modbus_rtu_poll')}
      <div class="gated-lock">
        <span><code>modbus_rtu_poll</code> is not registered (read-only startup policy).</span>
        <span class="mono">Restart with --allow-writes --write-capabilities serial_tx</span>
      </div>
    {:else}
      <div class="field-grid">
        <div class="field" style="width: 86px">
          <label for="mb-slave">Slave ID</label>
          <input id="mb-slave" class="mono" type="number" min="1" max="247" bind:value={mbSlaveId} />
        </div>

        <div class="field" style="width: 195px">
          <label for="mb-fc">Function Code</label>
          <select id="mb-fc" class="mono" bind:value={mbFunctionCode}>
            <option value={1}>0x01 · Read Coils</option>
            <option value={2}>0x02 · Discrete Inputs</option>
            <option value={3}>0x03 · Holding Registers</option>
            <option value={4}>0x04 · Input Registers</option>
          </select>
        </div>

        <div class="field" style="width: 108px">
          <label for="mb-addr">Start Addr</label>
          <input id="mb-addr" class="mono" type="number" min="0" max="65535" bind:value={mbStartAddr} />
        </div>

        <div class="field" style="width: 92px">
          <label for="mb-qty">Quantity</label>
          <input id="mb-qty" class="mono" type="number" min="1" max={mbMaxQuantity} bind:value={mbQuantity} />
        </div>

        <div class="field" style="width: 88px">
          <label for="mb-to">Timeout (s)</label>
          <input id="mb-to" class="mono" type="number" min="0.05" max="5" step="0.05" bind:value={mbTimeoutSec} />
        </div>

        <div class="field" style="width: 132px">
          <label for="mb-echo">Local Echo Strip</label>
          <select id="mb-echo" bind:value={mbEchoMode}>
            <option value="auto">Auto (RS485)</option>
            <option value="on">Always Strip</option>
            <option value="off">Off</option>
          </select>
        </div>

        <button
          class="amber"
          disabled={!bench.canInvokeWrite('modbus_rtu_poll') || pollingModbus || Boolean(mbError)}
          onclick={() => void runModbusPoll()}
        >
          {pollingModbus ? 'Polling…' : 'Poll Modbus RTU'}
        </button>
        {#if mbError}
          <span class="pill crimson">{mbError}</span>
        {/if}
      </div>

      {#if mbRes}
        <div class="result-block" transition:slide={{ duration: 180 }}>
          <div class="res-meta">
            <span class="pill cyan mono">
              Slave {mbRes.slave_id} · FC 0x{mbRes.function_code.toString(16).padStart(2, '0').toUpperCase()}
            </span>
            <span class="pill {mbRes.crc_valid ? 'emerald' : 'crimson'}">
              CRC {mbRes.crc_valid ? 'VALID' : 'INVALID'}
            </span>
            {#if mbRes.echo_stripped}
              <span class="pill cyan">TX echo stripped</span>
            {/if}
            {#if mbRes.exception_code !== null}
              <span class="pill crimson mono">EXC {mbRes.exception_code} ({mbRes.exception_name})</span>
            {/if}
            {#if mbRes.log_path}
              <button class="tiny" style="margin-left:auto" onclick={() => mbRes?.log_path && bench.openArtifactInHex(mbRes.log_path)}>
                Open Log
              </button>
            {/if}
            <button style={mbRes.log_path ? '' : 'margin-left:auto'} onclick={() => mbRes && bench.jumpToAudit(mbRes.audit_id)}>
              Audit {mbRes.audit_id.slice(0, 8)}
            </button>
          </div>

          <div class="mb-frames mono">
            <span><strong>TX:</strong> {mbRes.raw_tx_hex}</span>
            <span><strong>RX:</strong> {mbRes.raw_rx_hex || '(no response)'}</span>
          </div>

          {#if mbRes.values.length > 0}
            <div class="mb-table-wrap">
              <table class="mb-table mono">
                <thead>
                  {#if mbRes.function_code === 1 || mbRes.function_code === 2}
                    <tr>
                      <th>Address</th>
                      <th>Hex Addr</th>
                      <th>State</th>
                    </tr>
                  {:else}
                    <tr>
                      <th>Address</th>
                      <th>Hex Addr</th>
                      <th>Unsigned</th>
                      <th>Hex</th>
                      <th>Signed 16</th>
                      <th>Binary</th>
                    </tr>
                  {/if}
                </thead>
                <tbody>
                  {#each mbRes.values as val, idx (idx)}
                    {@const addr = mbRes.start_address + idx}
                    <tr>
                      <td>{addr}</td>
                      <td class="c-cyan">0x{addr.toString(16).toUpperCase().padStart(4, '0')}</td>
                      {#if typeof val === 'boolean'}
                        <td><span class="pill {val ? 'emerald' : ''}">{val ? 'ON (1)' : 'OFF (0)'}</span></td>
                      {:else}
                        <td>{val}</td>
                        <td class="emerald">0x{val.toString(16).toUpperCase().padStart(4, '0')}</td>
                        <td class="muted">{toSigned16(val)}</td>
                        <td class="muted">{toBin16(val)}</td>
                      {/if}
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
        </div>
      {/if}
    {/if}
  </section>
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
  .frame-row {
    display: flex;
    gap: 4px;
  }
  .sep {
    width: 1px;
    height: 26px;
    background: var(--border);
    margin: 0 4px;
  }
  .baud-panel {
    margin-top: 12px;
    padding-top: 10px;
    border-top: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .sub-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .emerald { color: var(--emerald); }
  .amber { color: var(--amber); }
  .baud-bars {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .baud-row {
    display: grid;
    grid-template-columns: 72px 150px 44px 66px 1fr;
    align-items: center;
    gap: 8px;
    font-size: 11.5px;
    padding: 3px 6px;
    border-radius: var(--radius-sm);
  }
  .baud-row.best {
    background: var(--emerald-dim);
  }
  .bar-track {
    height: 7px;
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: 99px;
    overflow: hidden;
  }
  .bar-fill {
    height: 100%;
    background: var(--cyan);
    transition: width 320ms var(--ease);
  }
  .baud-row.best .bar-fill {
    background: var(--emerald);
  }
  .b-pct, .b-bytes {
    color: var(--text-2);
    text-align: right;
  }
  .b-sample {
    color: var(--text-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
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
  .chk {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 12px;
    color: var(--text-1);
    padding-bottom: 5px;
  }
  .byte-count {
    margin-left: auto;
    font-size: 11.5px;
    color: var(--text-2);
    padding-bottom: 5px;
  }
  .byte-count.over {
    color: var(--crimson);
    font-weight: 700;
  }
  .mb-frames {
    display: flex;
    flex-direction: column;
    gap: 2px;
    font-size: 11px;
    color: var(--text-1);
    padding: 6px 8px;
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }
  .mb-table-wrap {
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    max-height: 240px;
    overflow: auto;
    background: var(--bg-0);
  }
  .mb-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 11.5px;
  }
  .mb-table th {
    position: sticky;
    top: 0;
    background: var(--bg-2);
    text-align: left;
    padding: 5px 8px;
    border-bottom: 1px solid var(--border);
    color: var(--text-2);
    font-weight: 600;
  }
  .mb-table td {
    padding: 4px 8px;
    border-bottom: 1px solid rgba(35, 44, 59, 0.55);
  }
  .c-cyan { color: var(--cyan); }
  .muted { color: var(--text-2); }
  .tiny { padding: 2px 7px; font-size: 11px; }
</style>
