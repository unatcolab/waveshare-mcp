<script lang="ts">
  interface Props {
    mode: string | null | undefined;
    compact?: boolean;
  }

  let { mode, compact = false }: Props = $props();

  // Waveshare CH347T 2-position red DIP mapping:
  // M0 (55da): 00 — Dual UART
  // M1 (55db): 01 — UART + SPI + I2C
  // M2 (55dc): 10 — HID UART/I2C/SPI (inventory only)
  // M3 (55dd): 11 — UART + JTAG/SWD
  // CH347F (55de): runtime-multiplexed SPI + JTAG (no physical DIP)
  const normalized = $derived((mode || '').toUpperCase());
  const sw1On = $derived(normalized === 'M2' || normalized === 'M3');
  const sw2On = $derived(normalized === 'M1' || normalized === 'M3');
  const isF = $derived(normalized === 'CH347F');
  const known = $derived(['M0', 'M1', 'M2', 'M3', 'CH347F'].includes(normalized));

  const modeLabel = $derived(
    normalized === 'M0'
      ? 'M0 · 2×UART'
      : normalized === 'M1'
        ? 'M1 · UART + SPI'
        : normalized === 'M2'
          ? 'M2 · HID (inv)'
          : normalized === 'M3'
            ? 'M3 · UART + JTAG'
            : normalized === 'CH347F'
              ? 'CH347F · SPI + JTAG'
              : 'Mode unknown',
  );
</script>

<div class="dip-wrap" class:compact>
  {#if isF}
    <svg class="dip-svg" viewBox="0 0 60 32" aria-label="CH347F chip">
      <rect x="2" y="3" width="56" height="26" rx="4" fill="#182230" stroke="#38bdf8" stroke-width="1.2" />
      <text x="30" y="19" text-anchor="middle" fill="#38bdf8" font-size="8.5" font-family="monospace" font-weight="700">
        CH347F
      </text>
    </svg>
  {:else}
    <svg class="dip-svg" viewBox="0 0 60 34" aria-label="CH347 red DIP switch {normalized}">
      <!-- Red Waveshare DIP switch body -->
      <rect x="2" y="2" width="56" height="30" rx="4" fill="#7f1d1d" stroke="#ef4444" stroke-width="1.2" />
      <text x="8" y="9.5" fill="#fecaca" font-size="5.5" font-family="monospace" font-weight="700">ON</text>
      <!-- Track 1 -->
      <rect x="13" y="11" width="12" height="16" rx="2" fill="#2a0a0a" />
      <rect
        x="14.5"
        y={known ? (sw1On ? 12.5 : 19.5) : 16}
        width="9"
        height="6"
        rx="1.2"
        fill={known ? '#f8fafc' : '#94a3b8'}
        class="slider"
      />
      <!-- Track 2 -->
      <rect x="35" y="11" width="12" height="16" rx="2" fill="#2a0a0a" />
      <rect
        x="36.5"
        y={known ? (sw2On ? 12.5 : 19.5) : 16}
        width="9"
        height="6"
        rx="1.2"
        fill={known ? '#f8fafc' : '#94a3b8'}
        class="slider"
      />
      <text x="19" y="30.5" text-anchor="middle" fill="#fca5a5" font-size="5" font-family="monospace">1</text>
      <text x="41" y="30.5" text-anchor="middle" fill="#fca5a5" font-size="5" font-family="monospace">2</text>
    </svg>
  {/if}
  <span class="dip-label mono">{modeLabel}</span>
</div>

<style>
  .dip-wrap {
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }
  .dip-svg {
    width: 56px;
    height: 30px;
    flex-shrink: 0;
  }
  .compact .dip-svg {
    width: 46px;
    height: 25px;
  }
  .slider {
    transition: y 200ms var(--ease);
  }
  .dip-label {
    font-size: 11px;
    color: var(--text-1);
    font-weight: 600;
  }
</style>
