# Hardware qualification record — isolated multibus converter

Measured on the bench unit, 2026-12-03. No target device was attached; the only
physical modification was a jumper on the Group B TTL terminal.

> **Scope.** This certifies the **USB (Group A) ↔ TTL (Group B)** path only:
> FT232RL, USB link, isolation barrier, and the B-side TTL driver/receiver.
> It does **not** certify the RS232 or RS485 transceivers, so it is not a
> qualification of the device's RS232↔RS485 conversion. See *Not covered*.

> **Historical build.** Timing, result fields, and tool counts below describe
> the bench run, not the current API. The server now budgets UART transmit
> from actual framing, starts readback timing at observed host queue drain,
> and reports capture limits separately from preview limits. See the
> [current UART contract](../SPEC.md#tool-8-write_serial-capability-serial_tx).

## Unit under test

| Item | Value |
|---|---|
| USB ID | `0403:6001` FTDI FT232R |
| Serial | `FT000001` (redacted) |
| Port | `/dev/ttyUSB0` (`usb-FTDI_FT232R_USB_UART_FT000001-if00-port0`) |
| Alias | `isolated_multibus` |
| USB location | `1-2.3:1.0` |
| Max baud (map) | 921600 |

## Interfaces and the tested pairing

Group A and Group B are the only legal pairing (vendor: A↔A and B↔B are not
supported). One pair is active at a time.

| Group A | Group B | Tested |
|---|---|---|
| USB-B | TTL (`TxD RxD GND`) | **yes — this record** |
| USB-B | RS485 (`A+ B− GND`) | no — needs an RS485 node/dongle |
| USB-B | RS232 (DB9 male) | no — needs a female DB9 / DTE |
| RS232 (DB9 male) | RS485 / RS232 / TTL | no — needs a partner on both groups |
| TTL (4-pin, 5 V) | RS485 / RS232 / TTL | no |

## Method

1. Read-only pass: `list_hardware`, then `capture_serial` at 115200 for 3 s.
2. Loopback: jumper **TxD↔RxD** on the Group B TTL terminal (`TxD RxD GND`,
   beside the `3V3/5V` selector). Nothing else connected; `GND`, `A+/B−` and
   the DB9s untouched.
3. Write pass: `write_serial` with `read_back_sec`, comparing the SHA-256 of the
   payload against the SHA-256 of the read-back. Runs used a throwaway
   workspace with `HWBENCH_ALLOW_WRITES=1 HWBENCH_WRITE_CAPABILITIES=serial_tx`;
   the default server stayed read-only.

A digest match is a byte-exact round trip, not "something came back".

## Baseline (no jumper)

| Check | Result |
|---|---|
| `list_hardware` | `status: connected`, `/dev/ttyUSB0` |
| `capture_serial` 115200, 3 s | `bytes_captured: 0`, sha256 `e3b0c442…b855` (empty) |
| `write_serial` 115200, 12 B, no jumper | `bytes_written: 12`, `read_back_sha256: null` |

An unconnected RS485 pair produces no local echo on this unit: the receiver is
not enabled during transmit. Vendor/map phrasing "own transmit bytes echo on
RX" was too strong and has been corrected; a positive RS485 test needs a second
node.

## Baud sweep (12-byte pattern, TxD↔RxD jumper)

`55aa00ff123456789abcdef0` at every standard rate the alias accepts:

| Rate | Read-back | Rate | Read-back |
|---|---|---|---|
| 300 | match with `read_back_sec ≥ 0.4` (see below) | 57600 | match |
| 600 | match | 115200 | match |
| 1200 | match | 230400 | match |
| 2400 | match | 460800 | match |
| 4800 | match | 500000 | match |
| 9600 | match | 576000 | match |
| 14400 | match | 921600 | match |
| 19200 | match | | |
| 38400 | match | | |

At 300 baud, 12 bytes in 8N1 occupy the wire for 0.40 s. On the build tested,
a 0.35 s window omitted the last byte and the digest differed; 1.0 s matched.
These measurements do not identify when the final on-wire bit was sent.

Window clamping, measured:

| `read_back_sec` | Observed |
|---|---|
| 99.0 | clamped to 5.0 s (5.09 s elapsed), read-back matched |
| -3.0 | clamped to 0 (0.02 s), `read_back_sha256: null` — no window, no evidence |

## Framing (ASCII payload, 115200)

| Framing | Read-back |
|---|---|
| 7E1 | match |
| 7O1 | match |
| 8E1 | match |
| 8O1 | match |
| 8N2 | match |
| 7N2 | match |

## Payload limits (921600)

| Case | Result |
|---|---|
| 1 byte | match |
| 4095 bytes | match |
| 4096 bytes | match, sha256 `c8f5d034…f193` |
| 4097 bytes | refused, `maximum is 4096` |
| empty | refused, `payload is empty` |

The tested 4096-byte run reported `truncated: true`: the preview was clipped,
but the digest covered the full readback and matched.

## Input validation and dispatch

| Case | Result |
|---|---|
| baud 12345 | refused, `not a standard rate` |
| baud 1000000 | refused, above the alias `max_baudrate` |
| `waveshare_can_a` as a UART | refused (not uart-class) |
| raw `/dev/ttyUSB0` instead of alias | match |
| UTF-8 payload + `append_newline` | match |

## Policy and audit

| Check | Result |
|---|---|
| Clean environment tool list | 6 tools, `WritePolicy(enabled=False, capabilities=frozenset())` |
| Write path with `serial_tx` enabled | `write_serial` registered; 12 tools total |
| Audit ledger | 27 `started` / 27 `completed` / 1 `denied`, one UUID per operation |
| `latched` / `failed` / `indeterminate` | none |
| Second server on the same workspace | refused: `another bench process holds the audit log …; one writer is allowed per workspace` |

The lock refusal was reproduced live by accident (two servers constructed
against one workspace) and is recorded here as positive evidence.

## Locking and idle state

| Check | Result |
|---|---|
| Two concurrent `write_serial` on one adapter | one completed, the other failed fast: `adapter_busy: adapter usb:1-2.3 is busy` — contention is refused, not queued |
| `capture_serial` 2 s with the jumper installed, nothing transmitting | 0 bytes — the loopback injects no noise |
| `estimate_uart_baud` on that idle line | `best_baud: null`; every candidate reports `bytes_seen: 0` |
| 300 baud, 12 B, `read_back_sec=5.0` | match (confirms the wire-time rule above) |

## Sustained load, fuzz, contention

| Check | Result |
|---|---|
| 50 × 4096 B @ 921600 | 0 mismatches; 10.8 KiB/s end-to-end (bounded by the read-back window, not the wire) |
| 30 random payloads, 1…4096 B, 9600…921600, windows sized to wire time | 0 mismatches, 0 latches |
| `capture_serial` (2 s) issued together with `write_serial` | capture completed, write refused `adapter_busy` — the lock covers read tools |

## Write-timeout boundary (defect O-07)

The tested build used a fixed `write_timeout=2.0`. `ser.write()` blocked until
the driver accepted the whole payload, so a large payload at a low rate could
exceed that timeout regardless of `read_back_sec`:

| Payload @ rate | Wire time | Result |
|---|---|---|
| 1024 B @ 9600 | 1.07 s | match |
| 2048 B @ 9600 | 2.13 s | match (fits the driver buffer) |
| 4096 B @ 9600 | 4.27 s | **latched** `indeterminate_hardware` |
| 4096 B @ 19200 | 2.13 s | **latched** |
| 4096 B @ 38400 | 1.07 s | match |
| 4096 B @ 921600 | 0.04 s | match |

The latch reflected uncertainty about host submission. For the framing-aware
budget that replaced the fixed timeout, see the [current UART contract](../SPEC.md#tool-8-write_serial-capability-serial_tx);
for the original diagnosis, see [O-07](defect-review.md#o-07--write-timeout-vs-wire-time-in-the-bench-build).

## Control: jumper removed

Repeated the whole battery with the B-side jumper pulled. Every write was
accepted and every read-back was `null` — the earlier digest matches required
the wire.

| Check | Result |
|---|---|
| `capture_serial` 2 s | 0 bytes |
| `estimate_uart_baud` | `best_baud: null` |
| 16 rates + 6 framings + 1 B + 4096 B | bytes written exactly, `read_back_sha256: null` throughout — no internal local echo |
| Rejections (4097 B, empty, baud 12345, 1 M, CAN alias) | all refused |
| Negative window (`-3`) | written 4, `read_back_sha256: null` |
| `capture_serial` ∥ `write_serial` | one completed, other `adapter_busy` (winner order varies) |
| 20 × 4096 B @ 921600 | 20/20 clean, 24.2 KiB/s |
| Audit | 46 `started` / 46 `completed` / 1 `denied`, 47 unique UUIDs |
| O-07 (4096 B @ 9600) | still latches — the defect is submission-time, independent of any echo |
| Crash recovery | identical to the jumper-present run |

## TTL level switch

| `3V3 / 5V` position | 16 rates + 6 framings + 1 B + 4096 B | idle capture |
|---|---|---|
| 5 V | pass | 0 bytes |
| 3V3 | pass | 0 bytes |

Caveat: the two runs are identical by construction because the echo is digital.
Software cannot read the switch position or the pin amplitude, so this shows
that both positions carry data — it does not prove the selector takes effect or
that TXD swings 3.3 V. Only a meter or scope on TXD can show that.

## Crash recovery

`SIGKILL` delivered to a child mid-write (1024 B at 9600, killed at 0.5 s):

| Phase | Observed |
|---|---|
| Ledger after the kill | `['started']` only |
| Fresh server on the same workspace | `write_audit_latched: true`, `effective_writes_enabled: false` |
| Write attempt | refused: `indeterminate_audit: audit log has 1 unmatched 'started' record(s)` |
| `HWBENCH_RESOLVE_INDETERMINATE=1` | latched false, enabled true, write accepted |
| Final ledger | `started`, `operator_cleared`, `started`, `completed` |

## Not covered

| Path | Why |
|---|---|
| A-side RS232 (DB9 male), A-side TTL (4-pin, 5 V) | never driven; the USB port owned Group A in every test |
| B-side RS485 `A+`/`B−` | one differential pair, one transceiver; needs a second node or an RS485 dongle |
| B-side RS232 DB9 | both DB9 ports are male; needs a mating connector or another DTE |
| **RS232↔RS485 conversion** | needs a partner on A RS232 *and* one on B RS485 — two external devices |
| RS232↔RS232 mode (300–600 kbps cap) | same connector limitation |
| TTL↔TTL cross-group mode | would bridge the isolation barrier; not attempted |
| 120 Ω termination behaviour | termination pad is unpopulated; irrelevant to a loopback |

## Residual risk

The USB, isolation-barrier and TTL-level paths are proven byte-exact from 300 to
921600 baud. The differential RS485 transceiver and the RS232 line drivers
remain unqualified, so writes to a real bus should still be treated as the
first live use of those stages. Opening the port toggles DTR/RTS regardless of
this record.
