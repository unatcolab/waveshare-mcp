# Hardware qualification record — USB to UART/I2C/SPI/JTAG (CH347)

Measured on the bench unit, 2026-12-03. Board silkscreen: *Waveshare USB TO
UART/I2C/SPI/JTAG*. Nothing was connected to any header; the only manipulation
was the red mode DIP with a power cycle between modes.

> **Scope.** This records enumeration in each DIP mode and successful host
> UART opens and submissions in M0, M1 and M3. It does **not** qualify SPI,
> I2C, JTAG or any electrical data path: there was no loopback wiring, and
> `flashrom` and `OpenOCD` were not installed. Every "writes N bytes" result
> below means the host accepted the payload, not that a wire saw it.

> **Historical build.** The inventory below records the original run. The
> current bundled map exposes both M0 UART ttys and lists M2 as HID
> inventory-only. CH347 interfaces and USB-CAN-A share the WCH family lock.
> The M0 workaround is no longer needed. See the [current mode table](../README.md#ch347-red-dip-switch).

## Unit under test

| Item | Value |
|---|---|
| USB VID | `1a86` (WCH) |
| Serial | `0123456789` |
| Mode selector | red 2-position DIP (S1/S2), latched at power-on |
| Level selector | `5V` / `3V3` slide switch, sets header VCC |

## Mode matrix

Each row is a real power cycle, confirmed by a new USB device number.

| DIP | Mode | PID | Product string | Ports | Inventory (bundled map at test time) |
|---|---|---|---|---|---|
| M0 | `UART0+UART1` | `0x55da` | `USB Dual_Serial` | `ttyACM0` `ttyACM1` | **absent** (O-08) |
| M1 | `UART1+I2C+SPI` | `0x55db` | `USB To UART+SPI+I2C` | `ttyACM0` | `ch347_uart` (mode M1) + `ch347_spi` (spi=True) |
| M2 | `UART1+I2C+SPI` | `0x55dc` | `HID To UART+SPI+I2C` | none (HID only: `hidraw0…8`) | **absent** (O-08) |
| M3 | `UART1+JTAG` | `0x55dd` | `USB To UART+JTAG` | `ttyACM0` | `ch347_uart` (mode M3) + `ch347_jtag` (jtag=True) |

M1 and M3 each expose one native tty; M0 exposes two. M2 exposes HID, not a
native tty.

## UART results

| Mode | Capture 1 s | Write 12 B | Echo |
|---|---|---|---|
| M0 UART0 | 0 bytes | 12 bytes | `null` |
| M0 UART1 | 0 bytes | 12 bytes | `null` |
| M1 (UART1) | — | 12 bytes | `null` |
| M3 (UART1) | — | 12 bytes | `null` |

No echo at any mode: nothing is wired to the pins, so this is a negative
control, not a pass on the data path.

## Findings from this unit

| ID | Item |
|---|---|
| O-08 | The tested map omitted M0 (`0x55da`) and M2 (`0x55dc`), so neither appeared in its inventory |
| — | Both M0 UARTs shared one adapter lock (`usb:1-2.3` at test time): a capture on UART1 refused a write on UART0 |
| — | Baud requests up to 9 Mbps are accepted on the host side; with no partner the actual rate is unverified |
| — | M2's SPI rides HID, and `CH347_SPI_PIDS` is `{0x55db, 0x55de}`, so flashrom could not drive it even if the PID were mapped |

## Workaround used

Testing M0 required a session-local map via `HWBENCH_DEVICES` with
`transport: usb` so the original CH347 PID guard did not reject the port.
The workaround produced one duplicate USB-level row per alias.

## Not covered

| Path | Why |
|---|---|
| UART loopback (data integrity) | male headers, no female-female jumpers |
| SPI (M1, M2) | `flashrom` not installed; no target or wiring |
| I2C (M1, M2) | no tool in this server, no target |
| JTAG (M3) | `OpenOCD` not installed; no target |
| 9 Mbps actual clock | needs a partner or a scope |
| M2 HID protocol | no reader implemented, and out of scope for flashrom |

## Residual risk

Nothing here shows that a byte leaves any pin. The host accepted UART opens and
submissions; the electrical data path and actual baud rate remain unverified.
