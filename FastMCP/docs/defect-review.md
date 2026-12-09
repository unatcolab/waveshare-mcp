# Defect review packet — isolated multibus bench session, 2026-12-03

This packet preserves findings and proposed fixes from the original FT232RL
bench build. D-xx entries describe changes made during that session; O-xx
entries record items left open **at the time**. See the remediation notes for
current status.

The [multibus qualification record](isolated-multibus-converter-qualification.md)
contains the measurements. At the time, 721 tests passed and Ruff was clean.
The live loopback covered 16 baud rates, 6 framings, 3 payload sizes and 5
rejection paths.

## Remediation after the bench session

- O-01/O-02: the receipt separates the readback bytes, notice, and capture
  and preview truncation.
- O-03: the readback window starts at observed host queue drain. This defines
  the timing reference, not a minimum window or a completeness guarantee.
- O-07: the [UART submission and drain budgets](../SPEC.md#tool-8-write_serial-capability-serial_tx)
  now use actual framing.
- O-08: the [bundled map](../src/waveshare_bench_mcp/devices.yaml) now lists
  M0 UART and M2 HID; M2 remains inventory-only.

The RS485 and RS232 paths (O-04/O-05) and listener behavior of the deployed
OpenOCD build (O-06) still need qualification. The
[OpenOCD qualification tests](../tests/test_openocd_qualification.py) exercise
generated configuration, not the deployed binary's socket behavior.
Hardware-independent regression tests do not amend the recorded bench results.

## Fixed defects

| ID | Severity | Defect | File(s) |
|---|---|---|---|
| D-01 | low (misleading evidence) | Read-back notice claims RS485 on every multibus path | `server.py`, `tests/test_serial_capture.py` |
| D-02 | medium (false capability claim) | Device map asserts RS485 always echoes its own transmit | `src/waveshare_bench_mcp/devices.yaml` |
| D-03 | medium (silent measurement error) | `read_back_sec` window semantics undocumented; truncates echo at low baud | `server.py` docstring, `SPEC.md`, `README.md` |
| D-04 | high (broken suite) | Two tests patch `server_module.target_cfg_path`, a name that no longer exists | `tests/test_openocd_indeterminate.py` |
| D-05 | high (broken suite) | Test asserts literal `gdb_port disabled` lines; generator now uses a guarded loop | `tests/test_device_map.py` |
| D-06 | high (broken suite) | Test overrides `port_numbers` via subclass; `FakeUsb.__init__` shadowed it | `tests/test_device_map.py` |
| D-07 | low (lint) | E501 in a test signature blocks `ruff check` | `tests/test_server_preflight.py` |

Suite was red before any change in this session: D-04 through D-07. They were
introduced when the OpenOCD qualification and artifact-pinning work refactored
call sites and did not update the tests.

### D-01 — misleading echo notice

`write_serial` prefixed every multibus read-back with
`RS485 echo expected (read-back may include own transmit):`. On a TTL loopback
that is simply false, and it biases the reader toward "echo proves RS485".

```diff
- "RS485 echo expected (read-back may include own transmit):\n"
+ "read-back may include own transmit echo:\n"
```

Test updated in lockstep (`tests/test_serial_capture.py`). Rationale to review:
the notice is conditioned on the alias, not on electrical mode, so it must not
name a mode.

### D-02 — false capability claim in the device map

`devices.yaml` said `own transmit bytes echo on RX`. Measured: with nothing
attached to `A+/B−`, `write_serial` returned `read_back_sha256: null`. The
receiver is not enabled during transmit.

```diff
- RS485 direction control is automatic; own transmit bytes echo on RX.
+ RS485 direction control is automatic; local echo may appear on RX
+ depending on mode and wiring, so a wired loopback or a second node is
+ needed for a positive test.
```

### D-03 — read-back window semantics

Measured at 300 baud: a 12-byte frame occupies 0.40 s of wire time; the
read-back window opens after submission, so a 0.35 s window returned 11 of 12
bytes and a mismatched digest. No code change — the window is documented as
what it is:

- `write_serial` docstring: rule `read_back_sec ≥ 10 * len(payload) / baudrate`
- `SPEC.md` Tool 8 behaviour paragraph: same rule plus the echo attribution caveat
- `README.md` multibus section: loopback procedure and the rule

Reviewer question: should the server derive a minimum window and warn, or
reject a window shorter than the wire time? Left as documentation only.

### D-04 — stale monkeypatch target

```diff
- monkeypatch.setattr(server_module, "target_cfg_path", ...)
+ monkeypatch.setattr(openocd_reader, "target_cfg_path", ...)
```
(two occurrences; `target_cfg_path` is imported into `openocd_reader`, which
calls it unqualified, and `server` now calls `openocd_reader.qualify_target`)

### D-05 — port-disabling assertion, **needs independent confirmation**

The generator replaced literal `gdb_port disabled` lines with:

```tcl
foreach hwbench_server {gdb telnet tcl} {
    $hwbench_server port disabled
    if {[string trim [$hwbench_server port]] ne "disabled"} {
        error "OpenOCD did not disable the $hwbench_server port"
    }
}
```

I rewrote the assertion to match that guard. I could **not** re-verify against a
real OpenOCD binary — none is installed in this environment and the earlier
`/tmp` qualification build was removed. A reviewer should confirm with an actual
OpenOCD that all three ports report `disabled` after this loop and that no
listener binds. If that cannot be shown, D-05 is a masked security regression,
not a test repair.

### D-06 — fixture shadowing

```diff
-     class WithTopology(FakeUsb):
-         port_numbers = (2, 3)
-     location, reliable = _usb_location_info(WithTopology(0x1A86, 0x55DD))
+     location, reliable = _usb_location_info(FakeUsb(0x1A86, 0x55DD, port_numbers=(2, 3)))
```

`FakeUsb.__init__` assigns `self.port_numbers` from its default, so the class
attribute never took effect and the topology assertion silently exercised the
address fallback.

### D-07 — formatting

Signature wrapped to satisfy the 120-column limit.

## Test-only files touched

`tests/test_serial_capture.py`, `tests/test_device_map.py`,
`tests/test_openocd_indeterminate.py`, `tests/test_server_preflight.py`.
No production behaviour was changed to make these pass except D-01/D-02, which
are message/description text.

## Items left open in the original bench session

| ID | Severity | Item | Evidence |
|---|---|---|---|
| O-01 | medium | `read_back_preview` embeds a human notice inside a machine field | Consumers must parse prose to reach bytes; suggest a separate `notice` field |
| O-02 | low | `truncated: true` conflates preview truncation with capture truncation | 4096-byte loopback matched byte-exactly yet reported `truncated: true` |
| O-03 | low | No guard ties `read_back_sec` to wire time | 300 baud case above; currently documentation only |
| O-04 | high (unqualified hardware) | B-side RS485 transceiver never exercised | one differential pair, needs a second node; vendor echo claim disproved |
| O-05 | medium (unqualified hardware) | B-side RS232 drivers never exercised | both DB9 ports male; needs a mating connector |
| O-06 | review | D-05 requires a real OpenOCD re-run | no binary available here |
| O-07 | high | Fixed `write_timeout=2.0` makes a legal large/low-rate write latch as `indeterminate_hardware` | 4096 B @ 9600 and @ 19200 latched; 4096 B @ 38400 matched |
| O-08 | medium | CH347 modes M0 (`0x55da`) and M2 (`0x55dc`) are invisible to the bench, contradicting the device-map comment | both PIDs refused; M1/M3 the same board worked |

### O-07 — write timeout vs wire time in the bench build

In that build, `open_port` (`drivers/serial_capture.py`) hardcoded `write_timeout=2.0`.
`ser.write()` blocks until the driver accepts the entire payload, so the call
fails whenever the payload cannot be buffered within 2 s, independent of
`read_back_sec`:

```
4096 B @ 9600  (4.27 s wire) -> indeterminate_hardware: unconfirmed (Write timeout)
4096 B @ 19200 (2.13 s wire) -> same
2048 B @ 9600  (2.13 s wire) -> match   # fits the driver buffer
4096 B @ 38400 (1.07 s wire) -> match
```

Consequence: a request that is valid by every documented rule (≤4096 bytes,
standard baud, within `max_baudrate`) writes an `indeterminate` latch and
blocks further writes until an operator clears it. Nothing here proves data
loss; the driver simply had not accepted the full buffer. Reproduced with the
loopback jumper removed, so it is independent of any echo.

Candidate fixes for the reviewer, in order of preference:

1. Derive `write_timeout` from the payload: `10 * len(payload) / baudrate + slack`.
2. Submit in chunks and track accepted bytes, so the error can say exactly how
   much was handed to the driver instead of "may have reached the target".
3. At minimum, distinguish "no bytes accepted" from "partial submission" and
   avoid latching the former.

No code change made — this needs a decision, not a patch.

### O-08 — missing CH347 M0 and M2 in the bench build

`devices.yaml` says of `ch347_uart`: *"No PID: match any CH347 mode that
exposes a COM port (M0/M1/M3)"*. Actual gate in
`discovery._matches_serial_spec`:

```python
if spec.transport == "ch347" and pid not in CH347_UART_PIDS:
    product = ...
    if "CH347" not in product.upper():
        return False
```

`CH347_UART_PIDS` is `{0x55db, 0x55dd, 0x55de, 0x55e7}`. The board was cycled
through every DIP mode; the two modes missing from that set are invisible:

| Mode | PID | Product string | Ports | Inventory |
|---|---|---|---|---|
| M0 | `0x55da` | `USB Dual_Serial` | `ttyACM0`, `ttyACM1` | absent |
| M1 | `0x55db` | `USB To UART+SPI+I2C` | `ttyACM0` | `ch347_uart` + `ch347_spi` |
| M2 | `0x55dc` | `HID To UART+SPI+I2C` | none (HID) | absent |
| M3 | `0x55dd` | `USB To UART+JTAG` | `ttyACM0` | `ch347_uart` + `ch347_jtag` |

M1 and M3 match even though their product strings also lack "CH347", which
proves the PID set is the deciding gate and the product-string fallback never
fires for this board.

Observed for M0:

```
1a86:55da  USB Dual_Serial  serial 0123456789
  /dev/ttyACM0  1-2.3:1.0   opens, 0 bytes read
  /dev/ttyACM1  1-2.3:1.2   opens, 0 bytes read
list_hardware                -> device absent
capture_serial /dev/ttyACM0  -> device_class_error: not an enumerated uart-class port
```

M2 additionally has no CDC-ACM port (HID only), so even after mapping
`0x55dc` there would be nothing for `capture_serial` to open; its SPI rides
HID and `CH347_SPI_PIDS` is `{0x55db, 0x55de}`, so flashrom could not drive it
either.

Suggested correction: add `0x55DA: "M0"` and `0x55DC: "M2"` to `CH347_PIDS`
and `CH347_UART_PIDS` (M2's UART is HID-only, so a `device_class: ch347` entry
is the accurate one, not `uart`). Not applied.


## Unchanged during the original bench session

- No change to lock semantics: `adapter_busy` fail-fast is intended and now
  recorded as observed behaviour rather than changed.
- No change to `truncated` or preview shape (O-01, O-02) — interface decisions.
