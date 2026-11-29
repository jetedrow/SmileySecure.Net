# Protocol support

What the library implements today, and against which version of the protocol.

## Reference documents

| Document | What it covers | Version in use |
| --- | --- | --- |
| ITL GA138, SSP Communications Protocol Manual | The protocol itself: commands, responses, poll events, the encryption layer | `GA138_2_2_649A`, issue 2.2, protocol versions 4 to 9 |
| ITL GA973, SSP Implementation Guide | Worked integration guidance | v2.2 |
| ITL, Multi-Address SSP Downloading (2015) | Firmware and dataset download over a shared bus, command `0x74` | 2015 |

Innovative Technology's download centre is the authoritative source. These documents are ITL's
property and are not in this repository; if a newer GA138 is obtained, add it to this table and
record what changed.

## Protocol versions

The protocol version gates **events, not commands**. A poll reply is a run of event codes, each
followed by however many data bytes that event carries, and nothing on the wire says how many — the
host is expected to know in advance. A device sending an event the host had never heard of would
leave the host unable to find where the next event began, so the rest of the reply would be read as
nonsense. Raising the version is a host saying "I know the events you are about to send me", and
the manual is explicit that a host must never set a device higher than it can itself decode.

Which *commands* a device accepts is not a function of the version at all; it is a per-device
command table, which is why no command in the manual carries a minimum version.

The version is read with `SetupRequest` (`0x05`) at connect and set with `HostProtocolVersion`
(`0x06`).

`SspEventTable` holds the consequences. What each version adds, counted from the manual's own event
tables:

| Version | Events introduced | Events whose payload changed |
| --- | --- | --- |
| 4 | 28, the banknote validator set | — |
| 5 | 16: coin credit, cashbox, note float, emptying | — |
| 6 | 23: ticket printer, coin mechanism, cashbox service state | 14 payout and float events gain a per-currency block |
| 7 | 7: calibration, jam recovery, value added, error during payout | — |
| 8 | 3: note held in bezel, notes moved at reset | — |
| 9 | — | `Read` and `NoteCredit` grow from a channel to a country code and value |

Version 6 is the significant one: it is where payout amounts stop being a single figure and become a
count followed by one block per currency in the dataset, so the same event is a different length on
a one-currency device than on a three-currency one.

Versions 1 to 3 predate this issue of the manual. Their events are a subset of version 4's, so
decoding such a device at version 4 is safe.

### Going past version 9

`SspEventTable` is data rather than a switch, and it is immutable, so a device newer than this
library can be supported without waiting for a release:

```csharp
var table = SspEventTable.Default
    .WithEvent(0x7C, firstVersion: 10, SspEventPayload.Fixed(4));

var events = SspPollDecoder.Decode(reply.Data.Span, version: 10, table);
```

The same applies to commands: `SspMessage.Create(byte command, params byte[] parameters)` sends a
code this library has no name for.

### Events with no documented size

The manual names five events without giving a payload size anywhere, and prints no worked packet to
read one off: `CoinsLow` (`0xD3`), `MaintenanceRequired` (`0xC0`), `CoinRejected` (`0xBA`),
`TicketInBezelAtStartup` (`0xA7`) and `EscrowActive` (`0x8B`).

Guessing zero for these would be a coin flip that reads the rest of the reply out of step whenever
it lost, so they are declared unknown. A decode that reaches one stops, returns the events it read
before it, and reports the code it stopped at — `SspPollResult.IsComplete` is how a caller tells.
A host that knows the real size registers it with `WithEvent`.

Two events go the other way. `SafeJam` (`0xEA`) and `CashboxTamper` (`0x91`) are in no event table
in this issue of the manual, but earlier issues define them and devices in the field send them, so
both are in `SspEventTable.Default` with a zero-length payload.

### Errors in the manual's worked examples

The manual prints 72 poll replies as worked examples. All 72 carry a CRC that checks out, and 63 of
them decode. The other nine are wrong, in three ways, and each one's length byte and CRC were
computed over its own wrong bytes — so they cannot be told apart from correct packets by checking,
only by decoding them:

- **Six drop the leading event code.** The `Dispensing`, `Floating`, `Incomplete Payout` and
  `Coin Credit` examples print only the payload, so `7F 80 05 F0 94 11 00 00 E8 F3` under
  `Floating` is a four-byte amount with no `0xD7` in front of it. Each decodes once its own code is
  prepended, which is how they were identified.
- **Two drop a country code** out of the middle of a payload: the `SmartEmptying` and
  `ErrorDuringPayout` examples give a count byte and an amount, then no three-letter code.
- **One prints the wrong code.** The Poll command's own headline example,
  `7F 80 03 F0 F1 F8 DC 0C`, is captioned "device reset and disabled" and uses `0xF8` — the FAIL
  response code — where the `Disabled` event `0xE8` belongs. `0xF8` appears in no event table in the
  manual.

The 63 that are correct are the corpus in `ManualPollExampleTests`. The nine are excluded rather
than silently corrected, so the corpus stays a record of what the manual actually says.

## Encryption (eSSP)

Encryption is not optional on a device that pays money out: a payout command is only accepted
encrypted, and a device with encryption fitted answers every command `KEY_NOT_SET` (`0xFA`) — doing
none of them — until a key has been agreed. So the encrypted layer is where the payout half of the
protocol starts.

```csharp
await validator.NegotiateKeysAsync();
```

After that every command to that device is encrypted and every reply decrypted, with nothing else
in the API changing shape. The three commands of the exchange itself go in clear, which is safe:
what an observer sees does not give away the key.

The block inside a packet's data field is `STEX | eLENGTH | eCOUNT | eDATA | ePACKING | eCRCL |
eCRCH`, everything after the `STEX` encrypted as AES-128 blocks. The padding is random rather than
zeroes, deliberately: a poll is one byte and goes out several times a second, so constant padding
would make every poll encrypt to the same ciphertext.

### What the documents leave open

Five details of this layer are underdetermined, and each is handled in the open rather than by a
quiet guess.

**The counter's byte order is not settled.** Every other multi-byte integer in SSP is little
endian, including the three numbers of the key exchange immediately before it — but the one
encrypted packet the implementation guide prints in full shows its counter as `00 00 00 A7`, which
is only a plausible counter read the other way round, and that packet cannot be decrypted to check
because its key is not published. The default is little endian and
`SspEncryptionOptions.CountByteOrder` changes it. Getting it wrong is loud rather than subtle: the
device finds a counter it did not expect and discards the packet (see the counter paragraph below
for when it first shows). **This is one part of the library that a real device or ITL's C source
still needs to confirm.**

**The counter rule is described twice, differently.** In the field table it increments on every
packet encrypted *and* every packet decrypted; three paragraphs later it increments only on
transmission, with the received value compared against the internal one. Under the first reading a
reply carries one more than the command it answers; under the second it repeats it. Both are
accepted, and the session then follows whichever the device used — so neither reading breaks a real
conversation, and the ambiguity costs nothing.

**The CRC check as described cannot work.** The manual says to run the CRC over the whole decrypted
block, its CRC bytes included, and expect zero. That property holds for this CRC only when the
remainder is appended high byte first, and eSSP sends `eCRCL` before `eCRCH` like the rest of the
protocol. The library recalculates and compares instead, which is the same test done the way the
bytes actually arrive.

**The fixed key's byte order differs between implementations.** The key is sixteen bytes: the
fixed half, then the negotiated half, each least significant byte first. The factory fixed half is
printed in the manual as the digits `0123456701234567`, and whether that is a number or a byte
string is not stated. The C++ library treats it as the number `0x0123456701234567`, which makes the
key bytes `67 45 23 01 67 45 23 01`; the Rust `ssp` crate does the same, and so, from memory and
unverified, does ITL's own SDK. The .NET library treats the digits as bytes (`01 23 45 67 ...`) and
is the odd one out, so it is probably wrong on this point. A factory-fresh device with the wrong
choice stops answering after the key exchange. `EncryptionOptions.fixed_key` takes the 64-bit
value, so either reading can be tried. **Unconfirmed against a device.**

**The counter starts at zero in the C++ library, and at one in .NET.** The Rust `ssp` crate sends
the current count and increments after each packet sent *and* each received, so the first command
carries zero, its reply carries one, and the next command carries two. The Rust crate's documentation, which reads as copied from the manual, says the
count is reset to zero when keys are negotiated (not checked against GA138 itself). The C++ library follows that; a reply repeating
the command's count is accepted too. The .NET library pre-increments, so its first command carries
one, which a device expecting zero would discard. **Unconfirmed against a device.** Because zero
reads the same either way round, the first command is accepted whatever the byte order; a wrong
order then shows as a timeout from the second command (device expecting an echo), or as an
`Encryption` error on the first reply, after the device has already acted on the command (device
counting its reply separately).

### The generator must be larger than the modulus

Unusually for Diffie-Hellman, the implementation guide requires the generator to be the larger of
the two primes — one sentence, easy to miss, and a device will not agree a key without it.
`SspKeyExchangeParameters` enforces it, generating and testing both primes itself.

Both numbers are sent as 64-bit integers, but a device raises one to a random power modulo the
other in its own 64-bit arithmetic, where a plain `(a * b) % m` overflows once the modulus passes
32 bits. ITL's SDK examples use 32-bit primes (per a comment in the Rust `ssp` crate, which itself
draws full 64-bit primes), so the C++ library defaults to 32
(`EncryptionOptions.prime_bits`; .NET defaults to 62 and is probably too wide for a device with
naive arithmetic). `parameters` fixes the pair outright. Supplied numbers and the width are validated before
anything is sent; the device's reply (2 to modulus - 2) can only be checked afterwards.

Negotiation is a sequence of three commands and is not atomic against other threads: do not send
to the same device from another task while it runs.

### The fixed half of the key

The lower 64 bits are set by whoever builds the machine and are the same every session; a device
ships with `01 23 45 67 01 23 45 67`. `SetFixedKeyAsync` changes it and the device only accepts
that encrypted, so the current key has to be known to set a new one. Both that and
`ResetFixedKeyAsync` end the session — the two ends no longer share a key — and leave the caller to
negotiate again with the new half.

## Implementation status

| Layer | Status |
| --- | --- |
| Framing: CRC-16 | Implemented |
| Framing: packet parse and serialize | Implemented |
| Framing: stream reader | Implemented |
| Framing: stream writer | Implemented |
| Framing: byte stuffing, both directions | Implemented |
| Framing: sequence flag ownership | Implemented |
| Framing: timeouts, cancellation and retry | Implemented |
| Test transport: in-memory stream and device simulator | Implemented |
| Encryption (eSSP): key negotiation, AES-128, packet counter | Implemented |
| Command codec: message building, reply parsing | Implemented |
| Command codec: event table and version gate | Implemented |
| Command codec: poll event decoding | Implemented |
| Device facade, procedural | Implemented |
| Device facade, setup request parsing | Implemented for banknote validators |
| Device facade, protocol version negotiation | Implemented |
| Device facade, event-driven | Implemented |
| Poll loop, escrow decisions and fault reporting | Implemented |
| Firmware and dataset download (`0x0B`) | Implemented (single device) |

## Firmware and dataset download

A device's firmware or note dataset is replaced with `SspFirmwareDownloader.DownloadAsync`. This is
the one operation the library treats as dangerous: it overwrites the program the device runs, and
ITL's own guidance says a botched download can damage a unit. So it is its own call, run on its own,
owning the connection for its whole length rather than being a method on a device that might be
polling.

The flow is the single-device download from the implementation guide (GA973 §10), and it is two
shapes of traffic over one connection:

1. **Framed.** A sync, then `ProgramFirmware` (`0x0B` with sub-code `0x03`) which the device answers
   with a two-byte little-endian block size, then the file's 128-byte header — which the device
   accepts (`OK`) or rejects (`HEADER_FAIL`, `0xF9`) if the file is not meant for it. A rejection
   here fails the download before a single byte has been overwritten.
2. **Raw.** The framing is dropped and the file is written as raw bytes at a faster line speed: the
   RAM block (a small program the device runs to update itself), a one-byte update code, the header
   again, then the payload in blocks. Each block is answered by a one-byte XOR checksum the device
   calculates, which the host checks against its own; a mismatch stops the download rather than
   letting a corrupted block be written. When the last block lands the device resets, and the
   download syncs until it answers before reporting itself complete.

`SspFirmwareFile` parses the file first, in memory, with no device attached: it checks the `ITL`
marker, and splits the header, RAM block and payload where the header's own bytes say they are (the
update code at byte 6, the RAM block's length as a big-endian number at bytes 7–10). A malformed or
wrong-shaped file is rejected here, before any download begins.

### The line-speed change

The raw transfer runs at a higher speed than ordinary commands, and a real device switches to it
whether or not the host follows. A transport that can change speed offers `ISspBaudRateControl`
(the serial package's port does); the download raises the speed for the transfer and puts it back
after. A transport with no notion of line speed — an in-memory or network stream — does not offer
it, and the download runs at the connection's existing speed, which is correct for those transports
and a thing to know for a serial one.

### What is not implemented

Two assumptions and one gap are worth stating plainly, in the same spirit as the rest of this file:

- **Only the single-device download is implemented.** ITL also defines a multi-address download
  (command `0x74`) for flashing one device on a shared bus without disturbing the others; its
  specification is a separate ITL note that is not among the documents here, so it is not built.
  The extension point is the same `Stream`-and-capability shape the single-device path already uses.
- **The final partial payload block is sent with its own checksum exchange**, like a full block.
  The guide describes the remainder as sent "in the same way" but does not restate the checksum
  step for it explicitly; sending one is the conservative reading and is what the simulator checks.
- **This path is validated against the simulator, not real hardware.** The simulator mirrors the
  device side of the guide's flow — the block sizes, the checksums, the acknowledgements, the reset
  — so the protocol logic is exercised end to end, but the timings and the line-speed switch have
  not been confirmed against a physical device.

## Framing defects, and how each was closed

All nine predated this work and are now fixed. The fixes are covered by tests, and the coverage was
checked rather than assumed: swapping the old parser back in fails six of the new framing tests,
including the stuffing round trip, the CRC message and both length bounds. Defects 6 through 8 had
no code to test against at all — the link layer and the writer did not exist.

1. **Byte stuffing was applied twice and never on the way out.** It now lives in exactly one place,
   `SspByteStuffing`, applied by `SspStreamWriter` and removed by `SspStreamReader`. `SspRawPacket`
   deals only in logical packets and no longer unstuffs. A payload containing `0x7F` round-trips.
2. **The reader could only be used once.** All of its read state is local to the call, so one
   instance reads any number of consecutive packets.
3. **The CRC mismatch message reported a meaningless expected value.** It computed over the whole
   packet, CRC bytes included; `CalculatePacketCrcFor` is now the single definition of what a
   packet's CRC should be, and both validation and the error message use it.
4. **Packets of 259 and 260 bytes were rejected.** The bounds are now `Constants.MinPacketLength`
   and `Constants.MaxPacketLength`, and a maximum-sized packet parses.
5. **There was no timeout or cancellation.** Every read and write takes a `CancellationToken`, and
   `SspLink` applies a per-exchange timeout.
6. **The sequence flag was unowned.** `SspLink` holds it per device address, advances it for each
   new command, and repeats it on a retry — which is what lets a device recognise a retransmission
   and answer from its cache rather than acting twice.
7. **The named-pipe emulator would have deadlocked.** Replaced by `SspLoopbackStream`, a duplex
   in-memory stream, and `SspDeviceSimulator`, which speaks the real wire format and can drop or
   corrupt replies on demand.
8. **`SspStreamWriter` was a shell and `SspPacket.cs` was commented out.** The writer is
   implemented; the dead file is gone.
9. **`SspResponse` was missing `0xF9` HEADER FAIL.** Added, with the meaning given in ITL's
   multi-address download note. Any further gaps wait on the full GA138, since guessing at response
   codes is worse than leaving them out.
