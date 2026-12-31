// The Oura ring's wire format, as pure functions. No BLE, no Flutter, no
// database — everything here takes bytes and returns values, so the whole of it
// is exercised by `test/oura_test.dart` against real captured records with no
// hardware in the room.
//
// AES-128/ECB auth-response encryption is NOT here: it needs a cipher
// implementation this package deliberately has none of (zero runtime deps).
// It lives with the session that drives this wire format, one layer up.
//
// WHAT IS PROVEN AND WHAT IS NOT. The distinction matters more here than
// anywhere else in this directory, because nobody on this project owns a ring
// (ASSUMPTIONS R6) and a decoder that is confidently wrong is the one failure
// this project treats as worse than an absent number.
//
//   * PROVEN against a real 10,208-record capture: the frame header, the event
//     envelope, the deciseconds timestamp unit, and every branch of
//     [decodeDebugData] below. The fixture in the test file is that capture.
//   * PROVEN by layout plus an independent physiological sanity check: the
//     temperature decoders. centi-degrees Celsius, and a worn ring reads
//     33-35 C.
//   * NOT DECODED AT ALL, on purpose: steps, motion and raw PPG. Their field
//     names or window lengths are not pinned, so those frames are ARCHIVED
//     VERBATIM (owner rulings R1-R3: capture everything, decode when the
//     layout is known). `raw_archive` is never pruned, so a decoder written
//     later runs over them in place.
//   * KNOWN LAYOUT, NOT VERIFIED HERE: the hypnogram (seen on a Gen 3 only,
//     never on a Ring 4/5), the 5-minute HR/RMSSD pairs, SpO2, beat-to-beat
//     intervals and always-on HR. None of these has met a capture of ours.
//     Every decoder refuses a body its layout does not fit exactly, and a
//     beat interval or a heart rate outside what a heart does is dropped by
//     its caller: a bit order read wrong fails those bounds far more often
//     than it passes them, but not always, which is why the wearable that
//     carries them stays behind its flag (ASSUMPTIONS R6).
//
// TIME IS THE HARD PART, and it is not solved here. An event's envelope carries
// a u32 of DECISECONDS on a clock whose epoch is not Unix and is not documented
// anywhere — 9,391,251 in the capture, which is ~10.9 days, so it is a device
// uptime, not a date. Turning it into a wall-clock second needs an ANCHOR, and
// anchoring is a session concern, so it lives in the adapter and not in here.

import 'dart:typed_data';

/// One frame off the notify characteristic: `[tag u8][len u8][payload…]`.
///
/// `len` counts payload bytes only, so a frame is 2 + len bytes and cannot
/// exceed 257. There is no CRC (except on [kOuraEvtExtended]), no sequence
/// number and no fragmentation. One BLE notification can carry SEVERAL frames
/// back to back (the ring bundles history events); [parseOuraFrames] walks them
/// all, [parseOuraFrame] reads only the first.
class OuraFrame {
  final int tag;
  final Uint8List payload;
  const OuraFrame(this.tag, this.payload);
}

/// Parse the FIRST frame of one notification. Null when it cannot be a frame.
///
/// LENIENT IN ONE DIRECTION ONLY. Bytes past the declared length are ignored
/// here (they are the next bundled frame; see [parseOuraFrames]). A declared
/// length LONGER than the buffer is a truncated frame, and this returns null
/// rather than handing back a short payload that every downstream length check
/// would then treat as a real, complete record.
///
/// [kOuraEvtExtended] is framed as in [parseOuraFrames]: byte 1 is its CRC,
/// not a length. Reading it as one dropped most extended events before they
/// could be archived and sliced the rest to a CRC-dependent length.
OuraFrame? parseOuraFrame(List<int> value) {
  if (value.length < 2) return null;
  if (value[0] == kOuraEvtExtended) {
    if (value.length < 4) return null;
    final end = 4 + value[3];
    if (value.length < end) return null;
    return OuraFrame(value[0], Uint8List.fromList(value.sublist(1, end)));
  }
  final len = value[1];
  if (value.length - 2 < len) return null;
  return OuraFrame(value[0], Uint8List.fromList(value.sublist(2, 2 + len)));
}

/// Every frame in one notification, in order.
///
/// UNVERIFIED ON HARDWARE. Whether the ring bundles several frames into one
/// notification has not been seen on a real capture, so the app reads one
/// frame per notification ([parseOuraFrame]) and does not call this. It is
/// kept for a capture to check against.
///
/// A truncated last frame ends the walk and is dropped; the frames before it
/// are kept. A standard event ([kOuraFirstEventTag]..[kOuraLastEventTag])
/// declaring more than 18 payload bytes means the bundle is mis-framed, and
/// then NOTHING in it is trusted: the result is empty.
///
/// [kOuraEvtExtended] is the one frame whose byte 1 is not a length: it is
/// `[0xfd][crc8][realTag][len][u64 time][body]`, 4 + len bytes in all. Its
/// payload here is everything after the tag byte; see [parseOuraExtendedEvent].
List<OuraFrame> parseOuraFrames(List<int> v) {
  final out = <OuraFrame>[];
  var off = 0;
  while (off + 2 <= v.length) {
    final tag = v[off];
    final int end;
    if (tag == kOuraEvtExtended) {
      if (off + 4 > v.length) break;
      end = off + 4 + v[off + 3];
    } else {
      final l = v[off + 1];
      if (tag >= kOuraFirstEventTag && tag <= kOuraLastEventTag && l > 18) {
        return const [];
      }
      end = off + 2 + l;
    }
    if (end > v.length) break;
    out.add(OuraFrame(
        tag,
        Uint8List.fromList(
            v.sublist(off + (tag == kOuraEvtExtended ? 1 : 2), end))));
    off = end;
  }
  return out;
}

/// Every frame in one notification, but ONLY when the bytes divide exactly into
/// whole frames. Null otherwise, so a caller can tell "these are all the frames"
/// from "something here is not understood".
///
/// The strict sibling of [parseOuraFrames], which keeps the frames before a
/// truncated tail and so cannot say whether anything was lost. A history drain
/// needs to know: a cursor moved past a frame that was dropped is a skipped
/// record, not a re-read one.
///
/// Packed notifications are reported on a Ring 5 for legacy history fetches
/// (open_oura `docs/ring-5-observations.md`), and NOOP measured the vendor app's
/// session at ~10 frames per notification on a Gen 3 (NOOP
/// `docs/OURA_PROTOCOL.md` §2.3). A single frame is the one-element case.
///
/// Null when the value is empty, a frame runs past the end, a standard event
/// declares more than 18 payload bytes (mis-framed), or bytes are left over
/// after the last whole frame. One exception: a tail of zero bytes is read as
/// padding, because no frame starts with tag 0x00, so it cannot be a record
/// that was cut off.
List<OuraFrame>? parseOuraNotification(List<int> v) {
  final out = <OuraFrame>[];
  var off = 0;
  while (off < v.length) {
    final tag = v[off];
    if (tag == 0) {
      for (var i = off; i < v.length; i++) {
        if (v[i] != 0) return null;
      }
      break;
    }
    if (off + 2 > v.length) return null;
    final int end;
    if (tag == kOuraEvtExtended) {
      if (off + 4 > v.length) return null;
      end = off + 4 + v[off + 3];
    } else {
      final l = v[off + 1];
      if (tag >= kOuraFirstEventTag && tag <= kOuraLastEventTag && l > 18) {
        return null;
      }
      end = off + 2 + l;
    }
    if (end > v.length) return null;
    out.add(OuraFrame(
        tag,
        Uint8List.fromList(
            v.sublist(off + (tag == kOuraEvtExtended ? 1 : 2), end))));
    off = end;
  }
  return out.isEmpty ? null : out;
}

/// Tags at or above this are history-event frames; below it they are responses
/// to something the host wrote.
const int kOuraFirstEventTag = 0x41;

/// The last standard event tag. Above it only [kOuraEvtExtended] comes from
/// the ring; `0xfe` is an app-side event and never arrives here.
const int kOuraLastEventTag = 0x8f;

/// One history event: an envelope timestamp and a type-specific body.
class OuraEvent {
  final int tag;

  /// The ring's own clock, in units of 100 ms. NOT Unix time — see the header.
  final int tsDs;

  final Uint8List body;
  const OuraEvent(this.tag, this.tsDs, this.body);
}

/// The standard history event carried by [f], or null when [f] is a command
/// response, is outside [kOuraFirstEventTag]..[kOuraLastEventTag], or its
/// payload is outside the 4..18 bytes a standard event has.
///
/// [kOuraEvtExtended] is NOT read here: its stamp is a u64 at a different
/// offset and of a unit this file has not pinned, so it must never reach a
/// decisecond cursor. See [parseOuraExtendedEvent].
OuraEvent? parseOuraEvent(OuraFrame f) {
  if (f.tag < kOuraFirstEventTag || f.tag > kOuraLastEventTag) return null;
  if (f.payload.length < 4 || f.payload.length > 18) return null;
  final ts = f.payload.buffer
      .asByteData(f.payload.offsetInBytes)
      .getUint32(0, Endian.little);
  return OuraEvent(f.tag, ts, Uint8List.sublistView(f.payload, 4));
}

/// The extended event header byte. See [parseOuraFrames].
const int kOuraEvtExtended = 0xfd;

/// One extended event: its real tag, its u64 ring time (unit not pinned
/// here, so NOT deciseconds and never a cursor), and its body.
class OuraExtendedEvent {
  final int tag;
  final int time;
  final Uint8List body;
  const OuraExtendedEvent(this.tag, this.time, this.body);
}

/// The extended event in [f], or null when [f] is not one, its length is out
/// of range (8..251) or its CRC-8 (poly 0x31, init 0xff, over realTag..end)
/// does not match.
OuraExtendedEvent? parseOuraExtendedEvent(OuraFrame f) {
  if (f.tag != kOuraEvtExtended || f.payload.length < 3) return null;
  final p = f.payload; // [crc][realTag][len][u64 time][body]
  final len = p[2];
  if (len < 8 || len > 251 || p.length != 3 + len) return null;
  var crc = 0xff;
  for (var i = 1; i < p.length; i++) {
    crc ^= p[i];
    for (var b = 0; b < 8; b++) {
      crc = (crc & 0x80) != 0 ? ((crc << 1) ^ 0x31) & 0xff : (crc << 1) & 0xff;
    }
  }
  if (crc != p[0]) return null;
  final d = p.buffer.asByteData(p.offsetInBytes);
  // Two u32 halves, for the same dart2js reason as [ouraCmdSyncTime].
  final time = d.getUint32(3, Endian.little) +
      d.getUint32(7, Endian.little) * 0x100000000;
  return OuraExtendedEvent(p[1], time, Uint8List.sublistView(p, 11));
}

// ── event tags this file has something to say about ────────────────────────
/// The ring started (boot). Body byte 4 carries reset-reason flags; bit 1 set
/// means the decisecond counter restarted, so any origin measured before it
/// belongs to the previous boot. See [ouraRingStartResetsClock].
const int kOuraEvtRingStart = 0x41;

/// Wall-clock the ring recorded when the host last set its RTC. It pairs a Unix
/// second with an envelope decisecond, so it anchors one clock to the other.
const int kOuraEvtTimeSync = 0x42;

/// An array of skin-temperature probes.
const int kOuraEvtTemp = 0x46;

/// First record of a sleep period's summary. A new one starts a new period, so
/// hypnogram pages seen before it belong to the previous night.
const int kOuraEvtSleepSummary1 = 0x49;

/// A single skin-temperature reading.
const int kOuraEvtTempPeriod = 0x69;

/// The ring received a clock set and did NOT apply it. Not an anchor: no
/// decisecond is bridged to a date by it. See [decodeTimeSyncSkipped].
const int kOuraEvtTimeSyncSkipped = 0x85;

/// UNDECODED. No layout is pinned for this tag; it is archived verbatim and
/// is not a hypnogram carrier.
const int kOuraEvtSleepPhaseInformation = 0x4b;

/// Sleep-stage hypnogram carriers: `details` and `data`. Both are numbered
/// pages of one hypnogram buffer (14-byte body: page index, then 52 epochs),
/// and a later page with the same index replaces an earlier one whichever of
/// the two tags carries it.
const int kOuraEvtSleepPhaseDetails = 0x4e;
const int kOuraEvtSleepPhaseData = 0x5a;

/// Firmware diagnostics. Subtype-multiplexed; see [decodeDebugData].
const int kOuraEvtDebugData = 0x61;

/// The frame that terminates one history batch.
const int kOuraTagBatchSummary = 0x11;

/// True when [e] is a ring start whose reset flags say the decisecond counter
/// restarted (body byte 4, bit 1).
bool ouraRingStartResetsClock(OuraEvent e) =>
    e.tag == kOuraEvtRingStart && e.body.length >= 5 && (e.body[4] & 0x02) != 0;

/// Unix seconds the ring recorded for an RTC set, or null when the body is not
/// the expected shape.
///
/// Layout: u64 LE Unix seconds at body[0..8), then an i8 timezone in
/// half-hour steps at body[8]. Only the low u32 is read: it is the whole value
/// until 2106. The date window below stops an unset RTC from anchoring a whole
/// sync in the wrong decade.
int? decodeTimeSync(OuraEvent e) {
  if (e.tag != kOuraEvtTimeSync || e.body.length < 4) return null;
  final v = e.body.buffer
      .asByteData(e.body.offsetInBytes)
      .getUint32(0, Endian.little);
  // A ring whose RTC was never set reports something that is not a date. The
  // window is the same one `sync_policy` uses for the WHOOP: an absolute Unix
  // second in this decade, and nothing else is an anchor.
  return (v >= 1700000000 && v <= 4100000000) ? v : null;
}

/// Why a clock set was skipped: 0 unknown, 1 a PPG measurement was running.
const int kOuraSkipReasonUnknown = 0;
const int kOuraSkipReasonPpgMeasuring = 1;

/// A clock set the ring did not apply ([kOuraEvtTimeSyncSkipped]).
class OuraTimeSyncSkipped {
  /// The Unix second the host asked for.
  final int unix;

  /// The timezone the host sent, in half-hour steps (signed).
  final int tzHalfHours;

  /// [kOuraSkipReasonUnknown], [kOuraSkipReasonPpgMeasuring], or another code.
  final int reason;

  const OuraTimeSyncSkipped(this.unix, this.tzHalfHours, this.reason);
}

/// The skipped clock set in [e], or null when [e] is not one, the body is
/// under 10 bytes, or the second is not a date.
///
/// Layout: u64 LE Unix seconds at body[0..8) (low u32 read, see
/// [decodeTimeSync]), i8 timezone in half-hours at body[8], u8 skip reason at
/// body[9].
OuraTimeSyncSkipped? decodeTimeSyncSkipped(OuraEvent e) {
  if (e.tag != kOuraEvtTimeSyncSkipped || e.body.length < 10) return null;
  final d = e.body.buffer.asByteData(e.body.offsetInBytes);
  final v = d.getUint32(0, Endian.little);
  if (v < 1700000000 || v > 4100000000) return null;
  return OuraTimeSyncSkipped(v, d.getInt8(8), e.body[9]);
}

/// Skin temperature in degrees Celsius, one entry per probe.
///
/// The wire carries signed 16-bit little-endian CENTI-degrees. Anything outside
/// the sensor part's own operating range is not a temperature and the WHOLE
/// array is refused — a single bad probe means the offsets are wrong, and half
/// a correct array is more dangerous than none.
///
/// Which physical probe each array position is remains unknown, and one of them
/// may be an ambient reference rather than skin. A caller that needs "the" skin
/// temperature must therefore NOT average them.
///
/// Length bounds per tag: [kOuraEvtTemp] is 2 to 7 readings (an even 4..14
/// bytes), [kOuraEvtTempPeriod] exactly one (2 bytes). Anything else is a
/// layout this file does not know and is refused.
List<double>? decodeTemperatures(OuraEvent e) {
  if (e.tag != kOuraEvtTemp && e.tag != kOuraEvtTempPeriod) return null;
  final n = e.body.length;
  if (e.tag == kOuraEvtTemp ? (n < 4 || n > 14 || n.isOdd) : n != 2) {
    return null;
  }
  final d = e.body.buffer.asByteData(e.body.offsetInBytes);
  final out = <double>[];
  for (var i = 0; i + 1 < e.body.length; i += 2) {
    final c = d.getInt16(i, Endian.little) / 100.0;
    if (c < -40 || c > 85) return null;
    out.add(c);
  }
  return out;
}

/// One sleep stage as the ring itself staged it. Declaration order is the
/// 2-bit wire code (0 = deep .. 3 = awake).
enum OuraSleepPhase {
  deep,
  light,
  rem,
  awake,
}

/// One hypnogram event: the carrier's header byte and one stage per 30 s epoch.
class OuraSleepPhases {
  /// The page index (0..35) in the night's hypnogram buffer, the same on
  /// `0x4e` and `0x5a`. Not an epoch offset.
  final int header;

  /// Stages in body order, one per 30 s epoch.
  final List<OuraSleepPhase> phases;

  const OuraSleepPhases(this.header, this.phases);
}

/// The hypnogram carried by [e]: a header byte, then 2-bit stage codes packed
/// four to a byte, MSB-first. Null when [e] is not a hypnogram carrier or has
/// no codes. Absolute timing is left to the caller (from [OuraEvent.tsDs]).
/// [kOuraEvtSleepPhaseInformation] is not a carrier and comes back null.
OuraSleepPhases? decodeSleepPhases(OuraEvent e) {
  if (e.tag != kOuraEvtSleepPhaseDetails &&
      e.tag != kOuraEvtSleepPhaseData) {
    return null;
  }
  if (e.body.length < 2) return null;
  final phases = <OuraSleepPhase>[];
  for (var i = 1; i < e.body.length; i++) {
    final b = e.body[i];
    for (final shift in const [6, 4, 2, 0]) {
      phases.add(OuraSleepPhase.values[(b >> shift) & 0x03]);
    }
  }
  return OuraSleepPhases(e.body[0], phases);
}

/// Five-minute heart rate and RMSSD pairs, one per window, oldest first.
const int kOuraEvtHrv = 0x5d;

/// SpO2: a header byte, then one saturation per second.
const int kOuraEvtSpo2 = 0x6f;

/// Six beat-to-beat intervals with their pulse amplitudes, bit-packed.
const int kOuraEvtIbiAmplitude = 0x60;

/// Beat-to-beat intervals with a quality code, two bytes each (newer rings).
const int kOuraEvtGreenIbiQuality = 0x80;

/// Always-on heart rate: a short burst of readings 1920 ms apart.
const int kOuraEvtAohr = 0x86;

/// A finished stretch in bed, as the ring detected it. See
/// [decodeBedtimePeriod].
const int kOuraEvtBedtimePeriod = 0x76;

/// Steps and activity level (`activity_info`).
const int kOuraEvtActivityInfo = 0x50;

/// How much its wearer moved, a level per [kOuraMovementStepSec]. Read by
/// [decodeMovementTimeline].
const int kOuraEvtMovementTimeline = 0x6b;

/// The seconds one level of a [kOuraEvtMovementTimeline] event covers.
const int kOuraMovementStepSec = 30;

/// How far the hand turned and how much it moved during the night, one event per
/// [kOuraMovementStepSec]. Read by [decodeSleepMovement].
const int kOuraEvtSleepMovement = 0x72;

/// The seconds between two [kOuraEvtHrv] windows.
const int kOuraHrvWindowSec = 300;

/// The `(bpm, rmssd ms)` pairs of a [kOuraEvtHrv] event, one per
/// [kOuraHrvWindowSec] window in body order, or null when [e] is not one or
/// its body is not whole pairs. A zero is "no reading" in either field and
/// is left for the caller to drop.
List<(int bpm, int rmssdMs)>? decodeHrvPairs(OuraEvent e) {
  if (e.tag != kOuraEvtHrv) return null;
  final b = e.body;
  if (b.isEmpty || b.length.isOdd) return null;
  return [for (var i = 0; i + 1 < b.length; i += 2) (b[i], b[i + 1])];
}

/// The SpO2 percentages of a [kOuraEvtSpo2] event, one per second in body
/// order, or null when [e] is not one, carries no sample, or any sample is
/// over 100: a saturation over 100 % means the layout is wrong, and the
/// whole event is refused rather than half of it trusted. A trailing `0xff`
/// marks a run that continues in the next event and is not a sample; a zero
/// is "no reading", left for the caller.
List<int>? decodeSpo2(OuraEvent e) {
  if (e.tag != kOuraEvtSpo2 || e.body.length < 2) return null;
  var end = e.body.length;
  if (e.body[end - 1] == 0xff) end--;
  if (end < 2) return null;
  final out = e.body.sublist(1, end);
  return out.any((v) => v > 100) ? null : out;
}

/// The six beat-to-beat intervals (ms) of a [kOuraEvtIbiAmplitude] event, in
/// beat order, or null when [e] is not one or its body is not the fixed 14
/// bytes. Each interval is 11 bits: the high 8 in bytes 0..5, the lowest bit
/// in bit 0 of bytes 6..11, and two middle bits packed into bytes 12..13
/// (beat 0 at bits 7..6 of byte 12, beat 1 at bits 5..4, beat 2 at bits
/// 3..2, beat 3 at bits 1..0, beats 4 and 5 at bits 7..6 and 5..4 of byte
/// 13). The amplitudes in bits 7..1 of bytes 6..11 are not read.
List<int>? decodeIbiAmplitude(OuraEvent e) {
  if (e.tag != kOuraEvtIbiAmplitude || e.body.length != 14) return null;
  final b = e.body;
  int mid(int k) => k < 4
      ? (b[12] >> (6 - 2 * k)) & 0x03
      : (b[13] >> (6 - 2 * (k - 4))) & 0x03;
  return [
    for (var k = 0; k < 6; k++) (b[k] << 3) | (mid(k) << 1) | (b[6 + k] & 1),
  ];
}

/// The `(interval ms, quality)` beats of a [kOuraEvtGreenIbiQuality] event,
/// in beat order, or null when [e] is not one or its body is not whole
/// beats. Per beat: interval = byte 0 << 3 | byte 1 bits 2..0; quality =
/// byte 1 bits 4..3, where 1 is a clean beat.
List<(int ibiMs, int quality)>? decodeGreenIbiQuality(OuraEvent e) {
  if (e.tag != kOuraEvtGreenIbiQuality) return null;
  final b = e.body;
  if (b.length < 2 || b.length.isOdd) return null;
  return [
    for (var i = 0; i + 1 < b.length; i += 2)
      ((b[i] << 3) | (b[i + 1] & 0x07), (b[i + 1] >> 3) & 0x03),
  ];
}

/// The quality code of a clean beat in [decodeGreenIbiQuality].
const int kOuraIbiQualityGood = 1;

/// The `(bpm, quality)` readings of a [kOuraEvtAohr] event, 1920 ms apart in
/// body order, or null when [e] is not one or the body is not exactly its
/// declared count of readings: `[flag][offset][count u8][bpm, quality]...`.
/// What the quality code means is not pinned; a zero bpm is "no reading".
List<(int bpm, int quality)>? decodeAohr(OuraEvent e) {
  if (e.tag != kOuraEvtAohr || e.body.length < 3) return null;
  final n = e.body[2];
  if (e.body.length != 3 + 2 * n) return null;
  return [for (var i = 0; i < n; i++) (e.body[3 + 2 * i], e.body[4 + 2 * i])];
}

/// The start and end of the stretch in bed carried by a
/// [kOuraEvtBedtimePeriod] event, in deciseconds on the ring's own clock (the
/// envelope's), or null when [e] is not one, its body is not two u32 LE, or
/// they are not a stretch that lies before the event: a start not below its
/// end, or an end after the event was written, means another boot's clock or
/// another layout.
///
/// TIME IN BED, NOT SLEEP: the ring says nothing about when its wearer slept.
/// It writes one for a short rest as well as for a night, and a night's can come
/// hours after it ended. Checked on an Oura Ring 5.
(int startDs, int endDs)? decodeBedtimePeriod(OuraEvent e) {
  if (e.tag != kOuraEvtBedtimePeriod || e.body.length != 8) return null;
  final d = e.body.buffer.asByteData(e.body.offsetInBytes);
  final start = d.getUint32(0, Endian.little);
  final end = d.getUint32(4, Endian.little);
  return start < end && end <= e.tsDs ? (start, end) : null;
}

/// One `debug_data` (`0x61`) sub-record.
///
/// Every field is null unless this subtype actually carries it. There is no
/// "unknown" fallback that invents a number: an unrecognised subtype comes back
/// with [subtype] set and everything else null, which is the signal to archive
/// the bytes rather than to interpret them.
class OuraDebugData {
  /// The sub-record type — body byte 0.
  final int subtype;

  /// A firmware diagnostic string, for [kOuraDebugText] only.
  final String? text;

  /// State of charge, percent.
  final int? batteryPct;

  /// Battery terminal voltage, millivolts.
  final int? batteryMv;

  const OuraDebugData(this.subtype, {this.text, this.batteryPct, this.batteryMv});
}

/// Subtype `0x04` — a NUL-free ASCII diagnostic string in the rest of the body.
const int kOuraDebugText = 0x04;

/// Subtype `0x14` — the fuel gauge's periodic sample. ~10 minutes.
const int kOuraDebugFuelGauge = 0x14;

/// Subtype `0x24` — emitted when the state of charge changes. ~1 hour.
const int kOuraDebugBatteryLevel = 0x24;

/// Decode one `debug_data` body. Null when it is not a sub-record at all.
///
/// DISPATCH IS ON THE SUBTYPE BYTE, NOT ON WHETHER THE BODY LOOKS LIKE TEXT,
/// and that is a correction rather than a preference. Testing the body for
/// printability first gets BOTH halves wrong on the real capture:
///
///   * every one of the 63 text records begins with subtype `0x04`, which is
///     itself not a printable byte — so a printability test over the whole body
///     never fires on them and they are lost;
///   * 127 records of subtypes `0x28` and `0x29` are entirely printable-or-NUL
///     binary — so a printability test DOES fire on them, and firmware counters
///     come back as a string of NULs.
///
/// The subtype byte is unambiguous in both directions on that capture: all 63
/// text records are `0x04`, and no non-`0x04` record has a printable NUL-free
/// tail.
OuraDebugData? decodeDebugData(List<int> body) {
  if (body.isEmpty) return null;
  final subtype = body[0];
  switch (subtype) {
    case kOuraDebugText:
      // A diagnostic label with a counter after it, e.g. `ble_tx:full`. Refused
      // outright if any byte is not printable ASCII: a mis-framed record read
      // as text is how control bytes reach a log the user can export.
      if (body.length < 2) return null;
      for (var i = 1; i < body.length; i++) {
        if (body[i] < 0x20 || body[i] > 0x7e) return null;
      }
      return OuraDebugData(subtype,
          text: String.fromCharCodes(body, 1, body.length));

    case kOuraDebugBatteryLevel:
      // [subtype][u8 percent][u16 LE millivolts][optional flags]
      if (body.length < 4) return null;
      final pct = body[1];
      final mv = body[2] | (body[3] << 8);
      if (pct > 100 || !_plausibleCellMv(mv)) return null;
      return OuraDebugData(subtype, batteryPct: pct, batteryMv: mv);

    case kOuraDebugFuelGauge:
      // [0] subtype, [1..3) u16 LE state of charge in 8.8 fixed point
      // (percent = raw / 256), [3..5) u16 LE average millivolts, [5..9) i32 LE
      // average current, [9..11) u16 LE remaining capacity, [11..14) signed
      // 24-bit BIG-endian coulomb counter. Only the millivolts are read: they
      // are the one field cross-checked against another record (this and
      // `0x24` agree to within 3 mV wherever they land near each other in the
      // capture). A body too short for the whole layout is not this record.
      if (body.length < 14) return null;
      final mv = body[3] | (body[4] << 8);
      if (!_plausibleCellMv(mv)) return null;
      return OuraDebugData(subtype, batteryMv: mv);

    default:
      // Recognised as a sub-record, deliberately not interpreted. The bytes are
      // archived under this subtype; a future decoder finds them by it.
      return OuraDebugData(subtype);
  }
}

/// A single lithium cell, in millivolts, anywhere between flat and full.
///
/// A PHYSICAL bound and not an encoding one: it is true of the chemistry
/// whatever the field width turns out to be, so a decoder reading the wrong two
/// bytes fails it instead of sailing through (ADDING_A_DEVICE 6.3).
bool _plausibleCellMv(int mv) => mv >= 2500 && mv <= 4500;

/// The frame the ring sends to close one history batch.
///
/// Any summary with at least one payload byte ends the batch. A field the
/// frame is too short to carry is -1 (unknown), never 0.
class OuraBatchSummary {
  /// How many event frames this batch carried.
  final int received;

  /// The ring's sleep-analysis progress. Above zero with [bytesLeft] at zero
  /// means the ring is still producing this night's sleep events: the drain
  /// is not over, it should ask again from the same cursor shortly. -1 when
  /// absent.
  final int sleepAnalysisProgress;

  /// How many bytes of history the ring still holds. Zero means nothing is
  /// left right now; -1 when the frame does not carry it.
  final int bytesLeft;

  const OuraBatchSummary(this.received, this.bytesLeft,
      {this.sleepAnalysisProgress = -1});
}

/// The batch summary carried by [f], or null when [f] is something else.
OuraBatchSummary? parseBatchSummary(OuraFrame f) {
  if (f.tag != kOuraTagBatchSummary || f.payload.isEmpty) return null;
  final p = f.payload;
  return OuraBatchSummary(
    p[0],
    p.length >= 6
        ? p.buffer.asByteData(p.offsetInBytes).getUint32(2, Endian.little)
        : -1,
    sleepAnalysisProgress: p.length >= 2 ? p[1] : -1,
  );
}

// ── outbound frames ────────────────────────────────────────────────────────
// Every builder returns the complete frame including its two header bytes, so
// a caller can only ever hand `link.write` something well-formed.
//
// THE DESTRUCTIVE COMMANDS ARE ABSENT ON PURPOSE, and their absence is the only
// thing stopping them. Nothing at the session layer above this file inspects an
// unframed band's opcode the way the WHOOP dangerous-opcode gate does — this
// ring's frames carry no such gate at all — so this list of builders IS the
// whole defense. The ring has a factory reset, a firmware-update mode, a DFU
// state machine, a flight mode, a manufacturing-mode setter and a bulk-sampler
// channel with an erase operation. There is no builder for any of them here,
// the session that drives this wire format writes nothing it did not get from
// this file, and its own tests assert that no such tag ever reaches the link.
// Adding a builder for one re-opens the hole.

/// Install this phone's 16-byte pairing key on a FACTORY-RESET ring.
///
/// The key goes out in the clear and the command is not authenticated — it
/// cannot be, since it is what creates the credential the authentication
/// handshake then uses. So this is the FIRST thing written on a pairing
/// connection, before any nonce request, and it is the only command in this
/// file that is not preceded by one.
///
/// The ring holds exactly one key and accepts a new one ONLY while it is
/// factory reset, which makes the reset a PRECONDITION of pairing rather than
/// a consequence of it: a ring that is currently onboarded elsewhere has to be
/// reset before this can succeed, and resetting is what frees it. There is no
/// state in which both work, and there is no way to read the installed key
/// back — losing ours costs another reset and nothing more.
///
/// NOT DESTRUCTIVE, and worth saying because it sits next to a family of
/// commands that are. It writes a credential; it erases nothing. Putting the
/// ring INTO the state that accepts one is a separate command that has no
/// builder here and never will (see the block above).
List<int> ouraCmdSetAuthKey(List<int> key) {
  if (key.length != 16) {
    throw ArgumentError('the Oura pairing key is exactly 16 bytes');
  }
  return <int>[0x24, 0x10, ...key];
}

/// The status of a key install: 0 on success, non-zero for a refusal. Null when
/// [f] is not the reply to one.
///
/// A ring that is NOT factory reset is the refusal that matters, and it does
/// not necessarily answer at all — so a caller must treat silence as a refusal
/// too, never as consent. There is no known way to tell the two apart, and
/// guessing that a quiet ring took the key is how a user spends a factory reset
/// and ends up with neither app working.
int? ouraSetAuthKeyResult(OuraFrame f) =>
    (f.tag == 0x25 && f.payload.isNotEmpty) ? f.payload[0] : null;

/// Key-install status: the ring's factory production-test flags were never
/// set, so it refuses any pairing key. A factory reset does NOT clear this.
const int kOuraSetAuthKeyProductionTestsMissing = 0x05;

/// Ask for a fresh authentication challenge.
List<int> ouraCmdAuthNonce() => const <int>[0x2f, 0x01, 0x2b];

/// Answer the challenge. [cipher] is the encrypted nonce, one AES block.
///
/// Refuses anything but exactly 16 bytes, the same guard [ouraCmdSetAuthKey]
/// applies to the key: the length byte here is `0x01 + cipher.length`, so a
/// wrong-size cipher either emits a malformed frame or — at 255 bytes and
/// above — overflows the length byte outright rather than throwing where the
/// mistake actually is.
List<int> ouraCmdAuthenticate(List<int> cipher) {
  if (cipher.length != 16) {
    throw ArgumentError('the Oura auth proof is exactly one 16-byte AES block');
  }
  return <int>[0x2f, 0x01 + cipher.length, 0x2d, ...cipher];
}

/// Turn the ring's asynchronous notifications on.
///
/// Flags: low battery 0x01, charging completed 0x02, user active 0x04,
/// background sync 0x08, sitting alert 0x10, power state changed 0x20,
/// gesture 0x80, special notification 0x100. 0x40 is unassigned. `0x3f` is
/// the six lowest; all seven one-byte flags are 0xbf. A flag above 0xff needs
/// the two-byte form, `[0x1c, 0x02, u16 LE]`.
List<int> ouraCmdSetNotifyFlags(int flags) => flags > 0xff
    ? <int>[0x1c, 0x02, flags & 0xff, (flags >> 8) & 0xff]
    : <int>[0x1c, 0x01, flags & 0xff];

/// Set the ring's real-time clock: u64 LE Unix seconds, then the local UTC
/// offset in signed half-hour steps (`timeZoneOffset.inMinutes ~/ 30`).
///
/// This is what later produces a [kOuraEvtTimeSync] event, the one measured
/// bridge between the ring's decisecond counter and a date, so this write is
/// not housekeeping, it is what makes the timestamps meaningful. The ring may
/// decline it (for example mid-measurement) and record
/// [kOuraEvtTimeSyncSkipped] instead; [force] asks it not to, and adds a
/// flags byte (bit 0) so the frame is `[0x12, 0x0a, …9 bytes, 0x01]`. Use it
/// only when there is no origin at all.
List<int> ouraCmdSyncTime(int unixSeconds,
    {int tzHalfHours = 0, bool force = false}) {
  final b = Uint8List(force ? 10 : 9);
  final d = b.buffer.asByteData();
  // Two 32-bit halves, not `setUint64`: Dart's web (dart2js) ByteData throws
  // UnsupportedError on the 64-bit accessors — JS numbers have no native
  // 64-bit integer, and the SDK does not emulate one here. A Unix second
  // fits in the low word alone until the year 2106; the high word is written
  // for correctness at the wire's own field width, not because this app
  // expects it to ever be nonzero.
  d.setUint32(0, unixSeconds & 0xffffffff, Endian.little);
  d.setUint32(4, (unixSeconds >> 32) & 0xffffffff, Endian.little);
  b[8] = tzHalfHours & 0xff;
  if (force) b[9] = 0x01;
  return <int>[0x12, b.length, ...b];
}

/// Ask the ring to run its sleep analysis and move its newest events into the
/// readable history: `28 01 <force>`. The vendor app sends it, unforced, before
/// it reads the history (open_oura `docs/sync-orchestration.md`, which also has
/// a Ring 5 answering `29 01 00`). It changes no setting and deletes nothing.
///
/// Whether it makes a finished night's [kOuraEvtBedtimePeriod] arrive sooner,
/// and what it does while the wearer still sleeps, is not known here.
List<int> ouraCmdCheckSleepAnalysis({bool force = false}) =>
    <int>[0x28, 0x01, force ? 1 : 0];

/// The ring's answer to [ouraCmdCheckSleepAnalysis]: true when it accepted, null
/// when [f] is something else.
bool? ouraCheckSleepAnalysisResult(OuraFrame f) =>
    f.tag == 0x29 && f.payload.isNotEmpty ? f.payload[0] == 0 : null;

/// Request up to [maxEvents] history events at or after [startDs].
///
/// [startDs] is a cursor on the ring's own decisecond clock, not a record index
/// and not a byte offset. [flags] is a type filter passed through verbatim; -1
/// asks for every type.
List<int> ouraCmdGetEvents(int startDs, {int maxEvents = 255, int flags = -1}) {
  final b = Uint8List(9);
  final d = b.buffer.asByteData();
  d.setUint32(0, startDs, Endian.little);
  b[4] = maxEvents.clamp(1, 255);
  d.setInt32(5, flags, Endian.little);
  return <int>[0x10, 0x09, ...b];
}

/// The 15-byte challenge in an authentication-nonce reply, or null.
Uint8List? ouraAuthNonce(OuraFrame f) {
  if (f.tag != 0x2f || f.payload.length < 16 || f.payload[0] != 0x2c) {
    return null;
  }
  return Uint8List.sublistView(f.payload, 1, 16);
}

/// The result of an authentication attempt. Null when [f] is not an
/// authentication reply at all.
///
/// The codes, because the REMEDIES differ and a caller that collapses them to
/// "failed" tells the user the wrong thing:
///
///   * `0` — success.
///   * [kOuraAuthWrongKey] — the ring holds a key and it is not ours.
///     Re-pairing means another factory reset.
///   * [kOuraAuthFactoryReset] — the ring holds NO key. It is waiting to be
///     given one, which is [ouraCmdSetAuthKey], not a re-pair of the same key.
///   * [kOuraAuthNotOnboarded] — a key matched but this is not the device the
///     ring was onboarded to.
int? ouraAuthResult(OuraFrame f) {
  if (f.tag != 0x2f || f.payload.length < 2 || f.payload[0] != 0x2e) return null;
  return f.payload[1];
}

/// The ring holds a key and the one presented is not it.
const int kOuraAuthWrongKey = 0x01;

/// The ring holds no key at all — it is factory reset and waiting for one.
const int kOuraAuthFactoryReset = 0x02;

/// Authenticated, but not as the device this ring was onboarded to.
const int kOuraAuthNotOnboarded = 0x03;

/// True when [f] is the ring refusing a command because the session has not
/// authenticated. Distinguishing this from silence is what stops a drain loop
/// spinning against a ring that is simply waiting to be let in.
bool ouraIsAuthRequired(OuraFrame f) =>
    f.tag == 0x2f && f.payload.isNotEmpty && f.payload[0] == 0x2f;

/// True when [f] is the ring rejecting the command whose request tag is
/// [reqTag] as unsupported: exactly `[0x30, 0x01, reqTag]`.
bool ouraIsUnsupported(OuraFrame f, int reqTag) =>
    f.tag == 0x30 && f.payload.length == 1 && f.payload[0] == reqTag;

// ── capabilities ───────────────────────────────────────────────────────────
// What the firmware supports, as (capability id, version) pairs. Read-only:
// a version is not an on/off state (that is a feature's mode). Readable
// before app authentication. Layout confirmed by real Ring 3 replies in
// open_oura `docs/horizon-ring3-protocol-cheatsheet.md`; ids as in ringverse
// `oura/BLE.md` and open_oura `docs/ring-features.md`.

/// Bundling: the ring can pack several history events per notification.
const int kOuraCapBundling = 0x05;

/// Long events: the ring serves the extended history download
/// ([ouraCmdExtGetEvents]) when this capability's version is 1 or more.
const int kOuraCapLongEvents = 0x16;

/// Ask for one page of capabilities. Pages count from 0.
List<int> ouraCmdGetCapabilities(int page) =>
    <int>[0x2f, 0x02, 0x01, page & 0xff];

/// One page of a capability reply.
class OuraCapabilityPage {
  /// How many pages the ring has. Ask for the next page while this is
  /// greater than the page just read plus one.
  final int totalPages;

  /// `(capability id, version)` in reply order. Ids this file has no name
  /// for are kept: a newer ring lists more than anyone has named.
  final List<(int id, int version)> pairs;

  const OuraCapabilityPage(this.totalPages, this.pairs);
}

/// The capability page in [f]: `2f <len> 02 <totalPages> (id, version)*`.
/// Null when [f] is something else, or the pairs do not come out even.
OuraCapabilityPage? parseOuraCapabilityPage(OuraFrame f) {
  final p = f.payload;
  if (f.tag != 0x2f || p.length < 2 || p[0] != 0x02) return null;
  if ((p.length - 2).isOdd) return null;
  return OuraCapabilityPage(p[1], [
    for (var i = 2; i + 1 < p.length; i += 2) (p[i], p[i + 1]),
  ]);
}

// ── activity ───────────────────────────────────────────────────────────────

/// The steps and activity levels in [e], or null when [e] is no activity record
/// or not of its shape: `<steps> <level>{1,13}`, one level per minute, the last
/// ending as the record is written.
///
/// STEPS ARE THIS RECORD'S, NOT A RUNNING TOTAL. The vendor app 7.32 reads the
/// first byte as `step_count`, unscaled (`parse_api_activity_info_event`), and
/// adds a day's up; open_oura `ef5d6c3` and ringverse `1826a35` call it a state.
/// It stops at 255, and a record covers two minutes while walking, so running can
/// hold more steps than it says. Checked on an Oura Ring 5.
///
/// `met`: the level as a multiple of rest, as the vendor app scales the byte.
({int steps, List<double> met})? decodeActivityInfo(OuraEvent e) {
  if (e.tag != kOuraEvtActivityInfo || e.body.length < 2 || e.body.length > 14) {
    return null;
  }
  return (
    steps: e.body[0],
    met: [
      for (final b in e.body.skip(1))
        // Tenths up to 12.7, then fifths; whole tenths keep the decimals clean.
        (b < 0x80 ? b : 128 + (b - 0x80) * 2) / 10,
    ],
  );
}

// ── movement ───────────────────────────────────────────────────────────────

/// The movement levels in [e], oldest first, one per [kOuraMovementStepSec]: 0
/// still, 1 restless, 2 tossing and turning, 3 active. Null when [e] is no
/// movement timeline or not of its shape.
///
/// `<header> <four levels>{1,13}`. Header: bits 7-6 a type (0 on every record
/// seen), bits 5-4 the levels in the last byte MINUS ONE, bits 3-0 a running
/// number. Levels are 2 bits each, highest first. A full record holds 52, 26
/// minutes.
///
/// THE COUNT IS ONE MORE THAN THE VENDOR APP READS. Its parser (7.32,
/// `libringeventparser.so`) takes bits 5-4 as the count and so loses the last
/// level of every record. On an Oura Ring 5 only "plus one" leaves records 30 s
/// apart, no level behind the count, and moving levels where the ring logged
/// movement (0x47).
///
/// THE STAMP IS WHEN THE RECORD WAS CLOSED, the end of its last level. That is
/// exact for a full record. A sync, or taking the ring off, closes one early,
/// up to 30 s after its last whole step, so the levels of such a record can be
/// that much older than they look. The next record carries on from there. While
/// the ring is off the finger there is no record.
List<int>? decodeMovementTimeline(OuraEvent e) {
  final b = e.body;
  if (e.tag != kOuraEvtMovementTimeline || b.length < 2 || b.length > 14) {
    return null;
  }
  // Another type may mean another layout.
  if (b[0] >> 6 != 0) return null;
  final unused = 3 - ((b[0] >> 4) & 3);
  // A level behind the count: the count is not what we take it for.
  if (b.last & ((1 << (2 * unused)) - 1) != 0) return null;
  return [
    for (var i = 0; i < (b.length - 1) * 4 - unused; i++)
      (b[1 + (i >> 2)] >> (6 - 2 * (i & 3))) & 3,
  ];
}

/// One [kOuraEvtSleepMovement] event: what the ring saw in the 30 s that end at its
/// stamp.
///
/// The angle is the finger's against gravity, and the values are VERY PROBABLY its
/// change from one 5 s step to the next, as in van Hees 2015, not the angle itself:
/// lying still they stay close to zero. No source states it.
class OuraSleepMovement {
  /// Change of the angle, degrees: average (a trimmed mean), highest, and spread
  /// (the interquartile range).
  final double angleMeanDeg, angleMaxDeg, angleSpreadDeg;

  /// Movement, g: the mean amplitude deviation of the acceleration, as average
  /// (a trimmed mean), highest, and spread (the interquartile range).
  final double madMeanG, madMaxG, madSpreadG;

  const OuraSleepMovement({
    required this.angleMeanDeg,
    required this.angleMaxDeg,
    required this.angleSpreadDeg,
    required this.madMeanG,
    required this.madMaxG,
    required this.madSpreadG,
  });
}

/// The movement in [e], or null when [e] is no [kOuraEvtSleepMovement] event or not
/// of its shape.
///
/// Six u16, little-endian. Bytes 0-5 the angle: the high byte whole degrees, the low
/// byte 255ths of one. Bytes 6-11 the movement: the upper 4 bits whole g, the lower
/// 12 bits 4095ths. Which value is which comes from the vendor app's parser (7.32)
/// and open_health, checked on an Oura Ring 5. An average is never above its highest,
/// so a record that has one there is not ours to read.
///
/// ONLY WHILE THE RING MEASURES SLEEP. There is none by day, for the first minutes in
/// bed, or in some stretches of much movement: a missing event is not stillness. The
/// movement timeline ([decodeMovementTimeline]) runs on through those.
OuraSleepMovement? decodeSleepMovement(OuraEvent e) {
  final b = e.body;
  if (e.tag != kOuraEvtSleepMovement || b.length != 12) return null;
  double angle(int i) => b[i + 1] + b[i] / 255;
  double mad(int i) => (b[i + 1] >> 4) + ((b[i + 1] & 0x0f) << 8 | b[i]) / 4095;
  final m = OuraSleepMovement(
    angleMeanDeg: angle(0),
    angleMaxDeg: angle(2),
    angleSpreadDeg: angle(4),
    madMeanG: mad(6),
    madMaxG: mad(8),
    madSpreadG: mad(10),
  );
  return m.angleMeanDeg > m.angleMaxDeg || m.madMeanG > m.madMaxG ? null : m;
}

// ── ring info ──────────────────────────────────────────────────────────────
// Read-only questions about the ring itself. Requests and layouts as in the
// vendor app 7.32 (`GetFirmwareVersion`, `GetBatteryLevel`, `GetProductInfo`,
// `GetFeatureStatus`); open_oura `ef5d6c3` and ringverse `1826a35` agree.

/// Ask for the firmware version. Readable before app authentication.
List<int> ouraCmdGetFirmware() => const <int>[0x08, 0x03, 0x00, 0x00, 0x00];

/// The firmware version in [f], e.g. `2.1.3`, or null when [f] is something
/// else. `09 <len> <API> <firmware> <bootloader> <Bluetooth stack> <MAC>`,
/// three bytes per version. The MAC address behind them is not read.
String? ouraFirmwareVersion(OuraFrame f) =>
    f.tag == 0x09 && f.payload.length >= 6
        ? f.payload.sublist(3, 6).join('.')
        : null;

/// Ask for the battery level now. Needs app authentication.
List<int> ouraCmdGetBattery() => const <int>[0x0c, 0x00];

/// The battery level in [f], percent: `0d <len> <level> <charging progress>
/// <charging recommended> ...`. Null when [f] is something else or the level is
/// no percentage. What the two charging bytes hold was never seen, so they are
/// left alone.
int? ouraBatteryLevel(OuraFrame f) =>
    f.tag == 0x0d && f.payload.isNotEmpty && f.payload[0] <= 100
        ? f.payload[0]
        : null;

/// Ask for the hardware id (`COR_05`), as rings after the first one keep it.
List<int> ouraCmdGetHardwareId() => const <int>[0x18, 0x03, 0x18, 0x00, 0x10];

/// Ask for the product code, which holds the ring size.
List<int> ouraCmdGetProductCode() => const <int>[0x18, 0x03, 0x28, 0x00, 0x09];

/// The bytes in [f], a product info reply: `19 <len> <result> <bytes>`. Null
/// when [f] is something else or the ring refused (result not 0). The reply does
/// not say which question it answers, so ask one at a time.
Uint8List? ouraProductInfo(OuraFrame f) =>
    f.tag == 0x19 && f.payload.length > 1 && f.payload[0] == 0
        ? Uint8List.fromList(f.payload.sublist(1))
        : null;

/// The hardware id in [info] ([ouraProductInfo]): ASCII, zero-padded. Null when
/// it is not an id (`XXX_...`).
String? ouraHardwareId(List<int> info) {
  final end = info.indexOf(0);
  final id = String.fromCharCodes(end < 0 ? info : info.sublist(0, end));
  return RegExp(r'^[A-Z0-9]{2,4}_[A-Za-z0-9_]*$').hasMatch(id) ? id : null;
}

/// The ring's generation by its [hardwareId], or null for a prototype and any
/// other this file has no name for.
int? ouraGeneration(String hardwareId) =>
    switch (hardwareId.split('_').first) {
      'BLB' => 3,
      'KTH' || 'ORE' || 'JAD' => 4,
      'COR' => 5,
      _ => null,
    };

/// The ring size in [info], a product code. Null outside the sizes sold.
int? ouraRingSize(List<int> info) =>
    info.length >= 5 && info[4] >= 4 && info[4] <= 15 ? info[4] : null;

/// Features by capability id. Whether one runs is its mode
/// ([ouraCmdGetFeatureStatus]), not its version in the capability list.
const int kOuraFeatDaytimeHr = 0x02;
const int kOuraFeatExerciseHr = 0x03;
const int kOuraFeatSpo2 = 0x04;
const int kOuraFeatRestingHr = 0x08;
const int kOuraFeatRealSteps = 0x0b;
const int kOuraFeatPpgSampler = 0x0d;

/// Feature modes: off; on its own while worn; when asked; live while connected.
const int kOuraFeatureOff = 0;
const int kOuraFeatureAutomatic = 1;
const int kOuraFeatureRequested = 2;
const int kOuraFeatureLive = 3;

/// Ask whether [feature] runs: `2f 02 20 <id>`. Changes nothing (setting a mode
/// is `22`).
List<int> ouraCmdGetFeatureStatus(int feature) =>
    <int>[0x2f, 0x02, 0x20, feature & 0xff];

/// A feature's state: `2f <len> 21 <id> <mode> <status> <state> <last byte>`.
class OuraFeatureStatus {
  final int feature;

  /// One of the `kOuraFeature…` modes, or a number this file has no name for.
  final int mode;

  /// 0 off, 1 on, 2 searching, 3 no reliable signal, 4 cold fingers, 5 too much
  /// movement, 6 identifying the signal.
  final int status;

  /// 0 idle, 1 scanning, 2 measuring, 3 postprocessing.
  final int state;

  /// The vendor app reads a request result here, ringverse and open_oura a
  /// subscription mode.
  final int last;

  const OuraFeatureStatus(
      this.feature, this.mode, this.status, this.state, this.last);
}

/// The feature status in [f], or null when [f] is something else.
OuraFeatureStatus? parseOuraFeatureStatus(OuraFrame f) {
  final p = f.payload;
  if (f.tag != 0x2f || p.length < 6 || p[0] != 0x21) return null;
  return OuraFeatureStatus(p[1], p[2], p[3], p[4], p[5]);
}

// ── bundling ───────────────────────────────────────────────────────────────

/// Switch history bundling on or off: `2f 02 03 <0|1>`.
///
/// NOT VERIFIED here which framing a bundled history fetch uses, or whether
/// the setting survives a reconnect. A caller should read notifications with
/// [parseOuraNotification], which refuses rather than guesses.
List<int> ouraCmdSetBundling(bool on) => <int>[0x2f, 0x02, 0x03, on ? 1 : 0];

/// The ring's answer to [ouraCmdSetBundling]: `2f 02 04 <state>`. True when
/// bundling is now on, false when off, null when [f] is not this reply.
bool? ouraBundlingResult(OuraFrame f) {
  final p = f.payload;
  if (f.tag != 0x2f || p.length < 2 || p[0] != 0x04) return null;
  return p[1] == 1;
}

// ── unsolicited notifications ──────────────────────────────────────────────
// Frames with tag 0x1f arrive whenever the ring has something to say, in the
// middle of anything, once [ouraCmdSetNotifyFlags] has switched them on. The
// ids are the same bits as those flags, except [kOuraNotifyDeviceAlertComplete],
// which has no flag of its own.
//
// Layout by [len] (the frame's length byte):
//   1         id only
//   3 and 4   id, value a, value b, then (len 4) the high byte of the id
//   5 .. 18   as 4, then [extra] = the remaining bytes
// Two other lengths are not this frame. A short form `2f 02 4a <reason>`
// carries [kOuraNotifyDeviceAlertComplete] alone.
//
// UNVERIFIED ON HARDWARE except for the shape of two published packets,
// `1f 04 20 03 02 00` (ringverse `oura/BLE.md`, listed as unknown) and
// `1f 04 20 08 00 00` (open_oura `docs/horizon-ring3-protocol-cheatsheet.md`),
// which both read as a power-state change.

const int kOuraNotifyLowBattery = 0x01;
const int kOuraNotifyChargingCompleted = 0x02;
const int kOuraNotifyUserActive = 0x04;
const int kOuraNotifyBackgroundSync = 0x08;
const int kOuraNotifySittingAlert = 0x10;
const int kOuraNotifyPowerStateChanged = 0x20;
const int kOuraNotifyGesture = 0x80;
const int kOuraNotifySpecial = 0x100;

/// An alert the ring was asked to play has ended. An id, not a flag bit.
const int kOuraNotifyDeviceAlertComplete = 0x4a;

/// One unsolicited notification. What [a], [b] and [extra] mean depends on
/// [id]; the `decodeOura…` functions below read the known ones.
class OuraRingNotification {
  final int id;
  final int a;
  final int b;
  final Uint8List extra;
  const OuraRingNotification(this.id, this.a, this.b, this.extra);
}

/// The notification in [f], or null when [f] is not one.
OuraRingNotification? parseOuraRingNotification(OuraFrame f) {
  final p = f.payload;
  if (f.tag == 0x2f) {
    if (p.length == 2 && p[0] == kOuraNotifyDeviceAlertComplete) {
      return OuraRingNotification(kOuraNotifyDeviceAlertComplete, 0, 0,
          Uint8List.fromList([p[1]]));
    }
    return null;
  }
  if (f.tag != 0x1f) return null;
  final n = p.length;
  if (n == 1) return OuraRingNotification(p[0], 0, 0, Uint8List(0));
  if (n < 3 || n > 18) return null;
  final high = n > 3 ? p[3] : 0;
  return OuraRingNotification(p[0] | (high << 8), p[1], p[2],
      n > 4 ? Uint8List.fromList(p.sublist(4)) : Uint8List(0));
}

/// Low battery: `(level, state, timeToEmpty)`. State 0 legacy, 1 low,
/// 2 critical, 3 reserved, 4 hibernate; any other value is a reset. The
/// third byte is signed and halved; its unit is not pinned. Null when this
/// is not a low-battery notification or [extra] is under 3 bytes.
(int level, int state, double timeToEmpty)? decodeOuraLowBattery(
    OuraRingNotification n) {
  if (n.id != kOuraNotifyLowBattery || n.extra.length < 3) return null;
  final t = n.extra[2] >= 0x80 ? n.extra[2] - 0x100 : n.extra[2];
  return (n.extra[0], n.extra[1], t / 2);
}

/// Charging completed: the one byte the ring sends (named `source`), or 0
/// when it sends none.
int? decodeOuraChargingCompleted(OuraRingNotification n) {
  if (n.id != kOuraNotifyChargingCompleted) return null;
  return n.extra.isEmpty ? 0 : n.extra[0];
}

/// Power state changed: `(current, previous)`. What the numbers mean is not
/// pinned; they may be the state codes of event `0x45`.
(int current, int previous)? decodeOuraPowerState(OuraRingNotification n) {
  if (n.id != kOuraNotifyPowerStateChanged) return null;
  return (n.a, n.b);
}

/// Gesture: `(gesture, notificationState, feedback)`, from exactly four extra
/// bytes: u16 LE gesture (0 double tap, 1 triple tap, 2 triple pinch,
/// 3 double pinch), notification state (0 none, 1 feedback, 2 gesture
/// detected) and a feedback value (0 none .. 10 unknown).
(int gesture, int notificationState, int feedback)? decodeOuraGesture(
    OuraRingNotification n) {
  if (n.id != kOuraNotifyGesture || n.extra.length != 4) return null;
  return (n.extra[0] | (n.extra[1] << 8), n.extra[2], n.extra[3]);
}

/// Special notification: `(statusWord, cvmId)`, from `00`, a BIG-endian u16
/// and a byte. Null when the first byte is not 0 or fewer than four extra
/// bytes arrived.
(int statusWord, int cvmId)? decodeOuraSpecial(OuraRingNotification n) {
  if (n.id != kOuraNotifySpecial || n.extra.length < 4 || n.extra[0] != 0) {
    return null;
  }
  return ((n.extra[1] << 8) | n.extra[2], n.extra[3]);
}

/// Device alert complete: the reason, 0 when its duration elapsed, 1 when
/// the user stopped it. Null when no reason byte arrived.
int? decodeOuraAlertComplete(OuraRingNotification n) {
  if (n.id != kOuraNotifyDeviceAlertComplete || n.extra.isEmpty) return null;
  return n.extra[0];
}

// ── extended history download ──────────────────────────────────────────────
// The newer history fetch, used when the ring lists [kOuraCapLongEvents] at
// version 1 or more. Request `2f 0c 41 <bufferId> <start ms: u64 LE>
// <max events: u16 LE>`. The ring answers with data chunks `2f <len> 43
// <bytes>` and ends with a summary `2f <len> 42 …` ([parseOuraExtSummary]).
// `2f <len> 00` means the ring does not support it.
//
// The chunks form ONE byte stream of envelopes, `[u16 LE length][payload]`,
// and an envelope may span chunks ([OuraExtEnvelopeReader]). A zero-length
// envelope is a header alone. Each envelope payload is a run of records
// ([decodeOuraExtEnvelope]):
//
//   control u8 | tag u8 | ext_len u8 | time varint | body
//
// `ext_len` counts the varint and the body. The first record's time is
// absolute milliseconds on the ring's clock, every later one a delta from the
// record before. The body is the same bytes a legacy fetch returns, and
// `ms ~/ 100` is the legacy decisecond stamp.
//
// Confirmed on a Ring 5 by open_oura (`docs/sync-orchestration.md`: the same
// ten events as a legacy fetch from the same cursor; real chunk in
// `crates/oura-protocol/src/events.rs`). What `control` means is not known;
// it is not a CRC-8 of the record under any polynomial (checked against that
// chunk), so it is kept, not checked.

/// The normal history buffer. Buffer 1 is the raw-data sampler, which this
/// file does not use.
const int kOuraExtBufferHistory = 0;

/// Ask for up to [maxEvents] (1..65535) history events at or after [startMs]
/// on the ring's millisecond clock, from buffer [bufferId].
List<int> ouraCmdExtGetEvents(int startMs,
    {int maxEvents = 65535, int bufferId = kOuraExtBufferHistory}) {
  final b = Uint8List(11);
  final d = b.buffer.asByteData();
  b[0] = bufferId & 0xff;
  // Two 32-bit halves for the same dart2js reason as [ouraCmdSyncTime].
  d.setUint32(1, startMs & 0xffffffff, Endian.little);
  d.setUint32(5, (startMs ~/ 0x100000000) & 0xffffffff, Endian.little);
  d.setUint16(9, maxEvents.clamp(1, 65535), Endian.little);
  return <int>[0x2f, 0x0c, 0x41, ...b];
}

/// True when [f] is the ring answering an extended fetch as unsupported:
/// `2f <len> 00`.
bool ouraIsExtGetEventsUnsupported(OuraFrame f) =>
    f.tag == 0x2f && f.payload.isNotEmpty && f.payload[0] == 0x00;

/// The data of an extended fetch chunk (`2f <len> 43 <data>`), or null when
/// [f] is not one.
Uint8List? ouraExtChunkData(OuraFrame f) {
  if (f.tag != 0x2f || f.payload.isEmpty || f.payload[0] != 0x43) return null;
  return Uint8List.sublistView(f.payload, 1);
}

/// The summary that ends an extended fetch.
class OuraExtSummary {
  /// Events the ring sent in this batch.
  final int events;

  /// The ring's sleep-analysis progress, as in [OuraBatchSummary].
  final int sleepAnalysisProgress;

  /// Bytes of history the ring still holds; zero when nothing is left.
  final int bytesLeft;

  /// The buffer this batch came from. Should match the request.
  final int bufferId;

  /// The ring's result code. Only 0 has been seen; other values are not
  /// pinned.
  final int result;

  const OuraExtSummary(this.events, this.sleepAnalysisProgress,
      this.bytesLeft, this.bufferId, this.result);
}

/// The summary in [f]: `2f <len> 42 <events u16> <progress u8>
/// <bytesLeft u32> <bufferId u8> <result u8>`, at least 10 payload bytes.
/// Null when [f] is something else or too short.
OuraExtSummary? parseOuraExtSummary(OuraFrame f) {
  final p = f.payload;
  if (f.tag != 0x2f || p.length < 10 || p[0] != 0x42) return null;
  final d = p.buffer.asByteData(p.offsetInBytes);
  return OuraExtSummary(d.getUint16(1, Endian.little), p[3],
      d.getUint32(4, Endian.little), p[8], p[9]);
}

/// Turns the data of consecutive extended chunks back into envelopes.
///
/// One reader per fetch. Feed every chunk's data in order with [add]; each
/// call returns the envelope payloads it completed. [midEnvelope] is true
/// while a header or payload is only partly read: a fetch that ends then has
/// lost bytes.
class OuraExtEnvelopeReader {
  final List<int> _header = [];
  int _expected = -1;
  final List<int> _payload = [];

  bool get midEnvelope => _header.isNotEmpty || _expected >= 0;

  List<Uint8List> add(List<int> data) {
    final out = <Uint8List>[];
    var i = 0;
    while (i < data.length) {
      if (_expected < 0) {
        _header.add(data[i++]);
        if (_header.length < 2) continue;
        _expected = _header[0] | (_header[1] << 8);
        _header.clear();
        _payload.clear();
        if (_expected == 0) {
          _expected = -1;
        }
        continue;
      }
      final take = (_expected - _payload.length).clamp(0, data.length - i);
      _payload.addAll(data.sublist(i, i + take));
      i += take;
      if (_payload.length == _expected) {
        out.add(Uint8List.fromList(_payload));
        _payload.clear();
        _expected = -1;
      }
    }
    return out;
  }
}

/// One record of an extended envelope.
class OuraExtRecord {
  /// Not known what this byte means. Kept so nothing is lost.
  final int control;
  final int tag;

  /// Milliseconds on the ring's clock, absolute.
  final int timeMs;
  final Uint8List body;
  const OuraExtRecord(this.control, this.tag, this.timeMs, this.body);

  /// The same record as a legacy fetch delivers it: decisecond stamp
  /// `timeMs ~/ 100`, same body.
  OuraEvent toEvent() => OuraEvent(tag, timeMs ~/ 100, body);
}

/// The records of one envelope payload, or null when the payload does not
/// divide exactly into records: a tag below [kOuraFirstEventTag], a record
/// running past the end, a time that is not a whole varint of at most seven
/// bytes (so it stays exact as a JavaScript number), or bytes left over.
List<OuraExtRecord>? decodeOuraExtEnvelope(List<int> p) {
  final out = <OuraExtRecord>[];
  var i = 0;
  int? lastMs;
  while (i < p.length) {
    if (i + 3 > p.length) return null;
    final control = p[i];
    final tag = p[i + 1];
    final end = i + 3 + p[i + 2];
    if (tag < kOuraFirstEventTag || end > p.length) return null;
    var v = 0;
    var mul = 1;
    var j = i + 3;
    var done = false;
    while (j < end && j - (i + 3) < 7) {
      final b = p[j++];
      v += (b & 0x7f) * mul;
      mul *= 128;
      if (b & 0x80 == 0) {
        done = true;
        break;
      }
    }
    if (!done) return null;
    final ms = lastMs == null ? v : lastMs + v;
    lastMs = ms;
    out.add(OuraExtRecord(control, tag, ms, Uint8List.fromList(p.sublist(j, end))));
    i = end;
  }
  return out;
}
