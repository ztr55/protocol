// The Oura wire format, against real captured bytes.
//
// THE FIXTURE IS GROUND TRUTH, AND IT IS NARROW. Every `debug_data` body below
// is verbatim from a 10,208-record capture off a real ring, and the expectations
// are what an independent read of that capture supports — nothing here was
// copied from anyone's decoder. The battery numbers in particular are checked
// two ways: the ring reports its voltage in two unrelated sub-records at two
// different cadences, and where they land near each other in the capture they
// agree to within 3 mV. That agreement is the evidence; a single decoder
// agreeing with itself would not be.
//
// WHAT THIS CANNOT PROVE, said out loud because a fixture presented as a
// correctness credential is a liability (ADDING_A_DEVICE 6.2): it proves
// determinism, regression and physiological sanity. It does not prove
// correctness, because there is no independent oracle for this band — nobody
// on this project owns a ring. The decoders that are NOT here (steps, motion,
// raw PPG) are absent because their fields or windows are not pinned. The
// hypnogram and stream vectors below (HR/RMSSD pairs, SpO2, beat intervals,
// always-on HR) are synthetic: they pin bit order and refusal, not real-ring
// correctness.
//
// The NULL cases at the bottom are the load-bearing half: they are what proves
// the decoder REFUSES rather than always producing something.
//
// AES-128/ECB auth-response encryption is NOT exercised here — this package
// has no cipher implementation. See the session that drives this wire format
// for that half of the auth handshake.

import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:openstrap_protocol/openstrap_protocol.dart';

String _hexOf(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

List<int> _hex(String s) => [
      for (var i = 0; i + 1 < s.length; i += 2)
        int.parse(s.substring(i, i + 2), radix: 16),
    ];

/// One `debug_data` body, exactly as captured, with the ring clock it carried.
const List<(String label, int ds, String bodyHex)> _kDebugData = [
  // Firmware diagnostic labels. Subtype 0x04, then a NUL-free ASCII string.
  ('text Tsfs', 9408815, '04547366733b32'),
  ('text EHRts', 9409977, '0445485274733b3633'),
  ('text ble_tx', 9597025, '04626c655f74783a66756c6c'),
  // State-of-charge changed. Subtype 0x24: percent, then millivolts.
  ('battery 86%', 9391523, '2456c80f00'),
  ('battery 85%', 9427525, '2455c10f00'),
  ('battery 71%', 10093526, '24474a0f00'),
  // The fuel gauge's own periodic sample. Subtype 0x14, millivolts at a
  // different offset — this is the record the 0x24 voltage is checked against.
  ('gauge 4040mV', 9395848, '14cf50c80fb2ffffffd53e0000da'),
  ('gauge 3916mV', 10103853, '14fe424c0f7afcffffe033000065'),
  // Recognised as sub-records, deliberately not interpreted.
  ('afe stats', 9391258, '28000c030000000000000c030c03'),
  ('sleep stats', 9391251, '0927e61e00922500005434000005'),
  // The trap: binary, but every byte is printable-or-NUL.
  ('afe stats, all-printable', 9410164, '2800000000000000000000000000'),
  ('subtype 0x29, all-printable', 10098932, '2900000000000000'),
];

void main() {
  group('framing', () {
    test('a frame is tag, u8 length, then exactly that many payload bytes', () {
      final f = parseOuraFrame(_hex('110808009e0e00000300'));
      expect(f, isNotNull);
      expect(f!.tag, 0x11);
      expect(f.payload.length, 8);
    });

    test('parseOuraFrame reads only the first frame of a notification', () {
      // Eight declared, eleven delivered: the tail is the next bundled frame.
      final f = parseOuraFrame(_hex('110808009e0e00000300') + _hex('aabbcc'))!;
      expect(f.payload.length, 8);
      expect(parseBatchSummary(f)!.bytesLeft, 3742);
    });

    test('a bundled notification yields every frame, in order', () {
      final fs = parseOuraFrames(<int>[
        0x61, 0x05, 0xa3, 0x4d, 0x8f, 0x00, 0x24, //
        0x69, 0x06, 1, 0, 0, 0, 0x6c, 0x0d, //
        ..._hex('110808009e0e00000300'),
      ]);
      expect(fs.map((f) => f.tag), [0x61, 0x69, 0x11]);
      expect(parseOuraEvent(fs[1])!.tsDs, 1);
      expect(parseBatchSummary(fs[2])!.bytesLeft, 3742);
    });

    test('a truncated last frame is dropped, the ones before it kept', () {
      final fs = parseOuraFrames(
          _hex('110808009e0e00000300') + _hex('aabbcc'));
      expect(fs.map((f) => f.tag), [0x11]);
    });

    test('a standard event declaring more than 18 bytes drops the bundle', () {
      expect(
          parseOuraFrames(<int>[
            0x61, 0x05, 0xa3, 0x4d, 0x8f, 0x00, 0x24, //
            0x46, 19, ...List.filled(19, 0),
          ]),
          isEmpty);
    });

    group('parseOuraNotification: all frames, or null', () {
      final bundle = <int>[
        0x61, 0x05, 0xa3, 0x4d, 0x8f, 0x00, 0x24, //
        0x69, 0x06, 1, 0, 0, 0, 0x6c, 0x0d, //
        ..._hex('110808009e0e00000300'),
      ];

      test('a notification that tiles exactly yields every frame, in order',
          () {
        final fs = parseOuraNotification(bundle)!;
        expect(fs.map((f) => f.tag), [0x61, 0x69, 0x11]);
        expect(parseOuraEvent(fs[1])!.tsDs, 1);
        expect(parseBatchSummary(fs[2])!.bytesLeft, 3742);
      });

      test('a single frame is the one-element case', () {
        expect(parseOuraNotification(_hex('110808009e0e00000300'))!.single.tag,
            0x11);
      });

      test('a truncated tail is null, not the frames before it', () {
        expect(parseOuraNotification([...bundle, 0x46, 0x08, 1, 2]), isNull);
        expect(parseOuraNotification([...bundle, 0x46]), isNull);
      });

      test('bytes that are not a frame are null', () {
        expect(parseOuraNotification(_hex('110808009e0e00000300aabbcc')),
            isNull);
      });

      test('a zero tail is padding: no frame starts with tag 0x00', () {
        expect(
            parseOuraNotification([...bundle, 0, 0, 0])!.map((f) => f.tag),
            [0x61, 0x69, 0x11]);
        expect(parseOuraNotification([...bundle, 0, 1]), isNull);
      });

      test('a mis-framed standard event makes the whole notification null', () {
        expect(
            parseOuraNotification(<int>[
              0x61, 0x05, 0xa3, 0x4d, 0x8f, 0x00, 0x24, //
              0x46, 19, ...List.filled(19, 0),
            ]),
            isNull);
      });

      test('an empty or all-zero notification is null', () {
        expect(parseOuraNotification(const []), isNull);
        expect(parseOuraNotification(const [0, 0]), isNull);
      });

      test('an extended event is framed by its own length byte', () {
        final ext = <int>[0xfd, 0x00, 0x46, 0x08, 1, 2, 3, 4, 5, 6, 7, 8];
        final fs = parseOuraNotification([...ext, ...bundle])!;
        expect(fs.map((f) => f.tag), [0xfd, 0x61, 0x69, 0x11]);
        expect(parseOuraNotification(ext.sublist(0, 6)), isNull);
      });
    });

    test('a batch summary carries the count and the bytes still on the ring',
        () {
      // 8 events in this batch, 3742 bytes of history left to fetch. Zero is
      // the ONLY completion signal on this path — there is no acknowledgement
      // and nothing the host says makes the ring release anything.
      final s = parseBatchSummary(parseOuraFrame(_hex('110808009e0e00000300'))!)!;
      expect(s.received, 8);
      expect(s.bytesLeft, 3742);
    });

    test('an event splits into a decisecond envelope stamp and a body', () {
      // tag 0x61, length 5, ts = 9391523 ds, then a one-byte body.
      final f = parseOuraFrame(<int>[0x61, 0x05, 0xa3, 0x4d, 0x8f, 0x00, 0x24])!;
      final e = parseOuraEvent(f)!;
      expect(e.tag, 0x61);
      expect(e.tsDs, 9391523);
      expect(e.body, <int>[0x24]);
    });

    test('the envelope unit is deciseconds, proven by the capture cadence', () {
      // The hourly battery record and the ten-minute fuel-gauge record sit at
      // 36000 and 6000 ticks apart in the capture. Both only work at 10 ticks
      // to the second, which is what makes every other timestamp readable.
      expect(9427523 - 9391523, 36000);
      expect(9401848 - 9395848, 6000);
    });
  });

  group('debug_data — dispatch is on the subtype byte, never on printability',
      () {
    test('every captured text record decodes to its string', () {
      expect(decodeDebugData(_hex('04547366733b32'))!.text, 'Tsfs;2');
      expect(decodeDebugData(_hex('0445485274733b3633'))!.text, 'EHRts;63');
      expect(decodeDebugData(_hex('04626c655f74783a66756c6c'))!.text,
          'ble_tx:full');
    });

    test('a text record does NOT begin with a printable byte', () {
      // This is why a printability test over the whole body cannot find them:
      // subtype 0x04 is itself a control byte, so the test fails on byte 0 and
      // all 63 strings in the capture are lost.
      expect(_hex('04547366733b32')[0], lessThan(0x20));
    });

    test('an all-printable BINARY record is not mistaken for text', () {
      // 127 records in the capture are entirely printable-or-NUL and are not
      // strings — firmware counters padded with NULs, 113 of subtype 0x28 and
      // 14 of 0x29. A printability test fires on exactly these and hands back
      // '(' followed by thirteen NULs. Dispatching on the subtype cannot.
      final b = _hex('2800000000000000000000000000');
      expect(b.every((x) => x == 0 || (x >= 0x20 && x <= 0x7e)), isTrue,
          reason: 'the fixture must actually be all-printable to be the trap');
      final d = decodeDebugData(b)!;
      expect(d.subtype, 0x28);
      expect(d.text, isNull);
    });

    test('state of charge and voltage', () {
      final a = decodeDebugData(_hex('2456c80f00'))!;
      expect(a.batteryPct, 86);
      expect(a.batteryMv, 4040);
      final b = decodeDebugData(_hex('24474a0f00'))!;
      expect(b.batteryPct, 71);
      expect(b.batteryMv, 3914);
    });

    test('the fuel gauge reports the SAME voltage as the battery record', () {
      // THE CROSS-CHECK, and it is the only independent evidence in this file.
      // The two sub-records share no offset, no cadence and no length, and they
      // are read here at both ends of the capture: 4325 deciseconds apart at
      // the start, 10327 apart at the end. A wrong offset in either decoder
      // could not agree with the other twice, 19 hours and 126 mV apart.
      expect(decodeDebugData(_hex('2456c80f00'))!.batteryMv, 4040);
      expect(decodeDebugData(_hex('14cf50c80fb2ffffffd53e0000da'))!.batteryMv,
          4040);
      expect(decodeDebugData(_hex('24474a0f00'))!.batteryMv, 3914);
      expect(decodeDebugData(_hex('14fe424c0f7afcffffe033000065'))!.batteryMv,
          3916);
    });

    test('the whole fixture decodes without throwing, and claims nothing extra',
        () {
      for (final (label, _, hex) in _kDebugData) {
        final d = decodeDebugData(_hex(hex));
        expect(d, isNotNull, reason: label);
        expect(d!.subtype, _hex(hex)[0], reason: label);
        if (d.subtype != kOuraDebugText) {
          expect(d.text, isNull, reason: '$label must not claim to be text');
        }
        if (d.subtype != kOuraDebugBatteryLevel) {
          expect(d.batteryPct, isNull,
              reason: '$label must not claim a charge level');
        }
      }
    });
  });

  group('the decoder REFUSES rather than always producing something', () {
    test('an empty or truncated frame is null, never a short one', () {
      expect(parseOuraFrame(const <int>[]), isNull);
      expect(parseOuraFrame(const <int>[0x61]), isNull);
      // Declares 20 payload bytes, delivers 3. Handing back the 3 would make
      // every length check downstream read a fragment as a complete record.
      expect(parseOuraFrame(const <int>[0x61, 20, 1, 2, 3]), isNull);
    });

    test('only 0x41..0x8f with a 4..18-byte payload is a standard event', () {
      final ts = _hex('01000000');
      expect(parseOuraEvent(OuraFrame(0x8f, Uint8List.fromList(ts))), isNotNull);
      expect(parseOuraEvent(OuraFrame(0x90, Uint8List.fromList(ts))), isNull);
      expect(parseOuraEvent(OuraFrame(0xfd, Uint8List.fromList(ts))), isNull);
      expect(parseOuraEvent(OuraFrame(0xfe, Uint8List.fromList(ts))), isNull);
      expect(
          parseOuraEvent(
              OuraFrame(0x61, Uint8List.fromList([...ts, ...List.filled(15, 0)]))),
          isNull);
    });

    test('a command response is not an event, and a short envelope is not one',
        () {
      expect(parseOuraEvent(parseOuraFrame(_hex('0d03') + _hex('560100'))!),
          isNull);
      // Event tag, but three bytes where four are needed for the stamp.
      expect(parseOuraEvent(parseOuraFrame(const <int>[0x61, 3, 1, 2, 3])!),
          isNull);
    });

    test('an empty debug_data body is null', () {
      expect(decodeDebugData(const <int>[]), isNull);
    });

    test('a battery record too short to carry its voltage is null', () {
      // Percent present, voltage cut off. The tempting failure is to return the
      // percent alone; the byte that would be read as the low half of the
      // voltage is simply not there, so nothing in the record is trustworthy.
      expect(decodeDebugData(_hex('2456')), isNull);
      expect(decodeDebugData(_hex('2456c8')), isNull);
    });

    test('a battery record with an impossible voltage is null', () {
      // 0x1027 LE = 10000 mV. No lithium cell reads that, so the offsets are
      // wrong and the percent beside them cannot be trusted either. The bound
      // is chemistry, not encoding — a wrong-width decoder fails it too.
      expect(decodeDebugData(_hex('2456102700')), isNull);
      // 145 %, which is not a state of charge.
      expect(decodeDebugData(_hex('2491c80f00')), isNull);
    });

    test('a text record containing a control byte is null', () {
      // 0x07 is a bell. A mis-framed record read as text is how control bytes
      // reach a log the user can export.
      expect(decodeDebugData(_hex('0454070a')), isNull);
      expect(decodeDebugData(_hex('04')), isNull);
    });

    test('a temperature outside the sensor part range refuses the WHOLE array',
        () {
      // 0x0d1c = 3356 -> 33.56 C, then 0x7530 = 30000 -> 300 C. Half a correct
      // array is more dangerous than none: it would publish one real probe and
      // silently hide that the offsets had moved.
      final good = parseOuraEvent(
          parseOuraFrame(_hex('6906') + _hex('01000000') + _hex('1c0d'))!)!;
      expect(decodeTemperatures(good), <double>[33.56]);
      final bad = parseOuraEvent(parseOuraFrame(
          _hex('4608') + _hex('01000000') + _hex('1c0d3075'))!)!;
      expect(decodeTemperatures(bad), isNull);
    });

    test('temperature lengths are bounded per tag', () {
      List<double>? t(int tag, int n) =>
          decodeTemperatures(OuraEvent(tag, 0, Uint8List.fromList([
            for (var i = 0; i < n; i += 2) ...[0x1c, 0x0d]
          ])));
      expect(t(kOuraEvtTemp, 2), isNull);
      expect(t(kOuraEvtTemp, 16), isNull);
      expect(t(kOuraEvtTempPeriod, 4), isNull);
      expect(t(kOuraEvtTemp, 4), [33.56, 33.56]);
      expect(t(kOuraEvtTemp, 14), hasLength(7));
      expect(t(kOuraEvtTempPeriod, 2), [33.56]);
    });

    test('an odd-length temperature body is null', () {
      final e = parseOuraEvent(
          parseOuraFrame(_hex('4607') + _hex('01000000') + _hex('1c0d30'))!)!;
      expect(decodeTemperatures(e), isNull);
    });

    test('a clock reading that is not a date is refused', () {
      final ok = parseOuraEvent(
          parseOuraFrame(_hex('4208') + _hex('01000000') + _hex('4fd2376a'))!)!;
      expect(decodeTimeSync(ok), 1782043215);
      // A ring whose RTC was never set. Accepting it would anchor an entire
      // sync's worth of records in 1970.
      final unset = parseOuraEvent(
          parseOuraFrame(_hex('4208') + _hex('01000000') + _hex('00000000'))!)!;
      expect(decodeTimeSync(unset), isNull);
    });
    test('a skipped time sync decodes its second, timezone and reason', () {
      // 1782043215 LE, tz -11 half-hours (0xf5), reason 1 (PPG running).
      final ok = parseOuraEvent(parseOuraFrame(
              _hex('850e') + _hex('01000000') + _hex('4fd2376a00000000f501'))!)!;
      final s = decodeTimeSyncSkipped(ok)!;
      expect(s.unix, 1782043215);
      expect(s.tzHalfHours, -11);
      expect(s.reason, kOuraSkipReasonPpgMeasuring);
      // It is not an anchor: decodeTimeSync ignores the tag.
      expect(decodeTimeSync(ok), isNull);
      // A 9-byte body, one short of the reason byte, is refused.
      final short = parseOuraEvent(parseOuraFrame(
              _hex('850d') + _hex('01000000') + _hex('4fd2376a00000000f5'))!)!;
      expect(decodeTimeSyncSkipped(short), isNull);
      // An unset second is refused.
      final unset = parseOuraEvent(parseOuraFrame(
              _hex('850e') + _hex('01000000') + _hex('0100000000000000f501'))!)!;
      expect(decodeTimeSyncSkipped(unset), isNull);
    });

    test('a ring start resets the clock only when reset bit 1 is set', () {
      OuraEvent start(int flags) =>
          OuraEvent(kOuraEvtRingStart, 0, Uint8List.fromList([4, 0, 0, 0, flags]));
      expect(ouraRingStartResetsClock(start(0x02)), isTrue);
      expect(ouraRingStartResetsClock(start(0x32)), isTrue);
      expect(ouraRingStartResetsClock(start(0x01)), isFalse);
      expect(
          ouraRingStartResetsClock(
              OuraEvent(kOuraEvtRingStart, 0, Uint8List.fromList([4, 0, 0, 0]))),
          isFalse);
    });

    test('an extended event checks its CRC-8 and reads a u64 time', () {
      // CRC-8, poly 0x31, init 0xff, by the nibble table: an implementation
      // independent of the bitwise one under test.
      const tbl = [
        0x00, 0x31, 0x62, 0x53, 0xc4, 0xf5, 0xa6, 0x97, //
        0xb9, 0x88, 0xdb, 0xea, 0x7d, 0x4c, 0x1f, 0x2e,
      ];
      int crc8(List<int> b) {
        var c = 0xff;
        for (final x in b) {
          c ^= x;
          c = ((c << 4) & 0xff) ^ tbl[c >> 4];
          c = ((c << 4) & 0xff) ^ tbl[c >> 4];
        }
        return c;
      }
      // "123456789" is the standard check string; this CRC gives 0xf7.
      expect(crc8('123456789'.codeUnits), 0xf7);
      final rest = <int>[0x5a, 10, 1, 0, 0, 0, 2, 0, 0, 0, 0xaa, 0xbb];
      final bytes = <int>[0xfd, crc8(rest), ...rest];
      final fs = parseOuraFrames(bytes);
      expect(fs, hasLength(1));
      expect(parseOuraEvent(fs.single), isNull,
          reason: 'never read as a standard decisecond event');
      final x = parseOuraExtendedEvent(fs.single)!;
      expect(x.tag, 0x5a);
      expect(x.time, 0x200000001);
      expect(x.body, [0xaa, 0xbb]);
      bytes[1] ^= 1;
      expect(parseOuraExtendedEvent(parseOuraFrames(bytes).single), isNull);
    });

    test('parseOuraFrame frames an extended event by its own length byte', () {
      // Byte 1 is a CRC. 0x5f read as a length would exceed the buffer and
      // the notification would be dropped before reaching the archive.
      final bytes = <int>[0xfd, 0x5f, 0x50, 8, 1, 2, 3, 4, 0, 0, 0, 0];
      final f = parseOuraFrame(bytes)!;
      expect(f.tag, kOuraEvtExtended);
      expect(f.payload, bytes.sublist(1));
      expect(f.payload, parseOuraFrames(bytes).single.payload);
      // Trailing bytes are the next bundled frame, not this one's payload.
      expect(parseOuraFrame([...bytes, 0x61, 0x00])!.payload, bytes.sublist(1));
      // A small CRC no longer decides the slice length either.
      final small = <int>[0xfd, 0x02, 0x50, 8, 1, 2, 3, 4, 0, 0, 0, 0];
      expect(parseOuraFrame(small)!.payload, small.sublist(1));
      // Truncated header or body is null, never a short payload.
      expect(parseOuraFrame(const <int>[0xfd, 0x00, 0x50]), isNull);
      expect(parseOuraFrame(bytes.sublist(0, 11)), isNull);
    });

    test('the ring rejecting a command as unsupported is told apart', () {
      expect(ouraIsUnsupported(parseOuraFrame(_hex('300110'))!, 0x10), isTrue);
      expect(ouraIsUnsupported(parseOuraFrame(_hex('300110'))!, 0x2f), isFalse);
      expect(ouraIsUnsupported(parseOuraFrame(_hex('30021000'))!, 0x10), isFalse);
    });

    test('a short batch summary still ends the batch, with unknowns as -1', () {
      final one = parseBatchSummary(parseOuraFrame(_hex('110103'))!)!;
      expect(one.received, 3);
      expect(one.sleepAnalysisProgress, -1);
      expect(one.bytesLeft, -1);
      final two = parseBatchSummary(parseOuraFrame(_hex('11020307'))!)!;
      expect(two.sleepAnalysisProgress, 7);
      expect(two.bytesLeft, -1);
      expect(parseBatchSummary(parseOuraFrame(_hex('1100'))!), isNull);
    });

    test('a fuel-gauge body too short for its layout is null', () {
      expect(decodeDebugData(_hex('14cf50c80fb2ffffffd53e0000')), isNull);
    });
  });

  group('outbound frames', () {
    test('the history request carries a decisecond cursor, a cap and a filter',
        () {
      expect(ouraCmdGetEvents(0, maxEvents: 8),
          _hex('10') + _hex('09') + _hex('0000000008ffffffff'));
      // A resumed drain asks from the bookmark, not from the beginning.
      expect(ouraCmdGetEvents(9391523).sublist(2, 6), _hex('a34d8f00'));
    });

    test('the authenticate frame declares its own length', () {
      final f = ouraCmdAuthenticate(List<int>.filled(16, 0xab));
      expect(f[0], 0x2f);
      expect(f[1], 17, reason: 'one ext-tag byte plus one AES block');
      expect(f.length, 19);
    });

    test('the clock is set in Unix seconds', () {
      expect(ouraCmdSyncTime(1782043215).sublist(2, 10),
          _hex('4fd2376a00000000'));
    });

    test('the notify mask uses the two-byte form only above 0xff', () {
      expect(ouraCmdSetNotifyFlags(0xbf), _hex('1c01bf'));
      expect(ouraCmdSetNotifyFlags(0x1bf), _hex('1c02bf01'));
    });

    test('a forced clock set adds a flags byte with bit 0 set', () {
      expect(ouraCmdSyncTime(1782043215, tzHalfHours: -11, force: true),
          _hex('120a') + _hex('4fd2376a00000000') + _hex('f501'));
      expect(ouraCmdSyncTime(1782043215, tzHalfHours: 11),
          _hex('1209') + _hex('4fd2376a00000000') + _hex('0b'));
    });

    test('a value past the low 32 bits still encodes correctly', () {
      // 0x1_00000001 = 4294967297. Low word 0x00000001, high word 0x00000001
      // — proves the two-setUint32 split actually carries the high half,
      // not just that the common (high-word-zero) case happens to work.
      expect(ouraCmdSyncTime(0x100000001).sublist(2, 10),
          _hex('0100000001000000'));
    });
  });

  group('sleep phases', () {
    OuraEvent hypnogram(int tag, String bodyHex) {
      final body = _hex(bodyHex);
      return parseOuraEvent(parseOuraFrame(
          [tag, body.length + 4, ..._hex('a34d8f00'), ...body])!)!;
    }

    test('two-bit codes unpack MSB-first, four to a byte', () {
      // 0b00_01_10_11: LSB-first would hand back the reverse.
      final out = decodeSleepPhases(hypnogram(0x4e, '001b'))!;
      expect(out.header, 0x00);
      expect(out.phases, [
        OuraSleepPhase.deep,
        OuraSleepPhase.light,
        OuraSleepPhase.rem,
        OuraSleepPhase.awake,
      ]);
    });

    test('both carrier tags decode the same codes', () {
      for (final tag in <int>[0x4e, 0x5a]) {
        final out = decodeSleepPhases(hypnogram(tag, '01e4'))!;
        expect(out.phases, [
          OuraSleepPhase.awake,
          OuraSleepPhase.rem,
          OuraSleepPhase.light,
          OuraSleepPhase.deep,
        ]);
      }
    });

    test('the header is passed through, every following byte is codes', () {
      final out = decodeSleepPhases(hypnogram(0x5a, '0301020300'))!;
      expect(out.header, 0x03);
      expect(out.phases.length, 16);
      expect(out.phases[3], OuraSleepPhase.light);
      expect(out.phases[7], OuraSleepPhase.rem);
      expect(out.phases[11], OuraSleepPhase.awake);
    });

    test('a header-only body is null', () {
      expect(decodeSleepPhases(hypnogram(0x5a, '00')), isNull);
    });

    test('0x4b is not a hypnogram carrier', () {
      expect(decodeSleepPhases(hypnogram(0x4b, '001b')), isNull);
    });

    test('a non-hypnogram tag is null', () {
      expect(decodeSleepPhases(hypnogram(0x61, '001b')), isNull);
    });
  });

  group('streams: bit order and refusal (synthetic vectors)', () {
    OuraEvent ev(int tag, List<int> body) =>
        OuraEvent(tag, 1000, Uint8List.fromList(body));

    /// The 14-byte beat body for six intervals, the layout the decoder reads.
    List<int> ibiBody(List<int> ibis) => [
          for (final i in ibis) i >> 3,
          for (final i in ibis) 0x80 | (i & 1),
          ((ibis[0] >> 1) & 3) << 6 |
              ((ibis[1] >> 1) & 3) << 4 |
              ((ibis[2] >> 1) & 3) << 2 |
              ((ibis[3] >> 1) & 3),
          ((ibis[4] >> 1) & 3) << 6 | ((ibis[5] >> 1) & 3) << 4 | 0x07,
        ];

    test('HR/RMSSD: one pair per 5-minute window, in body order', () {
      expect(decodeHrvPairs(ev(kOuraEvtHrv, [60, 40, 62, 45, 58, 50])),
          [(60, 40), (62, 45), (58, 50)]);
      expect(decodeHrvPairs(ev(kOuraEvtHrv, [60, 40, 62])), isNull);
      expect(decodeHrvPairs(ev(kOuraEvtSpo2, [60, 40])), isNull);
    });

    test('SpO2: a header byte, then one reading a second; 0xff continues', () {
      expect(decodeSpo2(ev(kOuraEvtSpo2, [0x01, 97, 96, 98, 0xff])),
          [97, 96, 98]);
      expect(decodeSpo2(ev(kOuraEvtSpo2, [0x01, 97, 0])), [97, 0]);
      expect(decodeSpo2(ev(kOuraEvtSpo2, [0x01, 97, 101])), isNull,
          reason: 'over 100 % is a wrong layout, not a reading');
      expect(decodeSpo2(ev(kOuraEvtSpo2, [0x01, 0xff])), isNull);
      expect(decodeSpo2(ev(kOuraEvtSpo2, [0x01])), isNull);
    });

    test('beat intervals: 11 bits, high byte, packed middle bits, low bit', () {
      // 1003 ms = 0b111_1101_0_1_1: high 8 = 0x7d, middle 2 = 01, low 1 = 1.
      // The amplitude bits (7..1 of bytes 6..11) are set and must not leak.
      expect(
          decodeIbiAmplitude(ev(kOuraEvtIbiAmplitude,
              _hex('7d7d7d7d7d7d' '818181818181' '55' '57'))),
          List.filled(6, 1003));
      const ibis = [800, 1001, 1234, 650, 1999, 300];
      expect(decodeIbiAmplitude(ev(kOuraEvtIbiAmplitude, ibiBody(ibis))),
          ibis);
      expect(
          decodeIbiAmplitude(
              ev(kOuraEvtIbiAmplitude, ibiBody(ibis).sublist(0, 13))),
          isNull,
          reason: 'the body is a fixed 14 bytes');
    });

    test('clean-beat intervals with a quality code, two bytes a beat', () {
      // 1257 ms at quality 1: 0x9d << 3 | 1, quality bits 4..3 = 01.
      expect(decodeGreenIbiQuality(ev(kOuraEvtGreenIbiQuality, _hex('9d09'))),
          [(1257, kOuraIbiQualityGood)]);
      expect(
          decodeGreenIbiQuality(
              ev(kOuraEvtGreenIbiQuality, _hex('9d09' '7d10'))),
          [(1257, 1), (1000, 2)]);
      expect(decodeGreenIbiQuality(ev(kOuraEvtGreenIbiQuality, [0x9d])),
          isNull);
    });

    test('always-on HR: exactly its declared count of readings', () {
      expect(decodeAohr(ev(kOuraEvtAohr, [1, 0, 2, 55, 1, 56, 1])),
          [(55, 1), (56, 1)]);
      expect(decodeAohr(ev(kOuraEvtAohr, [1, 0, 3, 55, 1, 56, 1])), isNull);
      expect(decodeAohr(ev(kOuraEvtAohr, [1, 0])), isNull);
    });

    test('a stretch in bed: two ring times, before the event', () {
      // Made-up times: seven and a half hours in bed, written later.
      const start = 1000000, end = 1270000, written = 1300000;
      List<int> u32(int v) =>
          [v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >> 24) & 0xff];
      OuraEvent bed(int from, int to, {int at = written}) => OuraEvent(
          kOuraEvtBedtimePeriod, at, Uint8List.fromList([...u32(from), ...u32(to)]));
      expect(decodeBedtimePeriod(bed(start, end)), (start, end));
      expect(decodeBedtimePeriod(bed(start, written)), (start, written));
      expect(decodeBedtimePeriod(bed(end, start)), isNull,
          reason: 'a start from before a restart is above its end');
      expect(decodeBedtimePeriod(bed(start, start)), isNull);
      expect(decodeBedtimePeriod(bed(start, written + 1)), isNull,
          reason: 'it cannot end after it was written');
      expect(
          decodeBedtimePeriod(OuraEvent(kOuraEvtBedtimePeriod, written,
              Uint8List.fromList([...u32(start), ...u32(end), 0]))),
          isNull);
      expect(
          decodeBedtimePeriod(OuraEvent(kOuraEvtHrv, written,
              Uint8List.fromList([...u32(start), ...u32(end)]))),
          isNull);
    });
  });

  test('the sleep analysis request and its answer', () {
    expect(ouraCmdCheckSleepAnalysis(), _hex('280100'));
    expect(ouraCmdCheckSleepAnalysis(force: true), _hex('280101'));
    expect(ouraCheckSleepAnalysisResult(parseOuraFrame(_hex('290100'))!), isTrue);
    expect(ouraCheckSleepAnalysisResult(parseOuraFrame(_hex('290102'))!), isFalse);
    expect(ouraCheckSleepAnalysisResult(parseOuraFrame(_hex('2f022e00'))!), isNull);
  });

  group('authentication (non-cryptographic half)', () {
    test('the challenge is 15 bytes out of a 16-byte reply body', () {
      final f = parseOuraFrame(
          _hex('2f10') + _hex('2c0e2d6a0a08c99b4365f458e6e97382'))!;
      expect(ouraAuthNonce(f), _hex('0e2d6a0a08c99b4365f458e6e97382'));
    });

    test('success and refusal are told apart, and silence is neither', () {
      expect(ouraAuthResult(parseOuraFrame(_hex('2f022e00'))!), 0);
      expect(ouraAuthResult(parseOuraFrame(_hex('2f022e01'))!), 1);
      // The ring refusing a command because the session never authenticated.
      // Distinguishing this from a timeout is what stops a drain loop spinning
      // against a ring that is simply waiting to be let in.
      final gate = parseOuraFrame(_hex('2f022f01'))!;
      expect(ouraIsAuthRequired(gate), isTrue);
      expect(ouraAuthResult(gate), isNull);
      expect(ouraAuthNonce(gate), isNull);
    });
  });

  group('capabilities', () {
    test('the request asks for one page', () {
      expect(ouraCmdGetCapabilities(0), _hex('2f020100'));
      expect(ouraCmdGetCapabilities(1), _hex('2f020101'));
    });

    test('two real Ring 3 pages decode to their (id, version) pairs', () {
      // Replies captured on a Ring 3 (open_oura,
      // docs/horizon-ring3-protocol-cheatsheet.md).
      final p0 = parseOuraCapabilityPage(
          parseOuraFrame(_hex('2f12020200050102020403030401050107000800'))!)!;
      expect(p0.totalPages, 2);
      expect(p0.pairs, [
        (0, 5), (1, 2), (2, 4), (3, 3), (4, 1), (5, 1), (7, 0), (8, 0),
      ]);
      final p1 = parseOuraCapabilityPage(
          parseOuraFrame(_hex('2f0c020209000a060b000c000d01'))!)!;
      expect(p1.totalPages, 2);
      expect(p1.pairs, [(9, 0), (10, 6), (11, 0), (12, 0), (13, 1)]);
      expect(p0.pairs.any((c) => c.$1 == kOuraCapBundling), isTrue);
      expect(p1.pairs.any((c) => c.$1 == kOuraCapLongEvents), isFalse);
    });

    test('odd pairs, other sub-replies and other tags are null', () {
      expect(parseOuraCapabilityPage(parseOuraFrame(_hex('2f0502020005'
          '01'))!), isNull);
      expect(parseOuraCapabilityPage(parseOuraFrame(_hex('2f022f01'))!),
          isNull);
      expect(parseOuraCapabilityPage(parseOuraFrame(_hex('2f01'
          '02'))!), isNull);
      expect(parseOuraCapabilityPage(parseOuraFrame(_hex('1102020000'))!),
          isNull);
    });
  });

  group('activity', () {
    OuraEvent ev(int tag, String body) =>
        parseOuraEvent(OuraFrame(tag, Uint8List.fromList(
            [0, 0, 0, 0, ..._hex(body)])))!;

    test('steps, and a level per minute', () {
      // Made up: 100 steps over two minutes.
      final a = decodeActivityInfo(ev(kOuraEvtActivityInfo, '64322d'))!;
      expect(a.steps, 100);
      expect(a.met, [5.0, 4.5]);
    });

    test('levels above 12.7 go in fifths', () {
      expect(decodeActivityInfo(ev(kOuraEvtActivityInfo, '007f8081ff'))!.met,
          [12.7, 12.8, 13.0, 38.2]);
    });

    test('other records and other shapes are null', () {
      expect(decodeActivityInfo(ev(0x47, '64322d')), isNull);
      expect(decodeActivityInfo(ev(kOuraEvtActivityInfo, '64')), isNull);
      expect(decodeActivityInfo(OuraEvent(kOuraEvtActivityInfo, 0, Uint8List(15))),
          isNull);
    });
  });

  group('movement timeline', () {
    OuraEvent ev(int tag, String hex) =>
        OuraEvent(tag, 0, Uint8List.fromList(_hex(hex)));

    String? levels(String hex) =>
        decodeMovementTimeline(ev(kOuraEvtMovementTimeline, hex))?.join();

    // The records here are made up.
    test('a full record: 52 levels, the last byte whole', () {
      expect(levels('350040200c55aaff1be401603009'),
          '0000100002000030111122223333012332100001120003000021');
    });

    test('records closed early: bits 5-4 plus one in the last byte', () {
      expect(levels('0380'), '2');
      expect(levels('181b40e40690'), '012310003210001221');
      expect(levels('276ce4'), '1230321');
    });

    test('what is not fully understood is null', () {
      expect(levels('35'), isNull, reason: 'no levels');
      expect(levels('350040200c55aaff1be40160300900'), isNull, reason: 'too long');
      expect(levels('751b'), isNull, reason: 'another type');
      expect(levels('0381'), isNull, reason: 'a level behind the count');
      expect(decodeMovementTimeline(ev(0x47, '0380')), isNull);
    });
  });

  group('movement during sleep', () {
    OuraEvent ev(int tag, String hex) =>
        OuraEvent(tag, 0, Uint8List.fromList(_hex(hex)));

    List<String>? values(String hex) {
      final m = decodeSleepMovement(ev(kOuraEvtSleepMovement, hex));
      return m == null
          ? null
          : [
              for (final v in [
                m.angleMeanDeg, m.angleMaxDeg, m.angleSpreadDeg, //
                m.madMeanG, m.madMaxG, m.madSpreadG,
              ])
                v.toStringAsFixed(4),
            ];
    }

    test('made-up records: lying still, turning, turning over', () {
      expect(values('1400280019000c0014000500'),
          ['0.0784', '0.1569', '0.0980', '0.0029', '0.0049', '0.0012']);
      expect(values('800c4028331e64002c010a00'),
          ['12.5020', '40.2510', '30.2000', '0.0244', '0.0733', '0.0024']);
      expect(values('00189978660ac80058029600'),
          ['24.0000', '120.6000', '10.4000', '0.0488', '0.1465', '0.0366']);
    });

    test('the upper four bits of a movement value are whole g', () {
      expect(values('000000000000000100120000')!.sublist(3),
          ['0.0625', '1.1250', '0.0000']);
    });

    test('what is not fully understood is null', () {
      expect(values('1400280019000c00140005'), isNull, reason: 'too short');
      expect(values('1400280019000c001400050000'), isNull, reason: 'too long');
      expect(values('2900280019000c0014000500'), isNull,
          reason: 'an average angle above the highest');
      expect(values('140028001900150014000500'), isNull,
          reason: 'an average movement above the highest');
      expect(decodeSleepMovement(ev(0x47, '1400280019000c0014000500')), isNull);
    });
  });

  group('ring info', () {
    OuraFrame f(String hex) => parseOuraFrame(_hex(hex))!;

    test('requests', () {
      expect(ouraCmdGetFirmware(), _hex('0803000000'));
      expect(ouraCmdGetBattery(), _hex('0c00'));
      expect(ouraCmdGetHardwareId(), _hex('1803180010'));
      expect(ouraCmdGetProductCode(), _hex('1803280009'));
      expect(ouraCmdGetFeatureStatus(kOuraFeatSpo2), _hex('2f022004'));
    });

    test('the firmware of a real Ring 5, behind its API version', () {
      // open_oura docs/ring-5-observations.md; the MAC address is a dummy.
      expect(
          ouraFirmwareVersion(
              f('0912020100020103010001090329665544332211')),
          '2.1.3');
      expect(ouraFirmwareVersion(f('0903020100')), isNull);
      expect(ouraFirmwareVersion(f('0d06640000ffffff')), isNull);
    });

    test('battery', () {
      expect(ouraBatteryLevel(f('0d06640000ffffff')), 100); // ringverse
      expect(ouraBatteryLevel(f('0d0639000000360f')), 57); // open_oura
      expect(ouraBatteryLevel(f('0d03ff0000')), isNull);
      expect(ouraBatteryLevel(f('2f022f01')), isNull, reason: 'not logged in');
    });

    test('hardware id and size', () {
      final id = ouraProductInfo(f('191100434f525f3035${'00' * 10}'))!;
      expect(ouraHardwareId(id), 'COR_05');
      expect(ouraGeneration('COR_05'), 5);
      expect(ouraGeneration('ORE_01'), 4);
      expect(ouraGeneration('BLB_03'), 3);
      expect(ouraGeneration('AMR_01'), isNull);
      expect(ouraRingSize(ouraProductInfo(f('190a00010000000a00000004'))!), 10);
      expect(ouraRingSize([1, 0, 0, 0, 99, 0, 0, 0, 4]), isNull);
      expect(ouraHardwareId(List.filled(16, 0)), isNull);
      expect(ouraProductInfo(f('190101')), isNull, reason: 'refused');
    });

    test('feature status', () {
      final s = parseOuraFeatureStatus(f('2f06210401010200'))!;
      expect((s.feature, s.mode, s.status, s.state, s.last),
          (kOuraFeatSpo2, kOuraFeatureAutomatic, 1, 2, 0));
      expect(parseOuraFeatureStatus(f('2f0421040000')), isNull);
      expect(parseOuraFeatureStatus(f('2f022f01')), isNull);
    });
  });

  group('bundling', () {
    test('on and off, and the ring answers with the new state', () {
      // Both exchanges captured on a Ring 3 (open_oura cheatsheet).
      expect(ouraCmdSetBundling(true), _hex('2f020301'));
      expect(ouraCmdSetBundling(false), _hex('2f020300'));
      expect(ouraBundlingResult(parseOuraFrame(_hex('2f020401'))!), isTrue);
      expect(ouraBundlingResult(parseOuraFrame(_hex('2f020400'))!), isFalse);
      expect(ouraBundlingResult(parseOuraFrame(_hex('2f022e00'))!), isNull);
    });
  });

  group('unsolicited notifications (0x1f)', () {
    OuraRingNotification? n(String hex) =>
        parseOuraRingNotification(parseOuraFrame(_hex(hex))!);

    test('the two published packets read as power-state changes', () {
      // ringverse oura/BLE.md lists this one as unknown.
      expect(decodeOuraPowerState(n('1f0420030200')!), (3, 2));
      // Seen right after `1c 01 3f` on a Ring 3 (open_oura cheatsheet).
      expect(decodeOuraPowerState(n('1f0420080000')!), (8, 0));
    });

    test('an id-only notification has no values', () {
      final x = n('1f0104')!;
      expect(x.id, kOuraNotifyUserActive);
      expect(x.extra, isEmpty);
    });

    test('the fourth byte is the high byte of the id', () {
      // id 0x100: special notification, then 00, statusWord BE, cvmId.
      final x = n('1f0800000001009001' '2a')!;
      expect(x.id, kOuraNotifySpecial);
      expect(decodeOuraSpecial(x), (0x9001, 0x2a));
      expect(decodeOuraSpecial(n('1f0800000001019001' '2a')!), isNull,
          reason: 'the first extra byte must be 0');
      expect(decodeOuraSpecial(n('1f07000000010090' '01')!), isNull,
          reason: 'four extra bytes, not three');
    });

    test('low battery: level, state, signed half-unit time to empty', () {
      final x = n('1f0701000000' '0f02f6')!;
      expect(decodeOuraLowBattery(x), (15, 2, -5.0));
      expect(decodeOuraLowBattery(n('1f0601000000' '0f02')!), isNull);
    });

    test('gesture: exactly four extra bytes', () {
      expect(decodeOuraGesture(n('1f0880000000' '03000201')!), (3, 2, 1));
      expect(decodeOuraGesture(n('1f0980000000' '0300020100')!), isNull);
    });

    test('charging completed: its byte, or 0 without one', () {
      expect(decodeOuraChargingCompleted(n('1f0502000000' '07')!), 7);
      expect(decodeOuraChargingCompleted(n('1f0102')!), 0);
    });

    test('device alert complete arrives in the short 0x2f form', () {
      final x = n('2f024a01')!;
      expect(x.id, kOuraNotifyDeviceAlertComplete);
      expect(decodeOuraAlertComplete(x), 1);
    });

    test('lengths 0, 2 and over 18 are not this frame, nor other tags', () {
      expect(parseOuraRingNotification(OuraFrame(0x1f, Uint8List(0))), isNull);
      expect(n('1f022003'), isNull);
      expect(parseOuraRingNotification(OuraFrame(0x1f, Uint8List(19))), isNull);
      expect(n('1d0100'), isNull);
      expect(n('2f022e00'), isNull);
    });

    test('a decoder refuses another id', () {
      expect(decodeOuraGesture(n('1f0420030200')!), isNull);
      expect(decodeOuraPowerState(n('1f0104')!), isNull);
    });
  });


  group('extended history download', () {
    /// One real Ring 5 chunk: a 160-byte envelope holding ten records
    /// (open_oura crates/oura-protocol/src/events.rs). The expected values
    /// below were worked out independently from the layout, not copied.
    final ring5Chunk = _hex('2fa343a000'
        'e57e13b4afb6c604ca0000d32c00a243b63b27ce5400'
        '217f0f01cc16b71956f3385f8533c75a5425'
        '5d4708bdbe013daf114d15'
        'f47e10e72eac9555133d255451a806516b3f00'
        '117f0f01a82ead954f9b3f59874fc8656449'
        '114608fd0bcf0bb80bdd0c'
        'd74709e1af013ab8054f1002'
        '9d7e10c22d8c1e30db572ac21bcb055f963c6c'
        'bf7f0f014755b44b5102544b4150cd5a6b24'
        '50470983bd013cd0ec600b01');

    test('the request: buffer, u64 start in ms, u16 cap', () {
      expect(ouraCmdExtGetEvents(1221433269, maxEvents: 2048),
          _hex('2f0c4100b597cd4800000000' '0008'));
      expect(ouraCmdExtGetEvents(0x123456789a, maxEvents: 70000, bufferId: 1),
          _hex('2f0c41019a78563412000000' 'ffff'));
    });

    test('a real Ring 5 chunk decodes to ten records, deltas after the first',
        () {
      final f = parseOuraFrame(ring5Chunk)!;
      final reader = OuraExtEnvelopeReader();
      final envs = reader.add(ouraExtChunkData(f)!);
      expect(envs, hasLength(1));
      expect(reader.midEnvelope, isFalse);
      final recs = decodeOuraExtEnvelope(envs.single)!;
      expect([for (final r in recs) (r.tag, r.timeMs, _hexOf(r.body))], [
        (0x7e, 1221433268, 'ca0000d32c00a243b63b27ce5400'),
        (0x7f, 1221433269, 'cc16b71956f3385f8533c75a5425'),
        (0x47, 1221457650, '3daf114d15'),
        (0x7e, 1221463641, 'ac9555133d255451a806516b3f00'),
        (0x7f, 1221463642, 'a82ead954f9b3f59874fc8656449'),
        (0x46, 1221465175, 'cf0bb80bdd0c'),
        (0x47, 1221487672, '3ab8054f1002'),
        (0x7e, 1221493498, '8c1e30db572ac21bcb055f963c6c'),
        (0x7f, 1221493499, '4755b44b5102544b4150cd5a6b24'),
        (0x47, 1221517694, '3cd0ec600b01'),
      ]);
      expect(recs.first.control, 0xe5);
    });

    test('a record converts to the legacy event: ms ~/ 100, same body', () {
      final f = parseOuraFrame(ring5Chunk)!;
      final recs = decodeOuraExtEnvelope(
          OuraExtEnvelopeReader().add(ouraExtChunkData(f)!).single)!;
      final e = recs[5].toEvent();
      expect(e.tag, kOuraEvtTemp);
      expect(e.tsDs, 12214651);
      expect(decodeTemperatures(e), [30.23, 30.0, 32.93]);
      // Two records one millisecond apart share a decisecond. Kept as is:
      // nothing is invented to tell them apart.
      expect(recs[0].toEvent().tsDs, recs[1].toEvent().tsDs);
    });

    test('an envelope split across chunks, and zero-length envelopes', () {
      final reader = OuraExtEnvelopeReader();
      // header 06 00, then control aa, tag 43, ext_len 03, time 100 ms, bb cc.
      expect(reader.add(_hex('0000' '0600aa')), isEmpty);
      expect(reader.midEnvelope, isTrue);
      final env = reader.add(_hex('430364bbcc')).single;
      expect(reader.midEnvelope, isFalse);
      final r = decodeOuraExtEnvelope(env)!.single;
      expect((r.control, r.tag, r.timeMs, _hexOf(r.body)), (0xaa, 0x43, 100, 'bbcc'));
      expect(reader.add(_hex('06')), isEmpty);
      expect(reader.midEnvelope, isTrue, reason: 'half a header');
    });

    test('an envelope that does not divide into records is null', () {
      expect(decodeOuraExtEnvelope(_hex('aa430364bbcc00')), isNull,
          reason: 'a byte left over');
      expect(decodeOuraExtEnvelope(_hex('aa430564bbcc')), isNull,
          reason: 'runs past the end');
      expect(decodeOuraExtEnvelope(_hex('aa110364bbcc')), isNull,
          reason: 'not an event tag');
      expect(decodeOuraExtEnvelope(_hex('aa4302ffff')), isNull,
          reason: 'the time varint never ends');
      expect(decodeOuraExtEnvelope(_hex('aa4308ffffffffffffff01')), isNull,
          reason: 'a time longer than seven varint bytes');
      expect(decodeOuraExtEnvelope(const []), isEmpty);
    });

    test('the summary, the unsupported answer and the chunk tag', () {
      final s = parseOuraExtSummary(
          parseOuraFrame(_hex('2f0a420800039e0e00000000'))!)!;
      expect((s.events, s.sleepAnalysisProgress, s.bytesLeft, s.bufferId,
          s.result), (8, 3, 3742, 0, 0));
      expect(parseOuraExtSummary(parseOuraFrame(_hex('2f094208000300000000'
          '00'))!), isNull, reason: 'one byte short');
      expect(ouraIsExtGetEventsUnsupported(parseOuraFrame(_hex('2f0100'))!),
          isTrue);
      expect(ouraIsExtGetEventsUnsupported(parseOuraFrame(_hex('2f022e00'))!),
          isFalse);
      expect(ouraExtChunkData(parseOuraFrame(_hex('2f022e00'))!), isNull);
      expect(parseOuraNotification(ring5Chunk)!.single.tag, 0x2f,
          reason: 'a chunk is one ordinary frame');
    });
  });
}
