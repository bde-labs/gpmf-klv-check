import struct
import unittest
from decimal import Decimal

from gpmf_klv_check.__main__ import check
from tests.test_checker import data, klv, nest, runcheck, tsmp


def strm(divisor, raw=100):
    return nest(klv('SCAL', 's', 2, 1, struct.pack('>h', divisor)) + klv('ACCL', 's', 2, 1, struct.pack('>h', raw)))


def devc(dvid, *streams):
    return nest(klv('DVID', 'L', 4, 1, struct.pack('>I', dvid)) + b''.join(streams), 'DEVC')


CLAIM = {'key': 'ACCL', 'scaled_first': [Decimal(1)]}


class ScaledFirstEveryStreamTests(unittest.TestCase):
    def test_second_devc_stream_with_other_divisor_is_checked(self):
        findings = runcheck([devc(1, strm(100)) + devc(2, strm(200))], [CLAIM])
        self.assertEqual([(f['check_id'], f['severity'], f['message'], f['expected'], f['stated']) for f in findings],
                         [('scal', 'error', 'stated scaled_first[0] mismatch for ACCL', '0.500000', '1.000000')])

    def test_second_strm_in_same_devc_is_checked(self):
        findings = runcheck([devc(1, strm(100), strm(200))], [CLAIM])
        self.assertEqual([(f['message'], f['expected']) for f in findings],
                         [('stated scaled_first[0] mismatch for ACCL', '0.500000')])

    def test_first_stream_mismatch_still_reported(self):
        findings = runcheck([devc(1, strm(200)) + devc(2, strm(100))], [CLAIM])
        self.assertEqual([f['expected'] for f in findings], ['0.500000'])

    def test_all_streams_matching_is_clean(self):
        self.assertEqual(runcheck([devc(1, strm(100)) + devc(2, strm(100, raw=100))], [CLAIM]), [])

    def test_same_stream_in_later_payload_is_not_first_sample(self):
        # The same DEVC/STRM continues in payload 1; only payload 0 holds its first sample.
        self.assertEqual(runcheck([devc(1, strm(100)), devc(1, strm(100, raw=300))], [CLAIM]), [])


    def test_strm_position_kept_across_payloads(self):
        # Payload 0: [OTHR, ACCL=1/1]; payload 1: [ACCL=2/1, ACCL=1/1], same DVID.
        # Payload 1's first STRM is a new ACCL stream, so its first sample (2) is checked.
        other = nest(klv('OTHR', 's', 2, 1, struct.pack('>h', 1)))
        findings = runcheck([devc(1, other, strm(1, raw=1)), devc(1, strm(1, raw=2), strm(1, raw=1))], [CLAIM])
        self.assertEqual([(f['payload_index'], f['message'], f['expected']) for f in findings],
                         [(1, 'stated scaled_first[0] mismatch for ACCL', '2.000000')])

    def test_same_strm_slot_across_payloads_is_one_stream(self):
        other = nest(klv('OTHR', 's', 2, 1, struct.pack('>h', 1)))
        self.assertEqual(runcheck([devc(1, other, strm(1, raw=1)), devc(1, other, strm(1, raw=5))], [CLAIM]), [])

class TypeFieldLimitTests(unittest.TestCase):
    def run_type(self, spec, fields):
        return runcheck([klv('TYPE', 'c', 1, len(spec), spec.encode()) + klv('myDD', '?', fields, 1, bytes(fields))])

    def test_63_fields_accepted(self):
        self.assertEqual(self.run_type('b[63]', 63), [])
        self.assertEqual(self.run_type('b[31]b[32]', 63), [])

    def test_64_fields_rejected(self):
        for spec in ('b[64]', 'b[32]b[32]', 'b[63]B'):
            with self.subTest(spec=spec):
                findings = self.run_type(spec, 64)
                self.assertEqual([f['check_id'] for f in findings], ['type-size', 'type-size'])
                self.assertEqual(findings[0]['message'], 'invalid TYPE definition')
                self.assertEqual(findings[0]['expected'], '1 to 63 valid fields')


class RateStreamIdentityAndIntervalTests(unittest.TestCase):
    def test_strm_position_preserved_for_rate_streams(self):
        other = nest(klv('OTHR', 's', 2, 1, struct.pack('>h', 1)))
        p0 = devc(1, other, nest(tsmp(2) + data(2)))
        p1 = devc(1, nest(tsmp(100) + data(2)), nest(tsmp(4) + data(2)))
        # Slot 1 continues cleanly (TSMP 2 -> 4, repeat 2, 2 Hz); slot 0 has only 1 payload.
        findings = runcheck([p0, p1], [{'key': 'ACCL', 'rate_hz': Decimal(2), 'tolerance': Decimal('0.5')}])
        self.assertEqual(
            [(f['payload_index'], f['check_id'], f['severity'], f['stated']) for f in findings],
            [(1, 'tsmp-rate', 'error', '1 payload(s)')],
        )

    def test_rate_claim_reports_stream_without_tsmp(self):
        p0 = devc(1, nest(tsmp(2) + data(2)), nest(data(2)))
        p1 = devc(1, nest(tsmp(4) + data(2)), nest(data(2)))
        findings = runcheck([p0, p1], [{'key': 'ACCL', 'rate_hz': Decimal(2), 'tolerance': Decimal('0.5')}])
        self.assertEqual(
            [(f['payload_index'], f['check_id'], f['severity'], f['stated']) for f in findings],
            [(0, 'tsmp-rate', 'error', '0 payload(s)')],
        )

    def test_backward_intermediate_timestamp_rejected_before_rate(self):
        payloads = [
            (Decimal('0'), tsmp(2) + data(2)),
            (Decimal('2'), tsmp(4) + data(2)),
            (Decimal('1'), tsmp(6) + data(2)),
        ]
        findings = check(payloads, [{'key': 'ACCL', 'rate_hz': Decimal(4), 'tolerance': Decimal('0.5')}], 'test')
        self.assertEqual(
            [(f['payload_index'], f['check_id'], f['severity'], f['message'], f['stated']) for f in findings],
            [(2, 'tsmp-rate', 'error', 'invalid time or TSMP interval for ACCL', '-1 seconds, 2 samples')],
        )


if __name__ == '__main__':
    unittest.main()
