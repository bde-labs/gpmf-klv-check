import json
import struct
import subprocess
import sys
import unittest
from decimal import Decimal
from gpmf_klv_check.__main__ import _check, check, parse


def klv(key, typ, size, repeat, data=b''):
    return key.encode() + bytes([ord(typ) if isinstance(typ, str) else typ, size]) + struct.pack('>H', repeat) + data + bytes((-len(data)) % 4)


def nest(data, key='STRM'):
    return klv(key, 0, 1, len(data), data)


def runcheck(data, claims=()):
    return check([(Decimal(str(i)), b) for i, b in enumerate(data)], list(claims), 'test')


def cli(*args):
    return subprocess.run([sys.executable, '-B', '-m', 'gpmf_klv_check', *args], text=True, capture_output=True)


def tsmp(n):
    return klv('TSMP', 'L', 4, 1, struct.pack('>I', n))


def data(repeat=1):
    return klv('ACCL', 's', 6, repeat, struct.pack('>hhh', 4418, -628, -571) * repeat)


class CheckerTests(unittest.TestCase):
    def test_cli_help_exits_zero(self):
        for flag in ('-h', '--help'):
            r = cli(flag); self.assertEqual(r.returncode, 0); self.assertIn('usage:', r.stdout)

    def test_cli_missing_file_arg_exits_two(self):
        r = cli(); self.assertEqual(r.returncode, 2); self.assertFalse(r.stdout); self.assertTrue(r.stderr)

    def test_cli_unknown_option_exits_two(self):
        for flag in ('-x', '--bogus'):
            r = cli(flag, '--help'); self.assertEqual(r.returncode, 2); self.assertFalse(r.stdout); self.assertTrue(r.stderr)

    def test_cli_double_dash_and_repeated_json_flag(self):
        r = cli('--json', '--json', '--', 'samples/valid.json'); self.assertEqual(r.returncode, 0); self.assertEqual(json.loads(r.stdout)['findings'], [])
        self.assertEqual(cli('--', '-missing.json').returncode, 2)

    def test_cli_multifile_atomic_prevalidation(self):
        r = cli('samples/fail.json', 'tests/fixtures/bad_json.json'); self.assertEqual(r.returncode, 2); self.assertFalse(r.stdout)

    def test_schema_rejects_unknown_keys_null_duplicate_keys_and_bad_types(self):
        cases = ['{"payloads":[],"x":1}', '{"payloads":null}', '{"payloads":[],"payloads":[]}', '{"payloads":{},"stated":{}}', '{"payloads":[],"stated":null}']
        for stream in ({'key':'SCAL','rate_hz':'1'}, {'key':'ACCL','rate_tolerance_pct':'1'}, {'key':'ACCL','rate_hz':'0'}, {'key':'ACCL','rate_hz':'1','rate_tolerance_pct':'-1'}, {'key':'ACCL','scaled_first':[]}, {'key':'ACCL','rate_hz':'١'}, {'key':'ACCL','rate_hz':None}, {'key':'ACCL','rate_hz':'1','extra':1}):
            cases.append(json.dumps({'payloads':[], 'stated':{'streams':[stream]}}))
        cases.append(json.dumps({'payloads':[], 'stated':{'streams':[{'key':'ACCL','rate_hz':'1'}]*2}}))
        for item in cases:
            with self.subTest(item=item), self.assertRaises(ValueError): parse(item)

    def test_exit_two_fixtures(self):
        for name in ('bad_json', 'non_hex', 'odd_hex', 'short_payload'):
            r = cli('tests/fixtures/' + name + '.json'); self.assertEqual(r.returncode, 2); self.assertFalse(r.stdout)
        r = cli('tests/fixtures/odd_split_hex.json')
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stdout, '')

    def test_layout_header_and_padding_vectors(self):
        a = klv('ACCL','s',6,100,bytes(600)); self.assertEqual(a[:8].hex(), '4143434c73060064')
        for b in (a, b'ABCDb\x01\x00\x01\x01\xaa\xbb\xcc', klv('ABCD','b',1,15,bytes(15))): self.assertEqual(runcheck([b]), [])
        a = nest(klv('ACCL','f',12,100,bytes(1200))); b = nest(klv('SCAL','s',2,1,b'\x00\x01') + klv('ACCL','s',6,100,bytes(600)))
        self.assertEqual((len(a),len(b)), (1216,628)); self.assertEqual(runcheck([a,b]), [])

    def test_layout_short_strm_child_crosses_parent_end(self):
        f = runcheck([bytes.fromhex('5354524d0001000c4143434c730600011142fd8c')]); self.assertIn('crosses parent', f[0]['message'])

    def test_layout_invalid_fourcc_and_sibling_recovery(self):
        f = runcheck([klv('AC-L','b',1,1,b'\x01') + klv('BADS','s',5,1,bytes(5))]); self.assertEqual([x['check_id'] for x in f], ['klv-layout','type-size'])

    def test_layout_overrun_zero_size_trailing_and_nest_boundaries(self):
        for b in (b'ABCDb\x01\x00\x05', b'ABCDb\x00\x00\x01', nest(b'ABCDb\x01\x00\x01\0\0\0\0')[:-2], b'STRM\0\x01\x00\x02\0\0\0\0'):
            self.assertTrue(runcheck([b]))
        self.assertEqual(runcheck([klv('ABCD','b',1,0) + b'xx'])[0]['severity'], 'warning')
        self.assertEqual(runcheck([b'STRM\0\x01\x00\x04xxxx'])[0]['severity'], 'error')
        # Aligned parent lengths cannot produce a two-byte remainder in a
        # normal walk, so exercise the nested container boundary directly.
        findings = _check([(Decimal(0), b'xx')], [], 'test', initial_depth=1)
        self.assertEqual([(f['check_id'], f['severity'], f['message'], f['stated']) for f in findings],
                         [('klv-layout', 'error', 'nested block has unparsed trailing bytes', '2 trailing bytes')])
        b = klv('ABCD','b',1,0)
        for _ in range(17): b = nest(b)
        self.assertIn('depth', runcheck([b])[0]['message']); self.assertEqual(runcheck([klv('STRM',0,1,0)]), [])

    def test_type_size_simple_and_u_rules(self):
        for typ, size in [('s',5), ('U',32), ('#',1), ('x',1)]: self.assertTrue(runcheck([klv('ABCD',typ,size,1,bytes(size))]))
        self.assertEqual(runcheck([klv('ABCD','U',16,1,bytes(16))]), [])

    def test_type_size_complex_type_and_array_syntax(self):
        for spec, size, repeat in [('fssL', 12, 2), ('f[8]L', 36, 1)]:
            self.assertEqual(runcheck([klv('TYPE','c',1,len(spec),spec.encode()) + klv('myDD','?',size,repeat,bytes(size*repeat))]), [])
        for prefix, size, repeat in [(b'', 12, 1), (klv('TYPE','c',1,4,b'fssL'), 10, 2), (klv('TYPE','c',1,3,b'f[]'), 12, 1)]:
            self.assertTrue(runcheck([prefix + klv('myDD','?',size,repeat,bytes(size*repeat))]))
        for invalid in (klv('TYPE','c',1,3,b'f[]'), klv('TYPE',0,1,0)):
            findings = runcheck([klv('TYPE','c',1,4,b'fssL') + invalid + klv('myDD','?',12,1,bytes(12))])
            self.assertEqual([f['check_id'] for f in findings], ['type-size', 'type-size'])
            self.assertIn('invalid preceding TYPE', findings[1]['message'])

    def test_scal_single_and_per_axis_values(self):
        for divisors, values in [((418,), ['10.569378','-1.502392','-1.366029']), ((100,200,400), ['44.180000','-3.140000','-1.427500'])]:
            scale = klv('SCAL','s',2,len(divisors),struct.pack('>'+'h'*len(divisors),*divisors))
            c = {'key':'ACCL','scaled_first':list(map(Decimal,values))}
            self.assertEqual(runcheck([scale + klv('SIUN','c',1,1,b'm') + data()], [c]), [])
        c = {'key':'ACCL','scaled_first':[Decimal('-0.000000')]}
        self.assertEqual(runcheck([klv('ACCL','s',2,1,b'\0\0')],[c]), [])

    def test_scal_errors_count_type_zero_nan_mismatch_and_non_scalable(self):
        c = {'key':'ACCL','scaled_first':[Decimal(1)]}
        for scale in (klv('SCAL','s',2,2,struct.pack('>hh',1,2)), klv('SCAL','d',8,1,struct.pack('>d',1)), klv('SCAL','s',2,1,b'\0\0'), klv('SCAL','f',4,1,struct.pack('>f',float('nan')))):
            self.assertTrue(any(x['check_id']=='scal' for x in runcheck([scale+data()],[c])))
        for b in (data(), klv('ACCL','s',2,0), klv('ACCL','q',4,1,bytes(4)), klv('ACCL','c',1,1,b'x'), klv('OTHR','b',1,1,b'x')):
            self.assertTrue(any(x['check_id']=='scal' for x in runcheck([b],[c])))
        c['scaled_first'] = [Decimal(0)]*3
        self.assertTrue(runcheck([data()],[c]))
        findings = runcheck([klv('SCAL',0,1,0) + data()], [c])
        self.assertEqual([(f['check_id'], f['message']) for f in findings], [('scal', 'unsupported SCAL type')])
        findings = runcheck([nest(b'xxxx', 'SCAL')])
        self.assertEqual([f['check_id'] for f in findings], ['scal', 'klv-layout'])
        nan_payload = klv('ACCL', 'f', 8, 1, struct.pack('>ff', float('nan'), 1.0))
        nan_findings = runcheck([nan_payload], [{'key': 'ACCL', 'scaled_first': [Decimal(0)]}])
        self.assertEqual([f['message'] for f in nan_findings],
                         ['non-finite sample for ACCL', 'scaled_first count mismatch for ACCL'])
        packed_scal = klv('SCAL', 's', 4, 1, struct.pack('>hh', 100, 200)) + klv('ACCL', 's', 4, 1, struct.pack('>hh', 100, 200))
        packed_findings = runcheck([packed_scal], [{'key': 'ACCL', 'scaled_first': [Decimal(1), Decimal(1)]}])
        self.assertEqual([(f['check_id'], f['severity']) for f in packed_findings], [('scal', 'error')])

    def test_tsmp_rate_202hz_tolerance_and_gap(self):
        payloads = [tsmp(n)+data(202) for n in (202,404,606,808)]
        c = {'key':'ACCL','rate_hz':Decimal(200),'tolerance':Decimal('.5')}
        self.assertEqual(len(runcheck(payloads,[c])), 1)
        c['rate_hz'] = Decimal(202); self.assertEqual(runcheck(payloads,[c]), [])
        self.assertTrue(any(x['payload_index']==2 for x in runcheck([tsmp(n)+data(202) for n in (202,404,700)])))
        p0 = nest(nest(tsmp(2) + data(2)), 'DEVC') + nest(nest(tsmp(100) + data(2)), 'DEVC')
        p1 = nest(nest(tsmp(4) + data(2)), 'DEVC') + nest(nest(tsmp(102) + data(2)), 'DEVC')
        self.assertEqual(runcheck([p0, p1], [{'key': 'ACCL', 'rate_hz': Decimal(2), 'tolerance': Decimal('.5')}]), [])

    def test_tsmp_rate_errors_single_payload_nonpositive_dt_and_bad_tsmp(self):
        c = {'key':'ACCL','rate_hz':Decimal(1),'tolerance':Decimal('.5')}
        for b in (tsmp(1)+data(), tsmp(1)+data()+tsmp(2)+data(), klv('TSMP','f',4,1,bytes(4))+data(), klv('TSMP','L',4,2,bytes(8))+data(), klv('TSMP','s',2,1,b'\xff\xff')+data()):
            self.assertTrue(any(x['severity']=='error' for x in runcheck([b],[c])))
        for payloads in ([(Decimal(0),tsmp(1)+data()),(Decimal(0),tsmp(2)+data())], [(Decimal(0),tsmp(2)+data()),(Decimal(1),tsmp(1)+data())]):
            self.assertTrue(any(x['severity']=='error' for x in check(payloads,[c],'test')))
        findings = runcheck([tsmp(1) + data() + klv('TSMP',0,1,0) + data(2)])
        self.assertEqual([(f['check_id'], f['message']) for f in findings], [('tsmp-rate', 'invalid TSMP')])

    def test_committed_samples_and_json_output(self):
        r = cli('samples/valid.json'); self.assertEqual((r.returncode,r.stdout), (0,''))
        r = cli('--json','samples/valid.json'); self.assertEqual(json.loads(r.stdout), {'findings':[], 'summary':{'files':1,'errors':0,'warnings':0}})
        expected = {
            'warn': '''samples/warn.json:0:60 klv-layout warning: trailing bytes after last KLV (expected=0 trailing bytes, stated=2 trailing bytes)
samples/warn.json:2:16 tsmp-rate warning: TSMP jump for ACCL does not match payload repeat 2 (expected=6, stated=7)
samples/warn.json:2:16 tsmp-rate warning: stated rate for ACCL exceeds 0.5% tolerance (expected=2.5 Hz, stated=2 Hz)
''',
            'fail': '''samples/fail.json:0:8 klv-layout error: child KLV crosses parent end (expected=<=20, stated=24)
samples/fail.json:1:0 klv-layout error: invalid FourCC (expected=[A-Za-z0-9 ]{4}, stated=AC-L)
samples/fail.json:1:12 type-size error: struct size must be a multiple of type 's' size 2 (expected=multiple of 2, stated=5)
samples/fail.json:1:28 type-size error: complex type '?' missing preceding TYPE in same nest (expected=preceding TYPE, stated=none)
samples/fail.json:1:68 scal error: SCAL count mismatch for GYRO (expected=1 or 3, stated=2)
samples/fail.json:1:92 scal error: unsupported SCAL type (expected=b,B,s,S,l,L,f, stated=d)
samples/fail.json:1:156 scal error: stated scaled_first[0] mismatch for ACCL (expected=10.569378, stated=9.999999)
samples/fail.json:1:132 tsmp-rate error: stream ACCL requires at least 2 payloads with TSMP for rate check (expected=>=2 payloads with TSMP, stated=1 payload(s))
'''}
        for name, code, count in [('warn',0,3),('fail',1,8)]:
            r = cli('samples/'+name+'.json'); self.assertEqual(r.returncode,code); self.assertEqual(r.stdout,expected[name])
            j = cli('--json','samples/'+name+'.json'); self.assertEqual(j.returncode,code)
            result = json.loads(j.stdout); self.assertEqual(len(result['findings']),count)
            self.assertEqual(result['summary'], {'files':1,'errors':count if code else 0,'warnings':0 if code else count})

if __name__ == '__main__': unittest.main()
