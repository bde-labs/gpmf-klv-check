import json
import math
import re
import struct
import sys
from decimal import Decimal, MAX_EMAX, MIN_EMIN, ROUND_HALF_UP, localcontext
from typing import Any

RESERVED = set('DEVC DVID DVNM STRM STNM SIUN UNIT MTRX ORIN ORIO SCAL TYPE TSMP TICK TOCK TIMO STMP STPS PFRM TMPC EMPT QUAN VERS FREE RMRK'.split())
SIZES = dict.fromkeys('bBc', 1) | dict.fromkeys('sS', 2) | dict.fromkeys('lLfFq', 4) | dict.fromkeys('djJQ', 8) | dict.fromkeys('GU', 16)
FORMATS = dict(zip('bBsSlLjJfd', 'bBhHiIqQfd'))
DECIMAL = r'[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)'


def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate key')
        result[key] = value
    return result


def obj(value: Any, required: set[str], optional: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or not required <= value.keys() or value.keys() - required - optional or any(v is None for v in value.values()):
        raise ValueError('invalid object')
    return value


def decimal(value: Any) -> Decimal:
    if not isinstance(value, str) or not re.fullmatch(DECIMAL, value):
        raise ValueError('invalid decimal')
    result = Decimal(value)
    if not result.is_finite():
        raise ValueError('invalid decimal')
    return result


def parse(data: str) -> tuple[list[tuple[Decimal, bytes]], list[dict[str, Any]]]:
    root = obj(json.loads(data, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid JSON constant'))), {'payloads'}, {'stated'})
    if not isinstance(root['payloads'], list):
        raise ValueError('invalid payloads')
    payloads = []
    for p in root['payloads']:
        obj(p, {'time_s', 'hex'}, set())
        t = decimal(p['time_s'])
        h = p['hex']
        if not isinstance(h, str) or not re.fullmatch(r'[0-9a-fA-F \t\r\n]+', h):
            raise ValueError('invalid hex')
        tokens = re.split(r'[ \t\r\n]+', h.strip(' \t\r\n'))
        if not tokens or any(not x or len(x) % 2 for x in tokens):
            raise ValueError('invalid hex')
        b = bytes.fromhex(''.join(tokens))
        if len(b) < 8:
            raise ValueError('short payload')
        payloads.append((t, b))
    stated = obj(root.get('stated', {}), set(), {'streams'})
    streams = stated.get('streams', [])
    if not isinstance(streams, list):
        raise ValueError('invalid streams')
    claims = []
    seen = set()
    for s in streams:
        obj(s, {'key'}, {'rate_hz', 'rate_tolerance_pct', 'scaled_first'})
        key = s['key']
        if not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9 ]{4}', key) or key in RESERVED or key in seen:
            raise ValueError('invalid stream key')
        seen.add(key)
        if not ('rate_hz' in s or 'scaled_first' in s) or ('rate_tolerance_pct' in s and 'rate_hz' not in s):
            raise ValueError('invalid claim')
        c = {'key': key}
        if 'rate_hz' in s:
            c['rate_hz'] = decimal(s['rate_hz'])
            c['tolerance'] = decimal(s.get('rate_tolerance_pct', '0.5'))
            if c['rate_hz'] <= 0 or c['tolerance'] < 0:
                raise ValueError('invalid rate')
        if 'scaled_first' in s:
            if not isinstance(s['scaled_first'], list) or not s['scaled_first']:
                raise ValueError('invalid scaled_first')
            c['scaled_first'] = [decimal(x) for x in s['scaled_first']]
        claims.append(c)
    return payloads, claims


def display_byte(b: int) -> str:
    return chr(b) if 32 <= b <= 126 else f'0x{b:02x}'


def fmt6(value: Decimal) -> str:
    with localcontext() as ctx:
        ctx.prec = max(50, len(value.as_tuple().digits) + abs(value.adjusted()) + 10)
        value = value.quantize(Decimal('.000001'), rounding=ROUND_HALF_UP)
    if value == 0:
        value = abs(value)
    return f'{value:.6f}'


def check(payloads: list[tuple[Decimal, bytes]], claims: list[dict[str, Any]], filename: str) -> list[dict[str, Any]]:
    numbers = [t for t, _ in payloads]
    for claim in claims:
        numbers.extend(v for v in claim.values() if isinstance(v, Decimal))
        numbers.extend(claim.get('scaled_first', []))
    precision = 100 + 2 * sum(len(n.as_tuple().digits) + abs(n.as_tuple().exponent) for n in numbers)
    with localcontext() as ctx:
        ctx.prec = max(100, precision)
        ctx.Emax = MAX_EMAX
        ctx.Emin = MIN_EMIN
        return _check(payloads, claims, filename)


def _check(payloads: list[tuple[Decimal, bytes]], claims: list[dict[str, Any]], filename: str, initial_depth: int = 0) -> list[dict[str, Any]]:
    findings, first, observations, stream_locs = [], {}, {}, {}
    claimed_scaled = {c['key'] for c in claims if 'scaled_first' in c}
    def emit(p: int, off: int, category: str, severity: str, message: str, expected: Any, stated: Any) -> None:
        findings.append(dict(file=filename, payload_index=p, byte_offset=off, check_id=category, severity=severity, message=message, expected=str(expected), stated=str(stated)))
    def walk(p: int, buf: bytes, start: int, end: int, depth: int, scope: tuple[Any, ...], payload_occ: dict[tuple[Any, ...], int]) -> None:
        pos, active_type, scale, tsmp = start, None, [Decimal(1)], None
        nest_occ: dict[str, int] = {}
        child_ordinals: dict[str, int] = {}
        devc_dvid: bytes | None = None
        while pos < end:
            rem = end - pos
            if rem < 8:
                emit(p, pos, 'klv-layout', 'error' if depth else 'warning', 'nested block has unparsed trailing bytes' if depth else 'trailing bytes after last KLV', '0 trailing bytes', f'{rem} trailing bytes')
                break
            rawkey = buf[pos:pos+4]
            valid_key = all(48 <= x <= 57 or 65 <= x <= 90 or 97 <= x <= 122 or x == 32 for x in rawkey)
            key = rawkey.decode('ascii', 'replace')
            if not valid_key:
                shown = ''.join(chr(x) for x in rawkey) if all(32 <= x <= 126 for x in rawkey) else '0x' + rawkey.hex()
                emit(p, pos, 'klv-layout', 'error', 'invalid FourCC', '[A-Za-z0-9 ]{4}', shown)
            typ, size, repeat = buf[pos+4], buf[pos+5], struct.unpack_from('>H', buf, pos+6)[0]
            length = size * repeat
            finish = pos + 8 + ((length + 3) & ~3)
            if finish > end:
                emit(p, pos, 'klv-layout', 'error', 'child KLV crosses parent end' if depth else 'KLV payload overruns buffer', f'<={end}' if depth else f'<={end} bytes', str(finish) if depth else f'{finish} bytes')
                break
            if size == 0:
                emit(p, pos, 'klv-layout', 'error', 'struct size must be at least 1', '>=1', '0')
                pos = finish
                continue
            if not valid_key:
                pos = finish
                continue
            if typ == 0:
                if key == 'TYPE':
                    active_type = 'invalid'
                    emit(p, pos, 'type-size', 'error', 'TYPE must use character type', 'c', display_byte(typ))
                elif key == 'SCAL':
                    scale = None
                    emit(p, pos, 'scal', 'error', 'unsupported SCAL type', 'b,B,s,S,l,L,f', display_byte(typ))
                elif key == 'TSMP':
                    tsmp = None
                    emit(p, pos, 'tsmp-rate', 'error', 'invalid TSMP', 'one nonnegative integer', 'invalid')
                if length % 4:
                    emit(p, pos, 'klv-layout', 'error', 'nested block length must be 4-byte aligned', 'multiple of 4', length)
                elif depth >= 16:
                    emit(p, pos, 'klv-layout', 'error', 'nesting depth exceeds limit', '<=16', depth + 1)
                else:
                    child_scope = scope
                    if scope and scope[-1][0] == 'DEVC' and devc_dvid is not None:
                        child_scope = scope[:-1] + (('DEVC', 'id', devc_dvid),)
                    ordinal = child_ordinals.get(key, 0)
                    child_ordinals[key] = ordinal + 1
                    # Keep the STRM position in scope so both first-sample and
                    # rate observations track the same slot across payloads.
                    child_scope = child_scope + ((key, 'idx', ordinal),)
                    walk(p, buf, pos + 8, finish, depth + 1, child_scope, payload_occ)
                pos = finish
                continue
            char = chr(typ)
            fields, good = [], True
            if char == '?':
                if active_type is None or active_type == 'invalid':
                    reason = 'missing' if active_type is None else 'invalid'
                    emit(p, pos, 'type-size', 'error', f"complex type '?' {reason} preceding TYPE in same nest", 'preceding TYPE', 'none' if active_type is None else 'invalid')
                    good = False
                else:
                    fields = active_type
                    if size != sum(SIZES[x] for x in fields):
                        emit(p, pos, 'type-size', 'error', 'complex struct size does not match TYPE', sum(SIZES[x] for x in fields), size)
                        good = False
            elif char not in SIZES:
                emit(p, pos, 'type-size', 'error', 'unknown GPMF type character', 'known GPMF type', display_byte(typ))
                good = False
            elif (char == 'U' and size != 16) or (char != 'U' and size % SIZES[char]):
                emit(p, pos, 'type-size', 'error', f"struct size must be {'16' if char == 'U' else 'a multiple of type ' + repr(char) + ' size ' + str(SIZES[char])}", '16' if char == 'U' else f'multiple of {SIZES[char]}', size)
                good = False
            else:
                fields = [char] * (size // SIZES[char])
            raw = buf[pos+8:pos+8+length]
            if key == 'DVID' and good and raw:
                devc_dvid = raw
            if key == 'TYPE':
                active_type = 'invalid'
                if good and char != 'c':
                    emit(p, pos, 'type-size', 'error', 'TYPE must use character type', 'c', display_byte(typ))
                elif good:
                    try:
                        text = raw.rstrip(b'\0').decode('ascii')
                        if not re.fullmatch(r'(?:[bBcsSlLfFqdjJQGU](?:\[[1-9][0-9]*\])?)+', text):
                            raise ValueError()
                        expanded = []
                        for match in re.finditer(r'([bBcsSlLfFqdjJQGU])(?:\[([1-9][0-9]*)\])?', text):
                            count = int(match.group(2) or '1')
                            # gpmf-parser's 64-byte complextype buffer keeps one byte for the terminator.
                            if count > 63 or len(expanded) + count > 63:
                                raise ValueError()
                            expanded.extend([match.group(1)] * count)
                        if not expanded:
                            raise ValueError()
                        active_type = expanded
                    except (UnicodeDecodeError, ValueError):
                        emit(p, pos, 'type-size', 'error', 'invalid TYPE definition', '1 to 63 valid fields', 'invalid')
            if key == 'SCAL':
                scale = None
                if char not in 'bBsSlLf':
                    emit(p, pos, 'scal', 'error', 'unsupported SCAL type', 'b,B,s,S,l,L,f', display_byte(typ))
                elif good:
                    if size != SIZES[char]:
                        emit(p, pos, 'scal', 'error', f'SCAL struct size must equal type {char!r} size {SIZES[char]}', SIZES[char], size)
                    else:
                        values = struct.unpack('>' + FORMATS[char] * repeat, raw)
                        if not values or any((isinstance(v, float) and not math.isfinite(v)) or v == 0 for v in values):
                            emit(p, pos, 'scal', 'error', 'SCAL divisors must be finite and nonzero', 'finite nonzero divisors', 'invalid')
                        else:
                            scale = [Decimal(str(v)) for v in values]
            if key == 'TSMP':
                tsmp = None
                if good and char in 'bBsSlLjJ' and len(fields) * repeat == 1:
                    value = struct.unpack('>' + FORMATS[char], raw)[0]
                    if value >= 0:
                        tsmp = (pos, value)
                if tsmp is None:
                    emit(p, pos, 'tsmp-rate', 'error', 'invalid TSMP', 'one nonnegative integer', 'invalid')
            if key not in RESERVED:
                failed_scale = scale is None
                if good and scale is not None and (all(x in FORMATS for x in fields) or key in claimed_scaled) and len(scale) not in (1, len(fields)):
                    emit(p, pos, 'scal', 'error', f'SCAL count mismatch for {key}', f'1 or {len(fields)}', len(scale))
                    failed_scale = True
                eff_scope = scope
                if scope and scope[-1][0] == 'DEVC' and devc_dvid is not None:
                    eff_scope = scope[:-1] + (('DEVC', 'id', devc_dvid),)
                # Each nest holding the key is its own stream. The same stream
                # (same device, same nest position) continues in later
                # payloads, so only its first occurrence carries the first sample
                # and every present stream is checked for rate requirements.
                if key not in nest_occ:
                    occ = payload_occ.get((eff_scope, key), 0)
                    payload_occ[(eff_scope, key)] = occ + 1
                    nest_occ[key] = occ
                stream_id = (eff_scope, key, nest_occ[key])
                if stream_id not in first:
                    first[stream_id] = (p, pos, good, failed_scale, fields, repeat, raw, scale)
                if stream_id not in stream_locs:
                    stream_locs[stream_id] = (p, pos)
                observations.setdefault(stream_id, [])
                if good and tsmp is not None:
                    observations[stream_id].append((p, tsmp[0], payloads[p][0], tsmp[1], repeat))
            pos = finish
    def check_scaled_first(c: dict[str, Any], key: str, p: int, off: int, good: bool, bad_scale: bool,
                           fields: list[str], repeat: int, raw: bytes, scale: Any) -> None:
        if not good or bad_scale:
            return
        if not repeat:
            emit(p, off, 'scal', 'error', f'no samples for {key}', '>=1 sample', '0 samples')
        elif any(x not in FORMATS for x in fields):
            emit(p, off, 'scal', 'error', f'non-scalable type for {key}', 'scalable numeric fields', 'non-scalable')
        else:
            values = struct.unpack_from('>' + ''.join(FORMATS[x] for x in fields), raw)
            computed = []
            for i, value in enumerate(values):
                if isinstance(value, float) and not math.isfinite(value):
                    emit(p, off, 'scal', 'error', f'non-finite sample for {key}', 'finite value', str(value))
                    computed.append(None)
                    continue
                with localcontext() as ctx:
                    ctx.prec = max(ctx.prec, 100)
                    raw_dec = Decimal(value) if isinstance(value, int) else Decimal(str(value))
                    calculated = raw_dec / scale[0 if len(scale) == 1 else i]
                computed.append(fmt6(calculated))
            if len(c['scaled_first']) != len(fields):
                emit(p, off, 'scal', 'error', f'scaled_first count mismatch for {key}', len(fields), len(c['scaled_first']))
            else:
                for i, expected in enumerate(computed):
                    if expected is None:
                        continue
                    stated = fmt6(c['scaled_first'][i])
                    if expected != stated:
                        emit(p, off, 'scal', 'error', f'stated scaled_first[{i}] mismatch for {key}', expected, stated)
    for p, (_, buf) in enumerate(payloads):
        walk(p, buf, 0, len(buf), initial_depth, (), {})
    for c in claims:
        if 'scaled_first' not in c:
            continue
        key = c['key']
        matching = [record for (_, k, _), record in first.items() if k == key]
        if not matching:
            emit(0, 0, 'scal', 'error', f'stream {key} not found', 'stream present', 'missing')
            continue
        for record in matching:
            check_scaled_first(c, key, *record)
    for (_, key, _), obs in observations.items():
        for prev, cur in zip(obs, obs[1:]):
            if cur[3] - prev[3] != cur[4]:
                emit(cur[0], cur[1], 'tsmp-rate', 'warning', f'TSMP jump for {key} does not match payload repeat {cur[4]}', prev[3] + cur[4], cur[3])
    for c in claims:
        if 'rate_hz' not in c:
            continue
        key = c['key']
        streams_for_key = [(sid, obs) for sid, obs in observations.items() if sid[1] == key]
        if not streams_for_key:
            emit(0, 0, 'tsmp-rate', 'error', f'stream {key} requires at least 2 payloads with TSMP for rate check', '>=2 payloads with TSMP', '0 payload(s)')
            continue
        for sid, obs in streams_for_key:
            count = len({x[0] for x in obs})
            if count < 2:
                loc_p, loc_off = (obs[0][0], obs[0][1]) if obs else stream_locs[sid]
                emit(loc_p, loc_off, 'tsmp-rate', 'error', f'stream {key} requires at least 2 payloads with TSMP for rate check', '>=2 payloads with TSMP', f'{count} payload(s)')
                continue
            bad_interval = False
            for prev, cur in zip(obs, obs[1:]):
                step_dt, step_ds = cur[2] - prev[2], cur[3] - prev[3]
                if (cur[0] != prev[0] and step_dt <= 0) or step_ds < 0:
                    emit(cur[0], cur[1], 'tsmp-rate', 'error', f'invalid time or TSMP interval for {key}', 'positive time and nonnegative TSMP delta', f'{step_dt} seconds, {step_ds} samples')
                    bad_interval = True
            if bad_interval:
                continue
            a, b = obs[0], obs[-1]
            dt, ds = b[2] - a[2], b[3] - a[3]
            if dt <= 0 or ds < 0:
                emit(b[0], b[1], 'tsmp-rate', 'error', f'invalid time or TSMP interval for {key}', 'positive time and nonnegative TSMP delta', f'{dt} seconds, {ds} samples')
            elif abs(Decimal(ds) - c['rate_hz'] * dt) * 100 > c['tolerance'] * c['rate_hz'] * dt:
                with localcontext() as ctx:
                    ctx.prec = max(ctx.prec, 100)
                    rate = (Decimal(ds) / dt).quantize(Decimal('.001'), rounding=ROUND_HALF_UP)
                formatted = f'{rate:.3f}'.rstrip('0').rstrip('.')
                if '.' not in formatted:
                    formatted += '.0'
                emit(b[0], b[1], 'tsmp-rate', 'warning', f"stated rate for {key} exceeds {c['tolerance']}% tolerance", f'{formatted} Hz', f"{c['rate_hz']} Hz")
    return findings


def main(args: list[str]) -> int:
    files, json_output, options = [], False, True
    for arg in args:
        if options and arg == '--':
            options = False
        elif options and arg == '--json':
            json_output = True
        elif options and arg in ('-h', '--help'):
            print('usage: python3 -B -m gpmf_klv_check [--json] FILE...')
            return 0
        elif options and arg.startswith('-'):
            print(f'unknown option: {arg}', file=sys.stderr)
            return 2
        else:
            files.append(arg)
    if not files:
        print('at least one file is required', file=sys.stderr)
        return 2
    parsed = []
    try:
        for path in files:
            with open(path, encoding='utf-8') as f:
                parsed.append(parse(f.read()))
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        print(f'invalid input: {exc}', file=sys.stderr)
        return 2
    findings = []
    for path, (payloads, claims) in zip(files, parsed):
        findings.extend(check(payloads, claims, path))
    errors = sum(x['severity'] == 'error' for x in findings)
    warnings = len(findings) - errors
    if json_output:
        print(json.dumps({'findings': findings, 'summary': {'files': len(files), 'errors': errors, 'warnings': warnings}}))
    else:
        for x in findings:
            print(f"{x['file']}:{x['payload_index']}:{x['byte_offset']} {x['check_id']} {x['severity']}: {x['message']} (expected={x['expected']}, stated={x['stated']})")
    return 1 if errors else 0


def main_cli() -> int:
    return main(sys.argv[1:])


if __name__ == '__main__':
    sys.exit(main_cli())
