#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ir_parse.py —— 采集产物的离线结构化解析（仅标准库）

解析对象：
  registry_hives\\*.hive（regf 二进制 hive，不依赖 reg load/外部库）
    - SYSTEM.hive  -> reg_services.csv（服务与 ServiceDll）、BootExecute
    - SOFTWARE.hive-> reg_autoruns.csv（Run/RunOnce/Winlogon/IFEO/AppInit/Defender 排除项）
    - users\\*__NTUSER.DAT -> reg_autoruns.csv、reg_userassist.csv
  disk\\Amcache.hve（或 registry_hives\\Amcache.hve）-> amcache.csv
  browser\\**\\History、places.sqlite（SQLite 只读打开）-> browser_history.csv /
    browser_visits.csv / browser_downloads.csv

用法（可独立运行，也可被 ir_analyze.py 调用）：
    python ir_parse.py <采集目录> [--out 输出目录]
输出默认写到 <采集目录>\\analysis。
"""
from __future__ import print_function

import csv
import io
import mmap
import os
import re
import sqlite3
import struct
import sys
from datetime import datetime, timedelta, timezone

TZ8 = timezone(timedelta(hours=8))
FT_DIFF = 11644473600  # 1601-01-01 到 1970-01-01 的秒数
_HEX40 = re.compile(r'^[0-9a-fA-F]{40}$')
_MS = {
    'start': {'0': 'boot', '1': 'system', '2': 'auto', '3': 'demand', '4': 'disabled'},
}


# ------------------------------------------------------------------ 时间/格式化
def _local_str(ts):
    try:
        return datetime.fromtimestamp(ts + 8 * 3600, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    except Exception:
        return ''


def ft_to_str(ft):
    try:
        if not ft or ft < 116444736000000000:
            return ''
        return _local_str(ft / 10000000.0 - FT_DIFF)
    except Exception:
        return ''


def chrome_time(us):
    try:
        if not us:
            return ''
        return _local_str(us / 1000000.0 - FT_DIFF)
    except Exception:
        return ''


def unix_us(us):
    try:
        if not us:
            return ''
        return _local_str(us / 1000000.0)
    except Exception:
        return ''


def clip(s, n=300):
    s = '' if s is None else str(s)
    return s if len(s) <= n else s[:n] + '...'


def rot13(s):
    tbl = str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz',
                        'NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm')
    try:
        return s.translate(tbl)
    except Exception:
        return s


# ------------------------------------------------------------------ CSV 写入
class CsvOut(object):
    def __init__(self, path, header):
        self.path = path
        self.f = io.open(path, 'w', encoding='utf-8-sig', newline='')
        self.w = csv.writer(self.f)
        self.w.writerow(header)
        self.n = 0

    def row(self, *cols):
        self.w.writerow(['' if c is None else str(c) for c in cols])
        self.n += 1

    def close(self):
        try:
            self.f.close()
        except Exception:
            pass


# ------------------------------------------------------------------ regf hive 解析
class Hive(object):
    """最小 regf 解析器：键路径导航、子键枚举、值读取（含 db 大值/inline 值）。"""

    def __init__(self, path):
        self.path = path
        self._f = open(path, 'rb')
        self._m = mmap.mmap(self._f.fileno(), 0, access=mmap.ACCESS_READ)
        if self._m[0:4] != b'regf':
            raise ValueError('not a regf hive')
        self.root = struct.unpack_from('<I', self._m, 0x24)[0]
        self._n = len(self._m)

    def close(self):
        try:
            self._m.close()
        except Exception:
            pass
        try:
            self._f.close()
        except Exception:
            pass

    def cell(self, rel):
        pos = 4096 + rel
        if pos < 4096 or pos + 4 > self._n:
            return None
        size = struct.unpack_from('<i', self._m, pos)[0]
        if size == 0:
            return None
        size = abs(size)
        if size < 4:
            return None
        if pos + size > self._n:
            size = self._n - pos
        return bytes(self._m[pos + 4:pos + size])

    def key(self, rel):
        d = self.cell(rel)
        if not d or len(d) < 0x4c or d[0:2] != b'nk':
            return None
        flags = struct.unpack_from('<H', d, 2)[0]
        nsub = struct.unpack_from('<I', d, 0x14)[0]
        sub_off = struct.unpack_from('<I', d, 0x1c)[0]
        nval = struct.unpack_from('<I', d, 0x24)[0]
        val_off = struct.unpack_from('<I', d, 0x28)[0]
        nlen = struct.unpack_from('<H', d, 0x48)[0]
        nm = d[0x4c:0x4c + nlen]
        name = nm.decode('latin-1', 'replace') if (flags & 0x20) else nm.decode('utf-16-le', 'replace')
        return {'off': rel, 'name': name, 'lw': struct.unpack_from('<Q', d, 4)[0],
                'nsub': nsub, 'sub_off': sub_off, 'nval': nval, 'val_off': val_off}

    def _collect_list(self, rel, out, depth=0):
        if depth > 6 or len(out) > 500000:
            return
        d = self.cell(rel)
        if not d or len(d) < 4:
            return
        sig = d[0:2]
        n = struct.unpack_from('<H', d, 2)[0]
        if sig in (b'lf', b'lh'):
            for i in range(n):
                p = 4 + i * 8
                if p + 4 > len(d):
                    break
                out.append(struct.unpack_from('<I', d, p)[0])
        elif sig == b'li':
            for i in range(n):
                p = 4 + i * 4
                if p + 4 > len(d):
                    break
                out.append(struct.unpack_from('<I', d, p)[0])
        elif sig == b'ri':
            for i in range(n):
                p = 4 + i * 4
                if p + 4 > len(d):
                    break
                self._collect_list(struct.unpack_from('<I', d, p)[0], out, depth + 1)

    def subkeys(self, rel, k=None):
        if k is None:
            k = self.key(rel)
        if not k or not k['nsub']:
            return []
        raw = []
        self._collect_list(k['sub_off'], raw)
        res = []
        seen = set()
        for o in raw:
            if o in seen:
                continue
            seen.add(o)
            kk = self.key(o)
            if kk is not None:
                res.append(kk)
        return res

    def _value_data(self, rel, size):
        if size == 0:
            return b''
        if size > 16344:
            d = self.cell(rel)
            if d and d[0:2] == b'db':
                n = struct.unpack_from('<H', d, 2)[0]
                parts = []
                for i in range(n):
                    p = 4 + i * 4
                    if p + 4 > len(d):
                        break
                    cd = self.cell(struct.unpack_from('<I', d, p)[0])
                    if cd:
                        parts.append(cd)
                return b''.join(parts)[:size]
        d = self.cell(rel)
        return (d or b'')[:size]

    def raw_value(self, rel):
        d = self.cell(rel)
        if not d or len(d) < 0x14 or d[0:2] != b'vk':
            return None
        nlen = struct.unpack_from('<H', d, 2)[0]
        size = struct.unpack_from('<I', d, 4)[0]
        doff = struct.unpack_from('<I', d, 8)[0]
        dtype = struct.unpack_from('<I', d, 0xc)[0]
        flags = struct.unpack_from('<H', d, 0x10)[0]
        nm = d[0x14:0x14 + nlen]
        name = nm.decode('latin-1', 'replace') if (flags & 1) else nm.decode('utf-16-le', 'replace')
        if size & 0x80000000:
            raw = struct.pack('<I', doff)[:size & 0x7fffffff]
        else:
            raw = self._value_data(doff, size)
        return name, dtype, raw

    def values(self, rel, k=None):
        if k is None:
            k = self.key(rel)
        if not k or not k['nval']:
            return []
        d = self.cell(k['val_off'])
        if not d:
            return []
        res = []
        for i in range(k['nval']):
            p = i * 4
            if p + 4 > len(d):
                break
            rv = self.raw_value(struct.unpack_from('<I', d, p)[0])
            if rv is not None:
                res.append(rv)
        return res

    def get(self, path):
        cur = self.root
        for part in [x for x in path.split('\\') if x]:
            nxt = -1
            for kk in self.subkeys(cur):
                if kk['name'].lower() == part.lower():
                    nxt = kk['off']
                    break
            if nxt < 0:
                return None
            cur = nxt
        return cur


def vtext(dtype, raw):
    try:
        if dtype in (1, 2):
            return raw.decode('utf-16-le', 'replace').rstrip('\x00')
        if dtype == 7:
            s = raw.decode('utf-16-le', 'replace')
            return '|'.join([x for x in s.split('\x00') if x])
        if dtype == 4 and len(raw) >= 4:
            return str(struct.unpack_from('<I', raw, 0)[0])
        if dtype == 5 and len(raw) >= 4:
            return str(struct.unpack_from('>I', raw, 0)[0])
        if dtype == 11 and len(raw) >= 8:
            return str(struct.unpack_from('<Q', raw, 0)[0])
    except Exception:
        pass
    return raw[:80].hex()


def vlist(h, rel, k=None):
    res = []
    for name, dtype, raw in h.values(rel, k):
        res.append({'name': name, 'type': dtype, 'raw': raw, 'text': vtext(dtype, raw)})
    return res


def vmap(vs):
    m = {}
    for v in vs:
        key = v['name'].lower()
        if key not in m:
            m[key] = v
    return m


def first(vm, *names):
    for n in names:
        v = vm.get(n.lower())
        if v is not None:
            return v['text']
    return ''


def emit_key_all(out, hive_label, h, path, category, cats=None):
    rel = h.get(path)
    if rel is None:
        return 0
    k = h.key(rel)
    lw = ft_to_str(k['lw']) if k else ''
    n = 0
    for v in vlist(h, rel, k):
        low = v['name'].lower()
        if cats is not None and low not in cats:
            continue
        out.row(category, hive_label, path, v['name'] if v['name'] else '(Default)', v['type'],
                clip(v['text'], 500), lw)
        n += 1
    return n


def parse_system(path, out_auto, out_svc):
    h = Hive(path)
    try:
        cs = 'ControlSet001'
        sel = h.get('Select')
        if sel is not None:
            for v in vlist(h, sel):
                if v['name'].lower() == 'current':
                    try:
                        cs = 'ControlSet%03d' % int(v['text'])
                    except Exception:
                        pass
        cnt = 0
        sroot = h.get(cs + '\\Services')
        if sroot is not None:
            for sk in h.subkeys(sroot):
                vs = vlist(h, sk['off'], sk)
                vm = vmap(vs)
                dll = first(vm, 'servicedll')
                if not dll:
                    for ck in h.subkeys(sk['off'], sk):
                        if ck['name'].lower() == 'parameters':
                            for v in vlist(h, ck['off'], ck):
                                if v['name'].lower() == 'servicedll':
                                    dll = v['text']
                                    break
                            break
                st = first(vm, 'start')
                st_txt = _MS['start'].get(st, '') if st.isdigit() else ''
                out_svc.row(sk['name'], st, st_txt, first(vm, 'type'), first(vm, 'imagepath'), dll,
                            first(vm, 'objectname'), first(vm, 'displayname'), ft_to_str(sk['lw']))
                cnt += 1
        emit_key_all(out_auto, 'SYSTEM', h, cs + '\\Control\\Session Manager', 'BootExecute',
                     cats=('bootexecute',))
        return cnt
    finally:
        h.close()


def parse_software(path, out_auto):
    h = Hive(path)
    try:
        keys = [
            ('Microsoft\\Windows\\CurrentVersion\\Run', 'Run', None),
            ('Microsoft\\Windows\\CurrentVersion\\RunOnce', 'RunOnce', None),
            ('Microsoft\\Windows\\CurrentVersion\\RunOnceEx', 'RunOnceEx', None),
            ('Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run', 'PoliciesRun', None),
            ('Microsoft\\Windows NT\\CurrentVersion\\Winlogon', 'Winlogon', None),
            ('Microsoft\\Windows NT\\CurrentVersion\\Windows', 'AppInit',
             ('appinit_dlls', 'loadappinit_dlls', 'stringdll')),
            ('WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run', 'Run', None),
            ('WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce', 'RunOnce', None),
            ('WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon', 'Winlogon', None),
            ('Classes\\exefile\\shell\\open\\command', 'exefile_open', None),
        ]
        n = 0
        for kp, cat, cats in keys:
            n += emit_key_all(out_auto, 'SOFTWARE', h, kp, cat, cats=cats)
        # IFEO：只取劫持/持久化相关值
        for base in ('Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options',
                     'WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options'):
            r = h.get(base)
            if r is None:
                continue
            for sk in h.subkeys(r):
                kp = base + '\\' + sk['name']
                for v in vlist(h, sk['off'], sk):
                    if v['name'].lower() in ('debugger', 'verifierdlls', 'globalflag', 'verifierflags'):
                        out_auto.row('IFEO', 'SOFTWARE', kp, v['name'], v['type'], clip(v['text'], 500),
                                     ft_to_str(sk['lw']))
                        n += 1
        # Defender 排除项（值名即路径/扩展名/进程名）
        for sub in ('Paths', 'Extensions', 'Processes'):
            kp = 'Microsoft\\Windows Defender\\Exclusions\\' + sub
            rel = h.get(kp)
            if rel is None:
                continue
            k = h.key(rel)
            for v in vlist(h, rel, k):
                if v['name']:
                    out_auto.row('DefenderExcl', 'SOFTWARE', kp, v['name'], v['type'], v['name'],
                                 ft_to_str(k['lw']) if k else '')
                    n += 1
        return n
    finally:
        h.close()


def parse_ntuser(path, user, out_auto, out_ua):
    h = Hive(path)
    try:
        n = 0
        for kp, cat in [('Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'Run'),
                        ('Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce', 'RunOnce'),
                        ('Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run', 'PoliciesRun'),
                        ('Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon', 'Winlogon'),
                        ('Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU', 'RunMRU'),
                        ('Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths', 'TypedPaths')]:
            n += emit_key_all(out_auto, 'NTUSER:' + user, h, kp, cat)
        # UserAssist
        base = 'Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist'
        ua = h.get(base)
        uac = 0
        if ua is not None:
            for g in h.subkeys(ua):
                gp = base + '\\' + g['name'] + '\\Count'
                cnt = h.get(gp)
                if cnt is None:
                    continue
                k = h.key(cnt)
                for v in vlist(h, cnt, k):
                    if v['name'] == '':
                        continue
                    dec = rot13(v['name'])
                    run = 0
                    ft = 0
                    raw = v['raw']
                    try:
                        if len(raw) >= 72:
                            run = struct.unpack_from('<I', raw, 4)[0]
                            ft = struct.unpack_from('<Q', raw, 60)[0]
                        elif len(raw) >= 16:
                            run = struct.unpack_from('<I', raw, 4)[0]
                            ft = struct.unpack_from('<Q', raw, 8)[0]
                    except Exception:
                        pass
                    out_ua.row(user, g['name'], clip(dec, 500), run, ft_to_str(ft),
                               ft_to_str(k['lw']) if k else '')
                    uac += 1
        return n, uac
    finally:
        h.close()


def _find_sha1(vs):
    for v in vs:
        t = (v['text'] or '').strip()
        if _HEX40.match(t):
            return t.lower()
    return ''


def parse_amcache(path, out):
    h = Hive(path)
    try:
        n = 0
        inv = h.get('Root\\InventoryApplicationFile')
        if inv is not None:
            for sk in h.subkeys(inv):
                if n >= 30000:
                    break
                vs = vlist(h, sk['off'], sk)
                vm = vmap(vs)
                extra = '; '.join('%s=%s' % (v['name'], clip(v['text'], 100)) for v in vs)[:500]
                out.row(sk['name'], first(vm, 'lowercaselongpath', 'path', 'fullpath', 'longpath'),
                        first(vm, 'name'), first(vm, 'size'), first(vm, 'productname'),
                        first(vm, 'publisher'), first(vm, 'version'), _find_sha1(vs), '',
                        ft_to_str(sk['lw']), extra)
                n += 1
        froot = h.get('Root\\File')
        if froot is not None:
            for vol in h.subkeys(froot):
                for sk in h.subkeys(vol['off'], vol):
                    if n >= 30000:
                        break
                    vs = vlist(h, sk['off'], sk)
                    pth = ''
                    mod = ''
                    for v in vs:
                        t = v['text']
                        if not pth and (':\\' in t or '\\device\\' in t.lower()):
                            pth = t
                        if not mod and len(v['raw']) == 8 and v['type'] == 3:
                            try:
                                ftv = struct.unpack_from('<Q', v['raw'], 0)[0]
                                if 126227808000000000 < ftv < 200000000000000000:
                                    mod = ft_to_str(ftv)
                            except Exception:
                                pass
                    pth = pth or first(vmap(vs), '17', 'path')
                    extra = '; '.join('%s=%s' % (v['name'], clip(v['text'], 100)) for v in vs)[:500]
                    out.row(sk['name'], clip(pth, 500), '', '', '', '', '', _find_sha1(vs), mod,
                            ft_to_str(sk['lw']), extra)
                    n += 1
        return n
    finally:
        h.close()


# ------------------------------------------------------------------ 浏览器 SQLite
def _open_ro(path):
    uri = 'file:' + path.replace('\\', '/') + '?mode=ro&immutable=1'
    con = sqlite3.connect(uri, uri=True, timeout=3)
    con.text_factory = lambda b: b.decode('utf-8', 'replace') if isinstance(b, bytes) else b
    return con


def _split_browser(rel):
    # rel 例: Administrator__Edge\Default\History 或 Administrator__Firefox\Profiles\xxx\places.sqlite
    parts = rel.split(os.sep)
    b = 'unknown'
    prof = ''
    if parts:
        firstp = parts[0]
        if '__' in firstp:
            user, b = firstp.split('__', 1)
        else:
            user = ''
        prof = '/'.join(parts[1:-1])
        b = b + ((' ' + user) if user else '')
    return b, prof


def parse_browser(collect_dir, out_hist, out_visits, out_dl, errors):
    bro = os.path.join(collect_dir, 'browser')
    if not os.path.isdir(bro):
        return 0
    n = 0
    for root, dirs, files in os.walk(bro):
        for fn in files:
            low = fn.lower()
            cur = os.path.join(root, fn)
            rel = os.path.relpath(cur, bro)
            label, prof = _split_browser(rel)
            is_chrome = low == 'history'
            is_ff = low == 'places.sqlite'
            if not (is_chrome or is_ff):
                continue
            try:
                con = _open_ro(cur)
            except Exception as e:
                errors.append('sqlite-open-fail %s: %s' % (rel, e))
                continue
            try:
                if is_chrome:
                    try:
                        rows = con.execute(
                            'SELECT url, title, visit_count, typed_count, last_visit_time FROM urls '
                            'ORDER BY last_visit_time DESC LIMIT 20000').fetchall()
                        for u, t, vc, tc, lt in rows:
                            out_hist.row(label, prof, u, t, vc, chrome_time(lt), 'chromium URLs')
                            n += 1
                    except Exception as e:
                        errors.append('chromium-urls-fail %s: %s' % (rel, e))
                    try:
                        rows = con.execute(
                            'SELECT v.visit_time, u.url, u.title FROM visits v LEFT JOIN urls u ON u.id=v.url '
                            'ORDER BY v.visit_time DESC LIMIT 3000').fetchall()
                        for vt, u, t in rows:
                            out_visits.row(label, prof, chrome_time(vt), u, t)
                    except Exception:
                        pass
                    try:
                        rows = con.execute(
                            'SELECT target_path, tab_url, received_bytes, total_bytes, start_time, end_time, state '
                            'FROM downloads ORDER BY start_time DESC LIMIT 2000').fetchall()
                        for tp, tu, rb, tb, st, et, state in rows:
                            out_dl.row(label, prof, tp, tu, rb, tb, chrome_time(st), chrome_time(et), state)
                    except Exception:
                        pass
                else:
                    try:
                        rows = con.execute(
                            "SELECT url, title, visit_count, last_visit_date FROM moz_places "
                            "WHERE last_visit_date IS NOT NULL ORDER BY last_visit_date DESC LIMIT 20000").fetchall()
                        for u, t, vc, lv in rows:
                            out_hist.row(label, prof, u, t, vc, unix_us(lv), 'firefox moz_places')
                            n += 1
                    except Exception as e:
                        errors.append('firefox-places-fail %s: %s' % (rel, e))
                    try:
                        rows = con.execute(
                            'SELECT h.visit_date, p.url, p.title FROM moz_historyvisits h '
                            'LEFT JOIN moz_places p ON p.id=h.place_id '
                            'ORDER BY h.visit_date DESC LIMIT 3000').fetchall()
                        for vt, u, t in rows:
                            out_visits.row(label, prof, unix_us(vt), u, t)
                    except Exception:
                        pass
            finally:
                try:
                    con.close()
                except Exception:
                    pass
    return n


# ------------------------------------------------------------------ 汇总入口
def run_parse(collect_dir, out_dir=None):
    """解析 collect_dir 下 registry_hives / Amcache.hve / browser，CSV 写到 out_dir。
    返回 summary dict（包含 counts 与 errors）。"""
    collect_dir = os.path.abspath(collect_dir)
    out = out_dir or os.path.join(collect_dir, 'analysis')
    try:
        os.makedirs(out)
    except Exception:
        pass
    errors = []
    res = {'autoruns': 0, 'services': 0, 'userassist': 0, 'amcache': 0, 'browser_urls': 0,
           'browser_files': 0, 'errors': errors}
    out_auto = CsvOut(os.path.join(out, 'reg_autoruns.csv'),
                      ['category', 'hive', 'key_path', 'value_name', 'value_type', 'value_data', 'key_lastwrite'])
    out_svc = CsvOut(os.path.join(out, 'reg_services.csv'),
                     ['service', 'start', 'start_text', 'type', 'image_path', 'service_dll',
                      'object_name', 'display_name', 'key_lastwrite'])
    out_ua = CsvOut(os.path.join(out, 'reg_userassist.csv'),
                    ['user', 'guid', 'name', 'run_count', 'last_exec', 'key_lastwrite'])
    out_amc = CsvOut(os.path.join(out, 'amcache.csv'),
                     ['entry', 'path', 'name', 'size', 'product', 'publisher', 'version', 'sha1',
                      'last_modified', 'key_lastwrite', 'raw_values'])
    out_hist = CsvOut(os.path.join(out, 'browser_history.csv'),
                      ['browser', 'profile', 'url', 'title', 'visit_count', 'last_visit', 'source'])
    out_visits = CsvOut(os.path.join(out, 'browser_visits.csv'),
                        ['browser', 'profile', 'visit_time', 'url', 'title'])
    out_dl = CsvOut(os.path.join(out, 'browser_downloads.csv'),
                    ['browser', 'profile', 'target_path', 'tab_url', 'received_bytes', 'total_bytes',
                     'start_time', 'end_time', 'state'])
    rh = os.path.join(collect_dir, 'registry_hives')
    amcache_candidates = [os.path.join(collect_dir, 'disk', 'Amcache.hve'),
                          os.path.join(rh, 'Amcache.hve')]
    try:
        if os.path.isdir(rh):
            for fn in os.listdir(rh):
                full = os.path.join(rh, fn)
                if not os.path.isfile(full):
                    continue
                up = fn.upper()
                try:
                    if up in ('SYSTEM.HIVE', 'SYSTEM'):
                        res['services'] = parse_system(full, out_auto, out_svc)
                    elif up in ('SOFTWARE.HIVE', 'SOFTWARE'):
                        res['autoruns'] += parse_software(full, out_auto)
                except Exception as e:
                    errors.append('%s 解析失败: %s' % (fn, clip(e, 200)))
            users = os.path.join(rh, 'users')
            if os.path.isdir(users):
                for fn in sorted(os.listdir(users)):
                    full = os.path.join(users, fn)
                    if not os.path.isfile(full):
                        continue
                    if fn.upper().endswith('__NTUSER.DAT'):
                        user = fn[:-len('__NTUSER.DAT')]
                        try:
                            a, b = parse_ntuser(full, user, out_auto, out_ua)
                            res['autoruns'] += a
                            res['userassist'] += b
                        except Exception as e:
                            errors.append('NTUSER %s 解析失败: %s' % (user, clip(e, 200)))
        amc = ''
        for c in amcache_candidates:
            if os.path.isfile(c):
                amc = c
                break
        if amc:
            try:
                res['amcache'] = parse_amcache(amc, out_amc)
            except Exception as e:
                errors.append('Amcache 解析失败: %s' % clip(e, 200))
        res['browser_urls'] = parse_browser(collect_dir, out_hist, out_visits, out_dl, errors)
        for f in (out_auto, out_svc, out_ua, out_amc, out_hist, out_visits, out_dl):
            res.setdefault('rows', {})[os.path.basename(f.path)] = f.n
            f.close()
        lines = [
            'IR Parse v1.0 结构化解析',
            'autoruns=%d services=%d userassist=%d amcache=%d browser_urls=%d' % (
                res['autoruns'], res['services'], res['userassist'], res['amcache'], res['browser_urls']),
            'outputs: reg_autoruns.csv reg_services.csv reg_userassist.csv amcache.csv '
            'browser_history.csv browser_visits.csv browser_downloads.csv',
            'notes: 浏览器历史按访问时间倒序，Chromium 取 20000 条/Firefox 取 20000 条/访问明细各 3000 条；'
            'Cookies/Login Data 未解密（DPAPI/密钥库），仅保留原始文件；SRUM 为 ESE 数据库，需外部工具离线解析。',
        ]
        if errors:
            lines.append('errors=%d' % len(errors))
            lines += ['  ' + e for e in errors[:50]]
        io.open(os.path.join(out, 'parse_summary.txt'), 'w', encoding='utf-8-sig').write('\r\n'.join(lines) + '\r\n')
        res['summary_lines'] = lines
        return res
    finally:
        for f in (out_auto, out_svc, out_ua, out_amc, out_hist, out_visits, out_dl):
            try:
                f.close()
            except Exception:
                pass


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print('usage: python ir_parse.py <collect_dir> [--out <dir>]')
        return 2
    collect = argv[0]
    out = None
    if '--out' in argv:
        i = argv.index('--out')
        out = argv[i + 1] if i + 1 < len(argv) else None
    if not os.path.isdir(collect):
        print('collect dir not found: %s' % collect)
        return 2
    r = run_parse(collect, out)
    for l in r.get('summary_lines', []):
        print(l)
    return 0


if __name__ == '__main__':
    sys.exit(main())
