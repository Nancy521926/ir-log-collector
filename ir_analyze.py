#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""应急响应日志分析器 ir_analyze.py v1.0

用法：
    py -3 ir_analyze.py <采集目录> [--start "2026-11-26 00:00"] [--end "2026-11-28 00:00"]
                        [--ioc ioc.txt] [--out 输出目录]

只读采集目录，只写 --out 目录（默认 <采集目录>\analysis）。
仅标准库，离线运行。流式读取大日志，不把整文件载入内存。
"""
from __future__ import print_function

import argparse
import csv
import io
import json
import os
import re
import sys
from collections import Counter, defaultdict, OrderedDict
from datetime import datetime, timedelta, timezone

try:
    # Python 3
    from datetime import timezone as _tz  # noqa
except Exception:
    pass

TZ8 = timezone(timedelta(hours=8))  # Asia/Shanghai
SRC_ALIAS = {'nginx_access': 'nginx.access', 'nginx_error': 'nginx.error',
             'apache_access': 'apache.access', 'apache_error': 'apache.error',
             'tomcat_access': 'tomcat.access', 'iis_w3c': 'iis.w3c',
             'unknown': 'unknown'}

# ---------------------------------------------------------------- 时间处理
def _to_local_naive(dt):
    if dt.tzinfo is not None:
        dt = dt.astimezone(TZ8).replace(tzinfo=None)
    return dt


def parse_local_arg(s):
    s = s.strip()
    if not s:
        return None
    for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M', '%Y-%m-%d'):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    raise SystemExit('无法解析时间参数: %r（格式 yyyy-MM-dd HH:mm[:ss]）' % s)


def parse_clf_time(s):
    # 26/Nov/2026:00:00:01 +0800
    try:
        return _to_local_naive(datetime.strptime(s.strip(), '%d/%b/%Y:%H:%M:%S %z'))
    except Exception:
        return None


def parse_iso_time(s):
    # 2026-12-14T10:16:22.8514552Z / 2026-12-14T10:16:22.851Z / 无时区
    s = s.strip()
    if not s:
        return None
    m = re.match(r'^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$', s)
    if not m:
        return None
    base = m.group(1) + ' ' + m.group(2)
    try:
        dt = datetime.strptime(base, '%Y-%m-%d %H:%M:%S')
    except ValueError:
        return None
    frac = m.group(3)
    if frac:
        dt = dt.replace(microsecond=int((frac + '000000')[:6]))
    tz = m.group(4)
    if tz == 'Z':
        dt = dt.replace(tzinfo=timezone.utc)
        dt = _to_local_naive(dt)
    elif tz:
        sign = 1 if tz[0] == '+' else -1
        tzs = tz[1:].replace(':', '')
        off = timedelta(hours=int(tzs[:2]), minutes=int(tzs[2:4]))
        dt = dt.replace(tzinfo=timezone(sign * off))
        dt = _to_local_naive(dt)
    return dt


def parse_apache_err_time(s):
    # [Thu Nov 26 00:00:01.123456 2026]
    m = re.match(r'^(\w{3}) (\w{3}) +(\d{1,2}) (\d{2}:\d{2}:\d{2})(?:\.(\d+))? (\d{4})', s.strip())
    if not m:
        return None
    try:
        dt = datetime.strptime('%s %s %s %s' % (m.group(3), m.group(2), m.group(6), m.group(4)),
                               '%d %b %Y %H:%M:%S')
    except ValueError:
        return None
    if m.group(5):
        dt = dt.replace(microsecond=int((m.group(5) + '000000')[:6]))
    return dt


def fmt_ts(dt):
    if dt is None:
        return ''
    return dt.strftime('%Y-%m-%d %H:%M:%S')


# ---------------------------------------------------------------- 行解析器
RE_NGINX_ERR = re.compile(r'^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(\w+)\] (\d+)#(\d+): (?:\*\d+ )?(.*)$')
RE_PROXY_SAFE = re.compile(r'^(\S+) \[([^\]]+)\] "(\S+) (\S+) (\S+)" (\d{3}) (\S+) upstream=(\S+) upstream_status=(\S+) rt=(\S+) urt=(\S+)\s*$')
RE_COMMON = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?\s*$')


def split_req(req):
    """'GET /a?x=1 HTTP/1.1' -> method, uri；异常时尽量拆。"""
    if not req or req == '-':
        return '', ''
    parts = req.split(' ')
    if len(parts) >= 3:
        return parts[0], ' '.join(parts[1:-1])
    if len(parts) == 2:
        return parts[0], parts[1]
    return '', req


def make_rec(ts, source, src_ip='', method='', uri='', status='', nbytes='', ua='', host='', extra=''):
    return {'ts': ts, 'source': source, 'src_ip': src_ip, 'method': method, 'uri': uri,
            'status': str(status) if status != '' else '', 'bytes': str(nbytes) if nbytes != '' else '',
            'ua': ua, 'host': host, 'extra': extra}


def parse_nginx_error(ts, rest, src):
    m = RE_NGINX_ERR.match(rest)
    if not m:
        return None
    lvl, rest = m.group(2), m.group(5)
    ts = None
    try:
        ts = datetime.strptime(m.group(1), '%Y/%m/%d %H:%M:%S')
    except ValueError:
        pass
    src_ip = host = req = upstream = ''
    mm = re.search(r'client: ([^,]+)', rest)
    if mm:
        src_ip = mm.group(1).strip()
    mm = re.search(r'request: "([^"]*)"', rest)
    if mm:
        req = mm.group(1)
    mm = re.search(r'upstream: "([^"]*)"', rest)
    if mm:
        upstream = mm.group(1)
    mm = re.search(r'host: "([^"]*)"', rest)
    if mm:
        host = mm.group(1)
    mm = re.search(r'server: ([^,]+)', rest)
    server = mm.group(1).strip() if mm else ''
    method, uri = split_req(req)
    ex = 'level=%s;server=%s' % (lvl, server)
    if upstream:
        ex += ';upstream=' + upstream
    if rest:
        ex += ';msg=' + rest[:300]
    return make_rec(ts, src, src_ip=src_ip, method=method, uri=uri, host=host, extra=ex)


def parse_apache_error(ts_br, rest, src):
    # [timestamp] [module:level] [pid] message
    ts = parse_apache_err_time(ts_br[1:-1]) if ts_br.startswith('[') else None
    m = re.match(r'^\[[^\]]*\] \[[^\]]*\] (?:\[pid \d+(?::tid \d+)?\] )?(.*)$', rest)
    msg = m.group(1) if m else rest
    src_ip = ''
    mm = re.search(r'\[client ([^\]]+)\]', msg)
    if mm:
        src_ip = mm.group(1).split(':')[0]
    return make_rec(ts, src, src_ip=src_ip, extra=';msg=' + msg[:300])


def parse_access_line(raw, src):
    """nginx proxy_safe / combined / Apache / Tomcat 通用访问日志。"""
    line = raw.rstrip('\r\n')
    if not line:
        return None
    m = RE_PROXY_SAFE.match(line)
    if m:
        ts = parse_clf_time(m.group(2))
        method, uri = m.group(3), m.group(4)
        proto = m.group(5)
        code = m.group(6)
        nb = m.group(7)
        us = m.group(8)
        us_status = m.group(9)
        rt, urt = m.group(10), m.group(11)
        ex = 'proto=%s;upstream=%s;upstream_status=%s;rt=%s;urt=%s' % (proto, us, us_status, rt, urt)
        return make_rec(ts, src, src_ip=m.group(1), method=method, uri=uri, status=code, nbytes=nb, extra=ex)
    m = RE_COMMON.match(line)
    if m:
        ts = parse_clf_time(m.group(2))
        req, code, nb = m.group(3), m.group(4), m.group(5)
        ref = m.group(6) or ''
        ua = m.group(7) or ''
        method, uri = split_req(req)
        ex = ''
        if ref:
            ex = 'referer=' + ref[:200]
        return make_rec(ts, src, src_ip=m.group(1), method=method, uri=uri, status=code, nbytes=nb, ua=ua, extra=ex)
    return None


class IisW3cParser(object):
    def __init__(self, src):
        self.src = src
        self.fields = None
        self.idx = {}

    def parse(self, raw):
        line = raw.strip('\r\n')
        if not line:
            return None
        if line.startswith('#Fields:'):
            self.fields = line[len('#Fields:'):].strip().split()
            self.idx = {n: i for i, n in enumerate(self.fields)}
            return None
        if line.startswith('#'):
            return None
        if self.fields is None:
            return None
        parts = line.split()
        if len(parts) < len(self.fields):
            return None
        g = lambda n: parts[self.idx[n]] if n in self.idx and self.idx[n] < len(parts) else ''
        d, t = g('date'), g('time')
        ts = None
        if d and t:
            try:
                ts = datetime.strptime(d + ' ' + t, '%Y-%m-%d %H:%M:%S')
                ts = _to_local_naive(ts.replace(tzinfo=timezone.utc))
            except ValueError:
                ts = None
        ua = g('cs(User-Agent)').replace('+', ' ')
        uri = g('cs-uri-stem')
        qs = g('cs-uri-query')
        if qs and qs != '-':
            uri = uri + '?' + qs
        method = g('cs-method')
        if method == '-':
            method = ''
        extra = 's-ip=%s;s-port=%s;user=%s;substatus=%s;time-taken=%s' % (
            g('s-ip'), g('s-port'), g('cs-username'), g('sc-substatus'), g('time-taken'))
        return make_rec(ts, self.src, src_ip=g('c-ip') if g('c-ip') != '-' else '',
                        method=method, uri=uri if uri != '-' else '',
                        status=g('sc-status') if g('sc-status') != '-' else '',
                        nbytes='', ua='' if ua == '-' else ua,
                        host=g('s-ip') if g('s-ip') != '-' else '', extra=extra)


# ---------------------------------------------------------------- 文件识别
def is_sample_part(fn):
    return fn.endswith('.head') or fn.endswith('.tail')


def classify(relpath, fn):
    p = relpath.replace('\\', '/').lower()
    low = fn.lower()
    if low.endswith(('.evtx', '.csv', '.json', '.md', '.txt', '.reg', '.evt')) and not (
            low.startswith('localhost_access_log') or low.startswith('access') or low.startswith('error')):
        if low.startswith(('access', 'error')) and ('.log' in low or low in ('access', 'error')):
            pass
        else:
            # 文本附件（txt/csv/md）不是 Web 日志
            return None, None
    if p.startswith('nginx/'):
        if low.startswith('access') or '.access' in low:
            return 'nginx_access', None
        if low.startswith('error') or '.error' in low:
            return 'nginx_error', None
    if p.startswith('apache/'):
        if low.startswith('access'):
            return 'apache_access', None
        if low.startswith('error'):
            return 'apache_error', None
    if p.startswith('tomcat/'):
        if low.startswith('localhost_access_log') or low.startswith('localhost.'):
            return 'tomcat_access', None
    if p.startswith('iis/'):
        if low.startswith('u_ex') and low.endswith('.log'):
            return 'iis_w3c', None
    return None, None


def collect_log_files(root):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace('\\', '/')
        if rel_dir.startswith('analysis') or rel_dir.startswith('meta') or rel_dir.startswith('evtx') \
                or rel_dir.startswith('reg') or rel_dir.startswith('persist') or rel_dir.startswith('proc') \
                or rel_dir.startswith('soc'):
            continue
        for fn in filenames:
            rel = (rel_dir + '/' + fn) if rel_dir != '.' else fn
            kind, _ = classify(rel, fn)
            if not kind:
                continue
            full = os.path.join(dirpath, fn)
            out.append((full, rel, fn, kind))
    # 有完整文件时跳过 .head/.tail 抽样件
    full_names = set(fn for (_, _, fn, _) in out if not is_sample_part(fn))
    res = []
    for full, rel, fn, kind in out:
        if is_sample_part(fn):
            base = fn[:-5]
            if base in full_names:
                continue
        res.append((full, rel, fn, kind))
    res.sort(key=lambda x: x[1])
    return res


# ---------------------------------------------------------------- 主流程
def main(argv=None):
    ap = argparse.ArgumentParser(description='应急响应日志分析器（离线，仅标准库）')
    ap.add_argument('collect_dir', help='ir_collect.ps1 的采集输出目录')
    ap.add_argument('--start', default='', help='窗口开始，如 "2026-11-26 00:00"')
    ap.add_argument('--end', default='', help='窗口结束，如 "2026-11-28 00:00"')
    ap.add_argument('--ioc', default='', help='IOC 文件（每行一个 IP/域名/URL 片段/UA 片段）')
    ap.add_argument('--out', default='', help='输出目录，默认 <采集目录>\\analysis')
    args = ap.parse_args(argv)

    root = os.path.abspath(args.collect_dir)
    if not os.path.isdir(root):
        raise SystemExit('采集目录不存在: ' + root)
    outdir = os.path.abspath(args.out) if args.out else os.path.join(root, 'analysis')
    if not os.path.isdir(outdir):
        os.makedirs(outdir)

    win_start = parse_local_arg(args.start)
    win_end = parse_local_arg(args.end)
    if win_start and win_end and win_end < win_start:
        raise SystemExit('--end 早于 --start')

    ioc_path = args.ioc
    if not ioc_path:
        cand = os.path.join(root, 'meta', 'ioc.txt')
        if os.path.isfile(cand):
            ioc_path = cand
    iocs = []
    if ioc_path and os.path.isfile(ioc_path):
        with io.open(ioc_path, 'r', encoding='utf-8-sig', errors='replace') as f:
            for ln in f:
                s = ln.strip()
                if not s or s.startswith('#'):
                    continue
                iocs.append(s)
    iocs_low = [x.lower() for x in iocs]

    files = collect_log_files(root)
    timeline_path = os.path.join(outdir, 'timeline.csv')
    f_tl = io.open(timeline_path, 'w', encoding='utf-8-sig', newline='')
    w_tl = csv.writer(f_tl)
    w_tl.writerow(['ts', 'source', 'src_ip', 'method', 'uri', 'status', 'bytes', 'ua', 'host', 'extra'])

    total = 0
    unparsed = 0
    no_ts = 0
    by_day = Counter()
    by_hour = Counter()
    by_status = Counter()
    by_method = Counter()
    by_src = Counter()
    by_uri = Counter()
    by_ua = Counter()
    by_host = Counter()
    by_source = Counter()
    bad_uris = Counter()          # 非 2xx/3xx 的 URI
    src_files = Counter()
    hits = []                     # dict
    hit_files_lines = defaultdict(set)
    start_seen = None
    end_seen = None
    # 分段（窗口内最多 6 段）
    seg_count = 6 if (win_start or win_end) else 0
    segs = None
    if (win_start and win_end):
        span = (win_end - win_start).total_seconds() / seg_count
        segs = [{'from': win_start + timedelta(seconds=span * i),
                 'to': win_start + timedelta(seconds=span * (i + 1)),
                 'count': 0, 'src': Counter(), 'err': 0, 's2': 0, 's3': 0, 's4': 0, 's5': 0} for i in range(seg_count)]

    def in_window(ts):
        if ts is None:
            return True
        if win_start and ts < win_start:
            return False
        if win_end and ts >= win_end:
            return False
        return True

    for full, rel, fn, kind in files:
        src_files[kind] += 1
        src_name = SRC_ALIAS.get(kind, kind)
        iis = IisW3cParser(src_name) if kind == 'iis_w3c' else None
        try:
            with io.open(full, 'r', encoding='utf-8-sig', errors='replace') as f:
                for lineno, raw in enumerate(f, 1):
                    rec = None
                    try:
                        if kind == 'nginx_error':
                            m = RE_NGINX_ERR.match(raw.rstrip('\r\n'))
                            if not m:
                                continue
                            rec = parse_nginx_error(None, raw.rstrip('\r\n'), src_name)
                        elif kind == 'apache_error':
                            # [Day Mon DD HH:MM:SS.fff YYYY] [module:level] [pid] msg
                            m = re.match(r'^(\[[^\]]+\])\s+(.*)$', raw.rstrip('\r\n'))
                            if not m:
                                continue
                            rec = parse_apache_error(m.group(1), m.group(2), src_name)
                        elif kind == 'iis_w3c':
                            rec = iis.parse(raw)
                        else:
                            rec = parse_access_line(raw, src_name)
                    except Exception:
                        rec = None
                    if rec is None:
                        if raw.strip() and not raw.lstrip().startswith('#'):
                            unparsed += 1
                        continue
                    ts = rec['ts']
                    if ts is None:
                        no_ts += 1
                    if not in_window(ts):
                        continue
                    total += 1
                    ts_s = fmt_ts(ts)
                    w_tl.writerow([ts_s, rec['source'], rec['src_ip'], rec['method'], rec['uri'],
                                   rec['status'], rec['bytes'], rec['ua'], rec['host'], rec['extra']])
                    if ts is not None:
                        if start_seen is None or ts < start_seen:
                            start_seen = ts
                        if end_seen is None or ts > end_seen:
                            end_seen = ts
                        by_day[ts.strftime('%Y-%m-%d')] += 1
                        by_hour[ts.strftime('%Y-%m-%d %H')] += 1
                        if segs:
                            for sg in segs:
                                if sg['from'] <= ts < sg['to']:
                                    sg['count'] += 1
                                    sg['src'][rec['src_ip']] += 1
                                    break
                    if rec['status']:
                        by_status[rec['status']] += 1
                        sc = rec['status'][0]
                        if sc in '45':
                            if rec['uri']:
                                bad_uris[rec['uri']] += 1
                        if segs and ts is not None:
                            for sg in segs:
                                if sg['from'] <= ts < sg['to']:
                                    key = {'2': 's2', '3': 's3', '4': 's4', '5': 's5'}.get(sc)
                                    if key:
                                        sg[key] += 1
                                    if sc in '45':
                                        sg['err'] += 1
                                    break
                    if rec['method']:
                        by_method[rec['method']] += 1
                    if rec['src_ip']:
                        by_src[rec['src_ip']] += 1
                    if rec['uri']:
                        by_uri[rec['uri']] += 1
                    if rec['ua']:
                        by_ua[rec['ua']] += 1
                    if rec['host']:
                        by_host[rec['host']] += 1
                    by_source[rec['source']] += 1

                    if iocs_low:
                        fields = [('src_ip', rec['src_ip']), ('method', rec['method']), ('uri', rec['uri']),
                                  ('ua', rec['ua']), ('host', rec['host']), ('extra', rec['extra'])]
                        matched = []
                        for ioc, iocl in zip(iocs, iocs_low):
                            for fname, fval in fields:
                                if fval and iocl in fval.lower():
                                    matched.append((ioc, fname))
                        if matched:
                            for ioc, fname in matched:
                                hits.append({'ts': ts_s, 'source': rec['source'], 'src_ip': rec['src_ip'],
                                             'method': rec['method'], 'uri': rec['uri'], 'status': rec['status'],
                                             'ioc': ioc, 'field': fname, 'file': rel, 'line': lineno,
                                             'prev': '', 'next': ''})
                                hit_files_lines[rel].add(lineno)
        except Exception as e:
            unparsed += 1
            sys.stderr.write('读取失败 %s: %s\n' % (rel, e))

    f_tl.close()

    # IOC 上下文：重读命中文件取前后一行
    if hits:
        ctx = {}
        byfile = defaultdict(list)
        for rel, lines in hit_files_lines.items():
            need = set()
            for ln in lines:
                need.add(ln - 1)
                need.add(ln + 1)
            byfile[rel] = need
        rel_to_full = {rel: full for (full, rel, fn, kind) in files}
        for rel, need in byfile.items():
            full = rel_to_full.get(rel)
            if not full:
                continue
            try:
                with io.open(full, 'r', encoding='utf-8-sig', errors='replace') as f:
                    for i, line in enumerate(f, 1):
                        if i in need:
                            ctx[(rel, i)] = line.rstrip('\r\n')[:500]
            except Exception:
                pass
        with io.open(os.path.join(outdir, 'hits.csv'), 'w', encoding='utf-8-sig', newline='') as fh:
            wh = csv.writer(fh)
            wh.writerow(['ts', 'source', 'src_ip', 'method', 'uri', 'status', 'ioc', 'field',
                         'prev', 'next', 'file', 'line'])
            for h in hits:
                h['prev'] = ctx.get((h['file'], h['line'] - 1), '')
                h['next'] = ctx.get((h['file'], h['line'] + 1), '')
                wh.writerow([h['ts'], h['source'], h['src_ip'], h['method'], h['uri'], h['status'],
                             h['ioc'], h['field'], h['prev'], h['next'], h['file'], h['line']])

    # ---------------- 质量信息：新鲜度 / evtx 覆盖 / 错误 / 抽样
    def read_text(path):
        try:
            with io.open(path, 'r', encoding='utf-8-sig', errors='replace') as f:
                return f.read()
        except Exception:
            return ''

    freshness = []
    fp = os.path.join(root, 'logs_freshness.csv')
    if os.path.isfile(fp):
        with io.open(fp, 'r', encoding='utf-8-sig', errors='replace') as f:
            rd = csv.reader(f)
            rows = list(rd)
        if rows:
            hdr = rows[0]
            for r in rows[1:]:
                d = dict(zip(hdr, r))
                freshness.append(d)
    summary_txt = read_text(os.path.join(root, 'summary.md'))
    proxy_lines = [ln.strip('- ').strip() for ln in summary_txt.splitlines() if '反向代理网关' in ln]

    evtx_rows = []
    ep = os.path.join(root, 'evtx_info.txt')
    if os.path.isfile(ep):
        with io.open(ep, 'r', encoding='utf-8-sig', errors='replace') as f:
            rd = csv.reader(f)
            rows = list(rd)
        if rows:
            hdr = rows[0]
            for r in rows[1:]:
                evtx_rows.append(dict(zip(hdr, r)))
    evtx_issues = [e for e in evtx_rows
                   if e.get('Status') != 'OK' or '已滚动' in (e.get('Rolled') or '')]

    err_lines = [x for x in read_text(os.path.join(root, 'errors.txt')).splitlines() if x.strip()]
    skipped_lines = [x for x in read_text(os.path.join(root, 'skipped_big.txt')).splitlines() if x.strip()]
    sampling_lines = [x for x in read_text(os.path.join(root, 'sampling.txt')).splitlines() if x.strip()]

    # NAT / 代理提示
    nat_note = ''
    if total > 0 and by_src:
        top_ip, top_cnt = by_src.most_common(1)[0]
        if top_cnt / float(total) > 0.99:
            nat_note = '单一客户端 IP %s 占 %d/%d 条（%.2f%%），疑似 NAT/代理，不能直接当作攻击源。' % (
                top_ip, top_cnt, total, 100.0 * top_cnt / total)
            if proxy_lines:
                nat_note += ' ' + proxy_lines[0]

    # ---------------- stats.json
    stats = {
        'collect_dir': root,
        'window': {'start': fmt_ts(win_start), 'end': fmt_ts(win_end)},
        'events_in_window': total,
        'events_seen_range': {'first': fmt_ts(start_seen), 'last': fmt_ts(end_seen)},
        'unparsed_lines': unparsed,
        'lines_without_ts': no_ts,
        'sources': dict(by_source),
        'source_files': dict(src_files),
        'by_day': dict(sorted(by_day.items())),
        'by_hour_top': by_hour.most_common(24),
        'by_status': dict(by_status),
        'by_method': dict(by_method),
        'top_uri': by_uri.most_common(30),
        'top_src_ip': by_src.most_common(20),
        'top_ua': [(u[:200], c) for u, c in by_ua.most_common(20)],
        'top_host': by_host.most_common(20),
        'bad_uris': bad_uris.most_common(50),
        'ioc_terms': len(iocs),
        'ioc_hits': len(hits),
        'nat_note': nat_note,
        'proxy_lines': proxy_lines,
        'freshness_rows': freshness,
        'evtx_issues': evtx_issues,
        'errors': err_lines,
        'skipped_big': skipped_lines,
        'sampling': sampling_lines,
        'segments': ([{'from': fmt_ts(s['from']), 'to': fmt_ts(s['to']), 'count': s['count'],
                       'top_src': s['src'].most_common(3), 's2': s['s2'], 's3': s['s3'],
                       's4': s['s4'], 's5': s['s5']} for s in segs] if segs else []),
    }
    with io.open(os.path.join(outdir, 'stats.json'), 'w', encoding='utf-8') as f:
        json.dump(stats, f, ensure_ascii=False, indent=2)

    # ---------------- analysis.md
    L = []
    A = L.append
    A('# 应急响应日志分析报告')
    A('')
    A('## 结论速览')
    A('- 采集目录：`%s`' % root)
    if win_start or win_end:
        A('- 分析窗口：%s ~ %s' % (fmt_ts(win_start) or '(最早)', fmt_ts(win_end) or '(最新)'))
    else:
        A('- 分析窗口：全量（未指定 --start/--end）')
    A('- 命中窗口内日志事件：**%d 条**（实际事件时间范围 %s ~ %s）' % (total, fmt_ts(start_seen) or '-', fmt_ts(end_seen) or '-'))
    if by_source:
        A('- 数据来源：' + '、'.join('%s=%d' % (k, v) for k, v in by_source.most_common()))
    else:
        A('- 数据来源：未发现可解析的 nginx/apache/tomcat/iis 访问日志（检查采集目录结构）')
    if nat_note:
        A('- **来源提示：' + nat_note + '**')
    if proxy_lines:
        for pl in proxy_lines[:3]:
            A('- 宿主摘要：' + pl)
    if iocs:
        A('- IOC 词表 %d 条，命中 **%d** 条记录%s' % (
            len(iocs), len(hits), '（详见 hits.csv）' if hits else ''))
    else:
        A('- IOC：未提供')
    A('')

    if total:
        A('## 状态码分布')
        for k in sorted(by_status, key=lambda x: (-by_status[x], x)):
            A('- %s : %d' % (k, by_status[k]))
        A('')
        A('## 按天计数')
        for k, v in sorted(by_day.items()):
            A('- %s : %d' % (k, v))
        A('')
        A('## Top 客户端 IP')
        for k, v in by_src.most_common(10):
            A('- %s : %d' % (k, v))
        A('')
        A('## Top URI')
        for k, v in by_uri.most_common(15):
            A('- %s : %d' % (k, v))
        A('')
        A('## Top User-Agent')
        for k, v in by_ua.most_common(10):
            A('- %s : %d' % (k[:160].replace('|', '\\|'), v))
        A('')
        if bad_uris:
            A('## 非 2xx/3xx URI（4xx/5xx）')
            for k, v in bad_uris.most_common(30):
                A('- %s : %d' % (k, v))
            A('')
        if segs and any(s['count'] for s in segs):
            A('## 窗口分段摘要')
            for s in segs:
                if not s['count'] and not s['err']:
                    continue
                tops = '、'.join('%s=%d' % (ip, c) for ip, c in s['src'].most_common(3))
                A('- %s ~ %s ：%d 条；4xx=%d 5xx=%d；主要来源 %s' % (
                    fmt_ts(s['from']), fmt_ts(s['to']), s['count'], s['s4'], s['s5'], tops or '-'))
            A('')
    if freshness:
        stale = [d for d in freshness if (d.get('state') or '').strip().lower() != 'active' or
                 ('停写' in (d.get('note') or '') or 'stale' in (d.get('state') or '').lower())]
        A('## 日志新鲜度（来自 logs_freshness.csv）')
        if stale:
            for d in stale[:30]:
                A('- [%s] %s （%s） %s' % (d.get('state', ''), d.get('server', '') + '/' + d.get('kind', ''),
                                           d.get('file', ''), d.get('note', '')))
            A('- 其余 %d 条为 active。' % max(0, len(freshness) - len(stale)))
        else:
            A('- 全部 %d 个日志文件状态为 active。' % len(freshness))
        A('')
    A('## 数据质量提示')
    if evtx_issues:
        for e in evtx_issues:
            A('- 事件通道 %s：Status=%s Rolled=%s（%s ~ %s），事件窗口内数据可能缺失，需上游日志补齐。' % (
                e.get('Channel', ''), e.get('Status', ''), e.get('Rolled', ''),
                e.get('OldestEvent', ''), e.get('NewestEvent', '')))
    else:
        A('- evtx 覆盖：无异常项。')
    if err_lines:
        A('- 采集器错误 %d 条（errors.txt）：%s' % (len(err_lines), err_lines[0][:200]))
    else:
        A('- 采集器错误：无。')
    if skipped_lines:
        A('- 跳过的超大 evtx %d 个（skipped_big.txt）：%s' % (len(skipped_lines), skipped_lines[0][:160]))
    if sampling_lines:
        A('- 大文件头/尾抽样 %d 个（sampling.txt）：%s' % (len(sampling_lines), sampling_lines[0][:160]))
    if no_ts:
        A('- 有 %d 行日志时间无法解析（已保留在统计但 ts 为空）。' % no_ts)
    if unparsed:
        A('- 未解析/读取失败 %d 行/文件，详见 stats.json。' % unparsed)
    if not freshness:
        A('- 未发现 logs_freshness.csv（采集器未发现 Web 日志，或未运行完整采集）。')
    A('')
    if hits:
        A('## IOC 命中（最多列 50 条，完整见 hits.csv）')
        for h in hits[:50]:
            A('- [%s] %s %s %s %s 命中 `%s`（字段 %s）' % (
                h['ts'], h['source'], h['src_ip'], h['method'], h['uri'], h['ioc'], h['field']))
        A('')
    if iocs and not hits:
        A('## IOC 命中')
        A('- 词表 %d 条均未命中时间线。' % len(iocs))
        A('')

    with io.open(os.path.join(outdir, 'analysis.md'), 'w', encoding='utf-8-sig') as f:
        f.write('\n'.join(L) + '\n')

    # ---------------- 结构化解析（注册表 hive / Amcache / 浏览器 SQLite）
    parse_extra = ''
    try:
        import ir_parse
        pr = ir_parse.run_parse(root, outdir)
        pl = ['', '## 结构化解析（ir_parse.py）',
              '- 注册表持久化项 %d 条、服务 %d 条、UserAssist %d 条、Amcache %d 条、浏览器 URL %d 条（详见同目录 reg_*.csv / amcache.csv / browser_*.csv）' % (
                  pr.get('autoruns', 0), pr.get('services', 0), pr.get('userassist', 0), pr.get('amcache', 0), pr.get('browser_urls', 0))]
        perr = pr.get('errors') or []
        if perr:
            pl.append('- 解析错误/提示 %d 条（详见 parse_summary.txt）：%s' % (len(perr), ' | '.join(perr[:5])))
        with io.open(os.path.join(outdir, 'analysis.md'), 'a', encoding='utf-8') as f:
            f.write('\n'.join(pl) + '\n')
        parse_extra = ' parse: autoruns=%d services=%d userassist=%d amcache=%d browser=%d err=%d' % (
            pr.get('autoruns', 0), pr.get('services', 0), pr.get('userassist', 0), pr.get('amcache', 0), pr.get('browser_urls', 0), len(perr))
    except Exception as e:
        parse_extra = ' parse-fail: %s' % str(e)[:200]

    # ---------------- Windows 事件文本（evtx_txt）与 Web 近期文件
    web_extra = ''
    ev_extra = ''
    try:
        import ir_evtx
        wst, wmd = ir_evtx.run_web_report(root, outdir)
        if wmd:
            with io.open(os.path.join(outdir, 'analysis.md'), 'a', encoding='utf-8') as f:
                f.write('\n## Web 根目录与近期文件（M14）\n' + '\n'.join(wmd) + '\n')
            web_extra = 'web: roots=%d recent=%d flagged=%d' % (
                wst.get('web_roots', 0), wst.get('web_recent_rows', 0), wst.get('web_flagged', 0))
    except Exception as e:
        web_extra = 'web-fail: ' + str(e)[:200]
    try:
        import ir_evtx
        evr = ir_evtx.run_evtx(root, outdir, win_start, win_end, iocs, iocs_low, fmt_ts)
        emd = evr.get('md') or []
        if emd:
            with io.open(os.path.join(outdir, 'analysis.md'), 'a', encoding='utf-8') as f:
                f.write('\n## Windows 事件日志解析（evtx_txt）\n' + '\n'.join(emd) + '\n')
        ev_extra = 'evtx: events=%d suspicious=%d ioc_hits=%d' % (
            evr.get('in_window', 0), evr.get('suspicious', 0), evr.get('ioc_hits', 0))
    except Exception as e:
        ev_extra = 'evtx-fail: ' + str(e)[:200]

    print('analyzed: files=%d events=%d hits=%d out=%s' % (len(files), total, len(hits), outdir))
    if parse_extra:
        print(parse_extra.strip())
    if web_extra:
        print(web_extra)
    if ev_extra:
        print(ev_extra)
    return 0


if __name__ == '__main__':
    sys.exit(main())
