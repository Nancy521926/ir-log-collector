# -*- coding: utf-8 -*-
"""ir_evtx.py v1.0 - 解析采集目录中的 evtx_txt/*.xml（Windows 关键事件）与 webroot_recent.csv。
仅用标准库，由 ir_analyze.py 调用。不依赖外部库。
"""
from __future__ import unicode_literals
import io
import os
import re
import json
import csv
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timedelta

TZ8 = timedelta(hours=8)
EVENT_RE = re.compile(r'<Event[\s>][\s\S]*?</Event>')
TS_RE = re.compile(r'^(?P<y>\d{4})-(?P<mo>\d{2})-(?P<d>\d{2})[T ](?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})(?:\.(?P<frac>\d+))?')

SUS_PATTERNS = [
    ('encoded', 2, re.compile(r'(-enc(odedcommand)?\b|\s-e\s+|frombase64string|base64)', re.I)),
    ('download', 2, re.compile(r'(downloadstring|downloadfile|invoke-webrequest|\biwr\s+http|curl\s+http|wget\s+http|certutil[^\r\n]*-urlcache|bitsadmin[^\r\n]*/transfer)', re.I)),
    ('exec', 2, re.compile(r'(invoke-expression|\biex\b|mshta\b|regsvr32[^\r\n]*scrobj|rundll32[^\r\n]*javascript|wscript\b|cscript\b)', re.I)),
    ('cred', 3, re.compile(r'(mimikatz|procdump|lsass|comsvcs|reg\s+save\s+hklm\\sam|vssadmin[^\r\n]*shadow)', re.I)),
    ('defense', 3, re.compile(r'(wevtutil\s+cl|fsutil[^\r\n]*usn\s+delete|sc\s+(stop|delete)|net\s+stop|netsh\s+advfirewall[^\r\n]*(off|disable)|set-mppreference[^\r\n]*disable|add-mppreference[^\r\n]*exclusion)', re.I)),
    ('persist', 2, re.compile(r'(schtasks\s+/create|sc\s+create|reg\s+add|wmic[^\r\n]*(create|call\s+create)|new-service)', re.I)),
    ('lateral', 2, re.compile(r'(psexec|wmic[^\r\n]*/node:|winrs\b|schtasks[^\r\n]*/s\s)', re.I)),
    ('account', 1, re.compile(r'(net\s+(user|localgroup|group)\s|nltest|dsquery|dsadd)', re.I)),
    ('recon', 1, re.compile(r'(whoami|ipconfig|systeminfo|tasklist|netstat|query\s+user|arp\s+-a|nslookup)', re.I)),
    ('obscure', 1, re.compile(r'(-w(indowstyle)?\s+hidden|%comspec%|cmd(\.exe)?\s*/c)', re.I)),
]
SUS_PATH = re.compile(r'(\\temp\\|\\appdata\\|\\users\\public\\|\\programdata\\|\\windows\\temp\\)', re.I)
IGNORE_KEY = ('subjectlogonid', 'subjectusersid')

PROCS_EVENTS = set(['4688', '1', '4104', '4103'])


def _ln(tag):
    if not tag:
        return ''
    if '}' in tag:
        return tag.split('}', 1)[1]
    return tag


def parse_sys_time(s):
    if not s:
        return None
    m = TS_RE.match(s.strip())
    if not m:
        return None
    try:
        us = 0
        frac = m.group('frac')
        if frac:
            us = int((frac + '000000')[:6])
        dt = datetime(int(m.group('y')), int(m.group('mo')), int(m.group('d')),
                      int(m.group('h')), int(m.group('mi')), int(m.group('s')), us)
        return dt + TZ8
    except Exception:
        return None


def default_fmt(dt):
    if dt is None:
        return ''
    return dt.strftime('%Y-%m-%d %H:%M:%S')


def _collect_leaves(el, out):
    kids = list(el)
    if not kids:
        v = (el.text or '').strip()
        if v:
            k = _ln(el.tag)
            if k in out:
                out[k + '_2'] = v
            else:
                out[k] = v
        return
    for k in kids:
        _collect_leaves(k, out)


def _parse_event_el(root):
    sysd = {}
    data = {}
    for ch in list(root):
        ln = _ln(ch.tag)
        if ln == 'System':
            for s in list(ch):
                n = _ln(s.tag)
                if n == 'Provider':
                    sysd['Provider'] = s.attrib.get('Name', '')
                elif n == 'TimeCreated':
                    sysd['TimeCreated'] = s.attrib.get('SystemTime', '')
                elif n == 'Security':
                    sysd['UserID'] = s.attrib.get('UserID', '')
                elif n == 'Correlation':
                    pass
                else:
                    sysd[n] = (s.text or '').strip()
        elif ln == 'EventData':
            i = 0
            for d in list(ch):
                if _ln(d.tag) != 'Data':
                    continue
                key = d.attrib.get('Name') or ('Data%d' % i)
                try:
                    val = ''.join(list(d.itertext()))
                except Exception:
                    val = d.text or ''
                data[key] = val.strip()
                i += 1
        elif ln == 'UserData':
            try:
                _collect_leaves(ch, data)
            except Exception:
                pass
    return {'system': sysd, 'data': data}


def _lower(d):
    out = {}
    for k, v in d.items():
        out[k.lower()] = v
    return out


def _g(dl, *names):
    for n in names:
        v = dl.get(n)
        if v and v.strip():
            return v.strip()
    return ''


def _one(s, n=500):
    return re.sub(r'\s+', ' ', s or '').strip()[:n]


def _score(text, process):
    tags = []
    score = 0
    for tag, w, rx in SUS_PATTERNS:
        if rx.search(text or ''):
            tags.append(tag)
            score += w
    if SUS_PATH.search(process or '') or SUS_PATH.search(text or ''):
        tags.append('temp-path')
        score += 2
    return score, tags


def _write_csv(path, header, rows):
    with io.open(path, 'w', encoding='utf-8-sig', newline='') as fh:
        w = csv.writer(fh)
        w.writerow(header)
        for r in rows:
            w.writerow(r)


def _read_text(path):
    try:
        with io.open(path, 'r', encoding='utf-8-sig', errors='replace') as f:
            return f.read()
    except Exception:
        return ''


def run_evtx(root, outdir, win_start=None, win_end=None, iocs=None, iocs_low=None, fmt_ts=None):
    iocs = iocs or []
    iocs_low = iocs_low or []
    fmt = fmt_ts or default_fmt
    src_dir = os.path.join(root, 'evtx_txt')
    res = {'present': os.path.isdir(src_dir), 'files': 0, 'events': 0, 'in_window': 0,
           'suspicious': 0, 'ioc_hits': 0, 'by_channel': {}, 'by_event': {},
           'parse_errors': 0, 'md': [], 'timeline_truncated': False}
    if not os.path.isdir(src_dir):
        res['md'] = ['- 未发现 evtx_txt 目录（旧版采集器或 M15 未执行）。']
        try:
            with io.open(os.path.join(outdir, 'evtx_stats.json'), 'w', encoding='utf-8') as f:
                json.dump(res, f, ensure_ascii=False, indent=2)
        except Exception:
            pass
        return res

    tl_rows = []
    sus_rows = []
    hit_rows = []
    by_chan = Counter()
    by_ev = Counter()
    files = 0
    total_events = 0
    in_win = 0
    parse_err = 0
    ev_success = 0
    ev_fail = 0
    rdp_cnt = 0
    rdp_ip = Counter()
    fail_user = Counter()
    fail_ip = Counter()
    user_new = []
    svc_new = []
    log_clear = 0
    ps_events = 0
    sus_by_tag = Counter()
    hit_total = 0
    MAX_TL = 60000

    names = sorted([x for x in os.listdir(src_dir) if x.lower().endswith('.xml')])
    for fn in names:
        fp = os.path.join(src_dir, fn)
        files += 1
        text = _read_text(fp)
        if not text.strip():
            continue
        try:
            wrapped = '<Events>' + text.lstrip('\ufeff') + '</Events>'
            broot = ET.fromstring(wrapped)
            els = [c for c in list(broot) if _ln(c.tag) == 'Event']
            evs = []
            for el in els:
                try:
                    evs.append(_parse_event_el(el))
                except Exception:
                    parse_err += 1
        except Exception:
            evs = []
            for m in EVENT_RE.finditer(text):
                try:
                    evs.append(_parse_event_el(ET.fromstring(m.group(0))))
                except Exception:
                    parse_err += 1
        stem = fn[:-4]
        for ev in evs:
            total_events += 1
            sysd = ev['system']
            data = ev['data']
            dl = _lower(data)
            ts = parse_sys_time(sysd.get('TimeCreated', ''))
            if ts is not None:
                if win_start and ts < win_start:
                    continue
                if win_end and ts >= win_end:
                    continue
            in_win += 1
            chan = sysd.get('Channel', '') or stem
            ev_id = str(sysd.get('EventID', '')).strip()
            prov = sysd.get('Provider', '')
            if ev_id in ('4104', '4103'):
                _sb = _g(dl, 'scriptblocktext', 'scriptblock', 'commandline', 'payload')
                if ('ir_collect' in _sb.lower()) or ('轻量化应急响应日志提取器' in _sb) or ('IR Collect v' in _sb):
                    continue
            ts_s = fmt(ts)
            user = ''
            src_ip = ''
            ltype = ''
            process = ''
            cmdline = ''
            detail = ''
            suspicious = False
            score = 0
            tags = []
            rdp_like = False
            if ev_id == '4624':
                user = _g(dl, 'targetusername', 'subjectusername')
                ltype = _g(dl, 'logontype')
                ip = _g(dl, 'ipaddress')
                if ip in ('-', '::1', '127.0.0.1', '0.0.0.0'):
                    ip = ''
                src_ip = ip
                ev_success += 1
                if ltype == '10':
                    rdp_cnt += 1
                    if ip:
                        rdp_ip[ip] += 1
                    rdp_like = True
                detail = '登录成功 Type=%s 用户=%s IP=%s 工作站=%s' % (ltype, user, ip, _g(dl, 'workstationname'))
            elif ev_id == '4625':
                user = _g(dl, 'targetusername', 'subjectusername')
                ltype = _g(dl, 'logontype')
                ip = _g(dl, 'ipaddress')
                if ip in ('-', '::1'):
                    ip = ''
                src_ip = ip
                ev_fail += 1
                fail_user[user or '(empty)'] += 1
                if ip:
                    fail_ip[ip] += 1
                detail = '登录失败 Type=%s 用户=%s IP=%s 原因=%s/%s' % (
                    ltype, user, ip, _g(dl, 'substatus'), _g(dl, 'failuretermination'))
            elif ev_id == '4648':
                user = _g(dl, 'subjectusername')
                src_ip = _g(dl, 'ipaddress')
                detail = '显式凭据登录 目标用户=%s 目标服务器=%s' % (_g(dl, 'targetusername'), _g(dl, 'targetservername'))
            elif ev_id == '4672':
                user = _g(dl, 'subjectusername')
                detail = '特殊权限分配 用户=%s' % user
            elif ev_id == '4688':
                user = _g(dl, 'subjectusername')
                process = _g(dl, 'newprocessname')
                cmdline = _g(dl, 'commandline', 'processcommandline')
                parent = _g(dl, 'parentprocessname', 'parentimage')
                detail = '进程创建 父进程=%s 命令行=%s' % (parent, cmdline)
                suspicious = True
            elif ev_id == '4104':
                ps_events += 1
                user = ''
                process = ''
                script = _g(dl, 'scriptblocktext', 'scriptblock')
                cmdline = script
                detail = 'PowerShell ScriptBlock: ' + script
                suspicious = True
            elif ev_id == '4103':
                ps_events += 1
                user = _g(dl, 'user', 'username')
                process = _g(dl, 'path', 'scriptname')
                cmdline = _g(dl, 'commandline', 'payload')
                detail = 'PowerShell 模块日志: ' + cmdline
                suspicious = True
            elif ev_id == '7045':
                user = _g(dl, 'accountname')
                process = _g(dl, 'imagepath')
                svc = _g(dl, 'servicename')
                cmdline = process
                detail = '新服务 名称=%s 路径=%s 类型=%s 启动=%s 账户=%s' % (
                    svc, process, _g(dl, 'servicetype'), _g(dl, 'starttype'), user)
                if len(svc_new) < 30:
                    svc_new.append((ts_s, svc, process))
                suspicious = True
                tags = ['new-service']
                score = 2
                if SUS_PATH.search(process or ''):
                    tags.append('temp-path')
                    score += 2
            elif ev_id == '7040':
                detail = '服务启动类型变更 服务=%s %s -> %s' % (
                    _g(dl, 'servicename'), _g(dl, 'param1', 'oldstarttype'), _g(dl, 'param2', 'newstarttype'))
            elif ev_id in ('1102',):
                user = _g(dl, 'subjectusername')
                log_clear += 1
                detail = '安全日志被清空 用户=%s' % user
                suspicious = True
                tags = ['log-clear']
                score = 5
            elif ev_id in ('104',) and ('System' in chan or stem == 'System'):
                user = _g(dl, 'subjectusername')
                log_clear += 1
                detail = '系统日志被清空'
                suspicious = True
                tags = ['log-clear']
                score = 4
            elif ev_id in ('4720', '4722', '4723', '4724', '4725', '4726', '4728', '4732', '4756', '4757', '4738', '4740'):
                user = _g(dl, 'targetusername', 'membername')
                sub = _g(dl, 'subjectusername')
                detail = '账户/组变更 目标=%s 操作者=%s' % (user, sub)
                if ev_id == '4720':
                    if len(user_new) < 30:
                        user_new.append((ts_s, user, sub))
                    suspicious = True
                    tags = ['account-create']
                    score = 3
            elif ev_id in ('4697',):
                user = _g(dl, 'subjectusername')
                process = _g(dl, 'servicefilename', 'param2')
                detail = '服务安装 服务=%s 路径=%s' % (_g(dl, 'servicename', 'param1'), process)
                suspicious = True
                tags = ['service-install']
                score = 3
            elif ev_id in ('4698', '4702'):
                user = _g(dl, 'subjectusername')
                detail = '计划任务创建/更新 任务=%s' % _g(dl, 'taskname')
                suspicious = True
                tags = ['task-create']
                score = 2
            elif ev_id in ('106',) and 'TaskScheduler' in chan:
                user = _g(dl, 'usercontext', 'username')
                detail = '计划任务已注册 任务=%s 路径=%s' % (_g(dl, 'taskname'), _g(dl, 'path'))
            elif ev_id in ('21', '24', '25') and 'TerminalServices' in chan:
                user = _g(dl, 'user')
                ip = _g(dl, 'address')
                if ip in ('-', 'LOCAL', '::1'):
                    ip = ''
                src_ip = ip
                detail = 'RDP 会话事件 %s 用户=%s 地址=%s' % (ev_id, user, ip)
            elif ev_id in ('1149',) and 'TerminalServices' in chan:
                user = _g(dl, 'user')
                ip = _g(dl, 'address', 'ipaddress')
                src_ip = ip if ip not in ('-',) else ''
                detail = 'RDP 连接 %s 用户=%s 地址=%s' % (ev_id, user, ip)
            elif ev_id == '1' and ('Sysmon' in chan or 'Sysmon' in stem):
                user = _g(dl, 'user')
                process = _g(dl, 'image')
                cmdline = _g(dl, 'commandline')
                parent = _g(dl, 'parentimage')
                detail = 'Sysmon 进程创建 父=%s 命令行=%s' % (parent, cmdline)
                suspicious = True
            elif ev_id == '3' and ('Sysmon' in chan or 'Sysmon' in stem):
                process = _g(dl, 'image')
                src_ip = _g(dl, 'destinationip')
                detail = 'Sysmon 网络连接 %s:%s 进程=%s 源=%s' % (
                    src_ip, _g(dl, 'destinationport'), process, _g(dl, 'sourceip'))
            elif ev_id == '11' and ('Sysmon' in chan or 'Sysmon' in stem):
                process = _g(dl, 'image')
                detail = 'Sysmon 文件创建 %s 进程=%s' % (_g(dl, 'targetfilename'), process)
            elif ev_id == '22' and ('Sysmon' in chan or 'Sysmon' in stem):
                process = _g(dl, 'image')
                detail = 'Sysmon DNS 查询 %s -> %s' % (_g(dl, 'queryname'), _g(dl, 'queryresults'))
            elif ev_id in ('91', '168') and 'WinRM' in chan:
                user = _g(dl, 'username', 'user')
                detail = 'WinRM 事件 %s 用户=%s 数据=%s' % (ev_id, user, _one(json.dumps(dl, ensure_ascii=False), 200))
            else:
                # 其他事件：只保留摘要
                bits = []
                for k, v in dl.items():
                    if k in IGNORE_KEY or not v:
                        continue
                    bits.append('%s=%s' % (k, _one(v, 80)))
                    if len(bits) >= 8:
                        break
                detail = ' '.join(bits)

            by_chan[chan] += 1
            by_ev[str(chan) + '/' + ev_id] += 1
            if len(tl_rows) < MAX_TL:
                tl_rows.append([ts_s, chan, ev_id, prov, user, src_ip, ltype, process, _one(detail, 500)])

            # 可疑评分
            if suspicious and not tags:
                sc_text = cmdline or detail
                score, tags = _score(sc_text, process)
                if ev_id == '4104' and score == 0:
                    score, tags = _score(detail, '')
            if suspicious and score >= 2:
                for t in tags:
                    sus_by_tag[t] += 1
                if len(sus_rows) < 5000:
                    sus_rows.append([ts_s, chan, ev_id, user, src_ip, process,
                                     _one(cmdline or detail, 1000), str(score), ';'.join(tags), fn])

            # IOC
            if iocs_low:
                items = []
                for k, v in dl.items():
                    if v:
                        items.append((k, v))
                items.append(('provider', prov))
                if user:
                    items.append(('user', user))
                if src_ip:
                    items.append(('ip', src_ip))
                seen = set()
                for ioc, iocl in zip(iocs, iocs_low):
                    for fk, fv in items:
                        if iocl in fv.lower():
                            hit_total += 1
                            if len(hit_rows) < 2000:
                                key = (ioc, fk, fv[:120])
                                if key in seen:
                                    continue
                                seen.add(key)
                                hit_rows.append([ts_s, chan, ev_id, user or src_ip, ioc, fk,
                                                 _one(fv, 300), fn])

    _write_csv(os.path.join(outdir, 'evtx_timeline.csv'),
               ['ts', 'channel', 'event_id', 'provider', 'user', 'src_ip', 'logon_type', 'process', 'detail'],
               tl_rows)
    _write_csv(os.path.join(outdir, 'evtx_suspicious.csv'),
               ['ts', 'channel', 'event_id', 'user', 'src_ip', 'process', 'cmdline', 'score', 'tags', 'file'],
               sus_rows)
    _write_csv(os.path.join(outdir, 'evtx_hits.csv'),
               ['ts', 'channel', 'event_id', 'user', 'ioc', 'field', 'excerpt', 'file'],
               hit_rows)

    res.update({'files': files, 'events': total_events, 'in_window': in_win,
                'suspicious': len(sus_rows), 'ioc_hits': hit_total,
                'by_channel': dict(by_chan), 'by_event': dict(by_ev),
                'parse_errors': parse_err, 'success_logons': ev_success,
                'failed_logons': ev_fail, 'rdp_logons': rdp_cnt, 'new_services': len(svc_new),
                'new_users': len(user_new), 'log_clear': log_clear,
                'ps_events': ps_events, 'sus_by_tag': dict(sus_by_tag),
                'timeline_rows': len(tl_rows), 'timeline_truncated': in_win > len(tl_rows)})
    try:
        with io.open(os.path.join(outdir, 'evtx_stats.json'), 'w', encoding='utf-8') as f:
            json.dump(res, f, ensure_ascii=False, indent=2, default=lambda o: list(o))
    except Exception:
        pass

    md = []
    if files == 0:
        md.append('- evtx_txt 目录为空（M15 未导出事件文本）。')
    else:
        md.append('- 解析 evtx 文本文件 **%d** 个，事件总数 %d，时间窗内 **%d** 条（窗口外已跳过），解析失败 %d 条。' % (
            files, total_events, in_win, parse_err))
    if by_chan:
        md.append('- 通道覆盖：' + '、'.join('%s=%d' % (k, v) for k, v in by_chan.most_common()))
    if by_ev:
        md.append('- 事件 ID Top 12：' + '、'.join('%s=%d' % (k, v) for k, v in by_ev.most_common(12)))
    if ev_success or ev_fail:
        rdp_txt = ''
        if rdp_cnt:
            rdp_txt = '（其中 RDP Type10 %d 条，来源 Top3：%s）' % (
                rdp_cnt, '、'.join('%s=%d' % (k, v) for k, v in rdp_ip.most_common(3)) or '-')
        md.append('- 登录：4624 成功 **%d** 条%s；4625 失败 **%d** 条（失败用户 Top3：%s；来源 Top3：%s）' % (
            ev_success, rdp_txt, ev_fail,
            '、'.join('%s=%d' % (k, v) for k, v in fail_user.most_common(3)) or '-',
            '、'.join('%s=%d' % (k, v) for k, v in fail_ip.most_common(3)) or '-'))
    if svc_new:
        md.append('- 新增服务 7045：**%d** 条（最近：%s）' % (
            len(svc_new), ' | '.join('%s %s -> %s' % (_one(a, 19), b, _one(c, 120)) for a, b, c in svc_new[:5])))
    else:
        md.append('- 新增服务 7045：0 条。')
    if user_new:
        md.append('- 新建用户 4720：**%d** 条（%s）' % (
            len(user_new), '、'.join('%s %s' % (a, b) for a, b, c in user_new[:5])))
    md.append('- 日志清空（1102/104）：**%d** 条；PowerShell 脚本事件 4104/4103：%d 条。' % (log_clear, ps_events))
    if sus_rows:
        md.append('- 可疑进程/脚本/关键变更 **%d** 条（详见 evtx_suspicious.csv；标签：%s）' % (
            len(sus_rows), '、'.join('%s=%d' % (k, v) for k, v in sus_by_tag.most_common())))
        for r in sus_rows[:8]:
            md.append('  - [%s] %s/%s 用户=%s 分=%s 标签=%s：%s' % (
                r[0], r[1], r[2], r[3] or '-', r[7], r[8] or '-', _one(r[6], 160).replace('|', '\\|')))
    else:
        md.append('- 未发现达到阈值的可疑进程/脚本事件。')
    if iocs_low:
        md.append('- IOC 命中：**%d** 条（详见 evtx_hits.csv）%s' % (
            hit_total, '：' + '、'.join('%s=%s' % (r[4], r[0]) for r in hit_rows[:5]) if hit_rows else ''))
    if res['timeline_truncated']:
        md.append('- evtx_timeline.csv 已截断至 %d 行，完整统计见 evtx_stats.json。' % MAX_TL)
    res['md'] = md
    return res


def run_web_report(root, outdir):
    """读取 webroot_recent.csv 与 meta/web_paths.txt，返回 md 行与统计。"""
    md = []
    st = {'web_recent_rows': 0, 'web_flagged': 0, 'web_roots': 0, 'web_logs_copied': 0}
    rows = []
    p = os.path.join(root, 'webroot_recent.csv')
    if os.path.isfile(p):
        try:
            with io.open(p, 'r', encoding='utf-8-sig', errors='replace') as fh:
                rd = csv.reader(fh)
                allr = list(rd)
            if allr:
                hdr = allr[0]
                for r in allr[1:]:
                    if len(r) >= len(hdr):
                        rows.append(dict(zip(hdr, r)))
        except Exception:
            pass
    st['web_recent_rows'] = len(rows)
    flagged = [r for r in rows if (r.get('Flag') or '') and (r.get('Flag') or '') != 'RECENT']
    st['web_flagged'] = len(flagged)
    wp = _read_text(os.path.join(root, 'meta', 'web_paths.txt'))
    roots = [ln for ln in wp.splitlines() if ln.startswith('ROOT ')]
    copied = [ln for ln in wp.splitlines() if ln.startswith('COPIED_LOG ')]
    missing = [ln for ln in wp.splitlines() if ln.startswith('LOG_UNRESOLVED ') or ln.startswith('LOG_MISSING ')]
    st['web_roots'] = len(roots)
    st['web_logs_copied'] = len(copied)
    if not os.path.isfile(p) and not wp.strip():
        md.append('- 未发现 webroot_recent.csv / meta/web_paths.txt。')
        return st, md
    md.append('- Web 根目录 **%d** 个；时间窗内近期 Web 文件 **%d** 个，其中带可疑标记 **%d** 个（详见 webroot_recent.csv）。' % (
        len(roots), len(rows), len(flagged)))
    if copied:
        md.append('- 从配置发现的额外日志路径采集 %d 个（meta/web_paths.txt）。' % len(copied))
    if missing:
        md.append('- 配置中发现但无法定位/拷贝的日志路径 %d 条（meta/web_paths.txt）。' % len(missing))
    for r in flagged[:12]:
        md.append('  - [%s] %s （%s，%s 字节，%s）%s' % (
            r.get('Flag', ''), r.get('RelPath', '').replace('|', '\\|'), r.get('Server', ''),
            r.get('Size', ''), r.get('Mtime', ''), (' sha256=' + r.get('Sha256', '')[:16]) if r.get('Sha256') else ''))
    if not flagged and rows:
        md.append('  - 均为时间窗内普通近期变更（Flag=RECENT），未见敏感文件名/双扩展名。')
    return st, md
