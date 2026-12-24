# -*- coding: utf-8 -*-
"""ir_analyze.py 验收：mock 样本 现场特征 + 时间线对齐 + IOC + 分段 + 质量提示"""
import csv
import io
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import make_mock  # noqa

def read_csv(path):
    with io.open(path, 'r', encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))

def main():
    mock = os.path.join(HERE, 'mock_collect')
    make_mock.build(mock)
    out = os.path.join(HERE, 'mock_analysis')
    py = sys.executable
    r = subprocess.run([py, os.path.join(ROOT, 'ir_analyze.py'), mock,
                        '--start', '2026-11-26 00:00', '--end', '2026-11-28 00:00',
                        '--ioc', os.path.join(mock, 'meta', 'ioc.txt'), '--out', out],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(r.stdout.decode('utf-8', 'replace').encode('ascii', 'backslashreplace').decode('ascii').strip())
    assert r.returncode == 0, 'analyzer exit code %d' % r.returncode
    rows = read_csv(os.path.join(out, 'timeline.csv'))
    # 期望窗口内：nginx access 5 + nginx error 2 + tomcat 1 + iis 1 = 9
    assert len(rows) == 9, 'timeline rows=%d (expected 9)' % len(rows)
    srcs = [x['source'] for x in rows]
    assert srcs.count('nginx.access') == 5, srcs
    assert srcs.count('nginx.error') == 2, srcs
    assert srcs.count('tomcat.access') == 1, srcs
    assert srcs.count('iis.w3c') == 1, srcs
    # 窗口外（11-29 access / 11-28 00:00 error）不进时间线
    uris = [x['uri'] for x in rows]
    assert '/out-of-window' not in uris and '/later' not in uris, uris
    # 现场特征：error.log 中 client 192.0.2.2 的 403 forbidden 进时间线且 IP/uri 对齐
    hit403 = [x for x in rows if x['source'] == 'nginx.error' and 'access forbidden' in x['extra']]
    assert len(hit403) == 1 and hit403[0]['src_ip'] == '192.0.2.2', hit403
    assert '/app/login_submit.php' in hit403[0]['uri'], hit403[0]
    assert '203.0.113.24:8181' in hit403[0]['host'], hit403[0]
    # upstream 解析
    ups = [x for x in rows if 'upstream=http://198.51.100.24:8085/app/login_submit.php' in x['extra']]
    assert len(ups) == 1, ups
    # proxy_safe 字段
    p = [x for x in rows if x['source'] == 'nginx.access' and x['status'] == '502'][0]
    assert 'upstream_status=502' in p['extra'] and 'upstream=198.51.100.24:8085' in p['extra'], p
    # IIS 字段（UTC 02:00 → UTC+8 10:00）与 UA 解 + 号
    iis = [x for x in rows if x['source'] == 'iis.w3c'][0]
    assert iis['ts'] == '2026-11-26 10:00:00', iis
    assert iis['method'] == 'GET' and iis['status'] == '500' and 'Evil-Agent' in iis['ua'], iis
    # Tomcat
    tc = [x for x in rows if x['source'] == 'tomcat.access'][0]
    assert tc['uri'] == '/manager/html' and tc['status'] == '403' and 'Evil-Tool' in tc['ua'], tc
    # IOC hits：192.0.2.2 命中 9 行 × 1 个字段 = 9，evil-scan 1，Evil-Agent 1
    hits = read_csv(os.path.join(out, 'hits.csv'))
    assert len(hits) >= 10, len(hits)
    assert any(h['ioc'] == 'evil-scan' and h['field'] == 'uri' for h in hits), hits
    assert any(h['ioc'] == 'Evil-Agent' and h['field'] == 'ua' for h in hits), hits
    # 分析报告
    md = io.open(os.path.join(out, 'analysis.md'), 'r', encoding='utf-8-sig').read()
    for kw in ['192.0.2.2', '/app/login_submit.php', '反向代理网关', 'stopped',
               '已滚动', 'IOC', '窗口分段摘要']:
        assert kw in md, 'analysis.md 缺少: ' + kw
    assert '403' in md and '502' in md
    # ---- v1.5: evtx_txt 解析 + webroot_recent
    et = read_csv(os.path.join(out, 'evtx_timeline.csv'))
    assert len(et) == 6, 'evtx_timeline rows=%d (expected 6)' % len(et)
    assert any(x['event_id'] == '4624' and x['src_ip'] == '203.0.113.9' and x['logon_type'] == '10' for x in et), et
    assert not any(x['src_ip'] == '203.0.113.99' for x in et), 'out-of-window evtx leaked'
    es = read_csv(os.path.join(out, 'evtx_suspicious.csv'))
    eids = set(x['event_id'] for x in es)
    assert '4688' in eids and '4104' in eids and '7045' in eids and '1102' in eids, eids
    eh = read_csv(os.path.join(out, 'evtx_hits.csv'))
    assert any(h['ioc'] == '203.0.113.9' for h in eh), eh
    assert any(h['ioc'] == '198.51.100.7' for h in eh), eh
    assert 'Windows 事件日志解析' in md and '7045' in md and '203.0.113.9' in md, 'analysis.md 缺少 evtx 小节'
    assert 'Web 根目录与近期文件' in md and 'shell.aspx' in md, 'analysis.md 缺少 web 小节'
    assert 'evtx: events=6' in r.stdout.decode('utf-8', 'replace'), r.stdout
    print('TEST_ANALYZE OK: rows=%d hits=%d' % (len(rows), len(hits)))

if __name__ == '__main__':
    main()
