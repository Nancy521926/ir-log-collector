#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ir_analyze_linux.py — Linux 应急响应离线分析器（Python3 标准库，无第三方依赖）

用法:
  python3 ir_analyze_linux.py <采集目录> [--start "YYYY-MM-DD HH:MM"] [--end "..."] [--ioc ioc.txt] [--out <采集目录>/analysis]

输出（默认 <采集目录>/analysis）:
  analysis.md    中文分析报告
  timeline.csv   事件时间线（time,epoch,source,kind,sev,user,ip,summary）
  ioc_hits.csv   IOC 命中（time,file,line_no,indicator,line）
"""
import argparse
import csv
import json
import os
import re
import sys
import tarfile
import tempfile
import time
from collections import Counter

VERSION = "1.1"
MAX_EVENTS = 200000
MAX_IOC_HITS = 5000
MAX_FILE_MB = 300

MONTHS = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
          "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}

RE_ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})")
RE_SLASH = re.compile(r"^(\d{4})/(\d{2})/(\d{2})[ T](\d{2}):(\d{2}):(\d{2})")
RE_SYSLOG = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})")
RE_WEBTS = re.compile(r"\[(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})")
RE_TOMCAT = re.compile(r"^(\d{2})-([A-Za-z]{3})-(\d{4}) (\d{2}):(\d{2}):(\d{2})")
RE_AUDITTS = re.compile(r"audit\((\d{9,})(?:\.\d+)?:")

RE_SSH_OK = re.compile(r"Accepted (\S+) for (\S+) from (\S+)")
RE_SSH_FAIL = re.compile(r"Failed (\S+) for (?:invalid user )?(\S+) from (\S+)")
RE_SSH_INVALID = re.compile(r"Invalid user (\S+) from (\S+)")
RE_SUDO = re.compile(r"sudo(?:\[\d+\])?: (\S+) : .*?COMMAND=(.*)")
RE_SSH_OPEN = re.compile(r"session opened for user (\S+)")
RE_WEB_ACCESS = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?')
RE_NGINX_ERR = re.compile(r"\[(error|crit|alert|emerg|warn|notice)\]")
RE_CLIENT = re.compile(r"client: ([0-9a-fA-F:.]+)")
RE_AUDIT_TYPE = re.compile(r"type=(\S+)")
RE_AUDIT_EXE = re.compile(r'\bexe="?([^"\s]+)"?')
RE_INTEREST = re.compile(r"(?i)\b(error|fail(?:ed|ure)?|denied|refused|segfault|oom|panic|killed|"
                         r"unauthorized|invalid|critical|alert|emerg|warning|fail2ban|banned|blocked|"
                         r"new user|useradd|usermod|passwd|visudo|sudo)\b")
RE_SUSP = re.compile(r"(?i)(\.\./|%2e%2e|/etc/passwd|/etc/shadow|/bin/sh|/bin/bash|cmd=|exec=|base64|"
                     r"union(?:\s|\+|%20)+select|sleep\(|<script|%3cscript|/\.env|/\.git|eval\(|"
                     r"whoami|wget\s+http|curl\s+http|/proc/self|nc\s+-e|powershell|/shell\b)")


def log(msg):
    sys.stderr.write(msg + "\n")


def parse_date_arg(s):
    s = s.strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return int(time.mktime(time.strptime(s, fmt)))
        except ValueError:
            continue
    raise ValueError("invalid time: %s (use YYYY-MM-DD HH:MM[:SS])" % s)


def _ep(y, mo, d, h, mi, se):
    try:
        return int(time.mktime((y, mo, d, h, mi, se, 0, 0, -1)))
    except (ValueError, OverflowError):
        return None


def parse_ts(line, ref):
    m = RE_ISO.match(line)
    if m:
        return _ep(*map(int, m.groups()))
    m = RE_AUDITTS.search(line)
    if m:
        return int(m.group(1))
    m = RE_SLASH.match(line)
    if m:
        return _ep(*map(int, m.groups()))
    m = RE_SYSLOG.match(line)
    if m:
        mo = MONTHS.get(m.group(1).lower())
        if mo:
            day, h, mi, se = int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5))
            best = None
            ry = int(time.localtime(ref).tm_year)
            for y in (ry - 1, ry, ry + 1):
                t = _ep(y, mo, day, h, mi, se)
                if t is not None and (best is None or abs(t - ref) < abs(best - ref)):
                    best = t
            return best
    m = RE_TOMCAT.match(line)
    if m:
        mo = MONTHS.get(m.group(2).lower())
        if mo:
            return _ep(int(m.group(3)), mo, int(m.group(1)), int(m.group(4)), int(m.group(5)), int(m.group(6)))
    m = RE_WEBTS.search(line)
    if m:
        mo = MONTHS.get(m.group(2).lower())
        if mo:
            return _ep(int(m.group(3)), mo, int(m.group(1)), int(m.group(4)), int(m.group(5)), int(m.group(6)))
    return None


def fmt_ts(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else ""


def classify(rel):
    low = rel.lower().replace("\\", "/")
    b = os.path.basename(low)
    if "/journal/" in low or b.startswith("journal"):
        return "journal"
    if "wtmp" in b or "btmp" in b or "lastlog" in b:
        return "login"
    if b in ("auth.log", "secure", "secure.log") or "auth" in b:
        return "auth"
    if any(k in low for k in ("nginx", "apache", "httpd", "tomcat")):
        if "error" in b:
            return "web_error"
        if "access" in b:
            return "web_access"
        return "web_other"
    if "wwwlogs" in low:
        if "error" in b:
            return "web_error"
        return "web_access"
    if "access" in b and b.endswith((".log", ".txt", "_log")):
        return "web_access"
    if b.endswith(("error.log", "error_log", "error.txt")):
        return "web_error"
    if "cron" in b:
        return "cron"
    if "audit" in low:
        return "audit"
    if b in ("syslog", "messages", "kern.log", "daemon.log", "debug", "ufw.log", "fail2ban.log") or "fail2ban" in b:
        return "sys"
    if "dmesg" in b:
        return "sys"
    if any(k in b for k in ("dpkg", "yum", "dnf")):
        return "pkg"
    return "other"


class Analyzer(object):
    def __init__(self, root, start, end, ioc_file, out_dir, archive_dir=None, no_archive=False):
        self.root = os.path.abspath(root)
        self.start = start
        self.end = end
        self.ioc_file = ioc_file
        self.out_dir = os.path.abspath(out_dir)
        self.archive_dir = archive_dir
        self.no_archive = no_archive
        self.ref = int((start + end) // 2) if (start is not None and end is not None) else int(time.time())
        self.events = []
        self.hits = []
        self.files_scanned = 0
        self.by_kind = Counter()
        self.by_sev = Counter()
        self.auth_fail_user = Counter()
        self.auth_fail_ip = Counter()
        self.auth_ok_user = Counter()
        self.auth_ok_ip = Counter()
        self.web_ip = Counter()
        self.web_status = Counter()
        self.web_susp = Counter()
        self.web_err = Counter()
        self.sudo_cmds = []
        self.audit_types = Counter()
        self.iocs = []
        self.ioc_re = None

    # ---------- IOC ----------
    def load_iocs(self):
        path = self.ioc_file
        if not path:
            cand = os.path.join(self.root, "meta", "ioc.txt")
            if os.path.exists(cand) and os.path.getsize(cand) > 0:
                path = cand
        if not path or not os.path.exists(path):
            return
        seen = []
        s = set()
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                x = line.strip()
                if not x or x.startswith("#"):
                    continue
                lx = x.lower()
                if lx in s:
                    continue
                s.add(lx)
                seen.append(x)
                if len(seen) >= 500:
                    break
        self.iocs = seen
        if seen:
            self.ioc_re = re.compile("|".join(re.escape(x) for x in sorted(seen, key=len, reverse=True)), re.I)

    def scan_text_for_ioc(self, path, rel):
        if not self.ioc_re or len(self.hits) >= MAX_IOC_HITS:
            return
        try:
            if os.path.getsize(path) > 50 * 1024 * 1024:
                return
            with open(path, "rb") as fb:
                head = fb.read(4096)
            if b"\x00" in head:
                return
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for no, line in enumerate(f, 1):
                    m = self.ioc_re.search(line)
                    if not m:
                        continue
                    line = line.rstrip("\r\n")
                    ts = parse_ts(line, self.ref)
                    self.hits.append((fmt_ts(ts), rel, no, m.group(0), line[:300]))
                    if len(self.hits) >= MAX_IOC_HITS:
                        return
        except OSError as e:
            log("warn: read ioc %s: %s" % (rel, e))

    # ---------- events ----------
    def in_window(self, ts):
        if self.start is not None and ts < self.start:
            return False
        if self.end is not None and ts > self.end:
            return False
        return True

    def add(self, ts, rel, kind, sev, user, ip, summary):
        if ts is None or not self.in_window(ts):
            return
        if len(self.events) >= MAX_EVENTS:
            return
        summary = (summary or "").replace("\r", " ").replace("\n", " ").strip()[:300]
        self.events.append((ts, fmt_ts(ts), rel, kind, sev, user or "", ip or "", summary))
        self.by_kind[kind] += 1
        self.by_sev[sev] += 1

    def handle_auth(self, line, ts, rel):
        m = RE_SSH_OK.search(line)
        if m:
            user, ip = m.group(2), m.group(3)
            self.auth_ok_user[user] += 1
            self.auth_ok_ip[ip] += 1
            self.add(ts, rel, "auth_ok", "low", user, ip, "SSH 登录成功(%s): %s@%s" % (m.group(1), user, ip))
            return
        m = RE_SSH_FAIL.search(line)
        if m:
            user, ip = m.group(2), m.group(3)
            self.auth_fail_user[user] += 1
            self.auth_fail_ip[ip] += 1
            self.add(ts, rel, "auth_fail", "medium", user, ip, "SSH 登录失败: %s@%s" % (user, ip))
            return
        m = RE_SSH_INVALID.search(line)
        if m:
            user, ip = m.group(1), m.group(2)
            self.auth_fail_user[user] += 1
            self.auth_fail_ip[ip] += 1
            self.add(ts, rel, "auth_fail", "medium", user, ip, "SSH 非法用户尝试: %s@%s" % (user, ip))
            return
        m = RE_SUDO.search(line)
        if m:
            user, cmd = m.group(1), m.group(2).strip()
            self.sudo_cmds.append((fmt_ts(ts), user, cmd[:300]))
            self.add(ts, rel, "sudo", "high" if RE_SUSP.search(cmd) else "medium", user, "", "sudo: " + cmd)
            return
        m = RE_SSH_OPEN.search(line)
        if m:
            self.add(ts, rel, "session", "low", m.group(1), "", "会话打开: " + line.strip()[:200])
            return
        if "authentication failure" in line.lower():
            mu = re.search(r"user=(\S+)", line)
            mr = re.search(r"rhost=(\S+)", line)
            self.auth_fail_user[mu.group(1) if mu else "?"] += 1
            if mr:
                self.auth_fail_ip[mr.group(1)] += 1
            self.add(ts, rel, "auth_fail", "medium", mu.group(1) if mu else "", mr.group(1) if mr else "", line.strip()[:250])

    def handle_web(self, line, ts, rel, cls):
        if cls == "web_access":
            m = RE_WEB_ACCESS.match(line)
            if m:
                ip, _tstr, req, status, _size, _ref, _ua = m.groups()
                code = int(status)
                parts = req.split(" ")
                method = parts[0] if parts else ""
                uri = parts[1] if len(parts) > 1 else req
                self.web_ip[ip] += 1
                self.web_status[str(code)] += 1
                susp = bool(RE_SUSP.search(req))
                if susp:
                    self.web_susp[uri] += 1
                    self.add(ts, rel, "web_suspicious", "high", "", ip, "%s %s -> %d" % (method, uri[:200], code))
                else:
                    sev = "medium" if code >= 500 else "low"
                    self.add(ts, rel, "web_access", sev, "", ip, "%s %s -> %d" % (method, uri[:200], code))
                return
        # web error / nginx error / other wed lines
        m = RE_NGINX_ERR.search(line)
        if m:
            lvl = m.group(1).lower()
            sev = "high" if lvl in ("crit", "alert", "emerg") else ("medium" if lvl == "error" else "low")
            mc = RE_CLIENT.search(line)
            ip = mc.group(1) if mc else ""
            self.web_err[lvl] += 1
            self.add(ts, rel, "web_error", sev, "", ip, "%s" % line.strip()[:280])
            return
        if cls == "web_error" and ts is not None:
            if RE_INTEREST.search(line):
                mc = RE_CLIENT.search(line)
                self.web_err["apache_error"] += 1
                self.add(ts, rel, "web_error", "medium", "", mc.group(1) if mc else "", line.strip()[:280])

    def handle_audit(self, line, ts, rel):
        m = RE_AUDIT_TYPE.search(line)
        typ = m.group(1) if m else "audit"
        me = RE_AUDIT_EXE.search(line)
        exe = me.group(1) if me else ""
        self.audit_types[typ] += 1
        sev = "medium"
        if exe and any(exe.startswith(p) for p in ("/tmp/", "/dev/shm/", "/var/tmp/")):
            sev = "high"
        self.add(ts, rel, "audit", sev, "", "", "%s exe=%s | %s" % (typ, exe or "-", line.strip()[:220]))

    def process_log(self, path, rel):
        try:
            sz = os.path.getsize(path)
        except OSError:
            return
        if sz > MAX_FILE_MB * 1024 * 1024 or sz == 0:
            return
        try:
            with open(path, "rb") as fb:
                if b"\x00" in fb.read(4096):
                    return
        except OSError:
            return
        self.files_scanned += 1
        cls = classify(rel)
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    ts = parse_ts(line, self.ref)
                    if cls == "auth":
                        if ts is not None:
                            self.handle_auth(line, ts, rel)
                    elif cls in ("web_access", "web_error", "web_other"):
                        if ts is None:
                            # 有些错误日志无行首时间，跟随无效；跳过无时间行
                            continue
                        self.handle_web(line, ts, rel, cls)
                    elif cls == "audit":
                        if ts is None:
                            continue
                        if RE_AUDIT_TYPE.search(line):
                            self.handle_audit(line, ts, rel)
                    elif cls in ("journal", "sys", "cron", "pkg", "other", "login"):
                        if ts is None:
                            continue
                        if RE_INTEREST.search(line):
                            k = "journal" if cls == "journal" else ("system" if cls in ("sys", "pkg") else cls)
                            self.add(ts, rel, k, "medium", "", "", line.strip()[:280])
        except OSError as e:
            log("warn: read %s: %s" % (rel, e))

    def load_web_info(self):
        info = {"roots": [], "logpaths": [], "copied": 0, "missing": 0, "unresolved": 0,
                "recent": 0, "flagged": 0, "flag_counts": {}, "items": []}
        wp = os.path.join(self.root, "meta", "web_paths.txt")
        if os.path.isfile(wp):
            for line in open(wp, encoding="utf-8", errors="replace"):
                s = line.strip()
                if s.startswith("ROOT "):
                    info["roots"].append(s[5:].strip())
                elif s.startswith("LOGPATH "):
                    info["logpaths"].append(s[8:].strip())
                elif s.startswith("COPIED_LOG "):
                    info["copied"] += 1
                elif s.startswith("LOG_MISSING "):
                    info["missing"] += 1
                elif s.startswith("LOG_UNRESOLVED "):
                    info["unresolved"] += 1
        csvp = os.path.join(self.root, "webroot_recent.csv")
        if os.path.isfile(csvp):
            with open(csvp, encoding="utf-8-sig", errors="replace", newline="") as f:
                for row in csv.DictReader(f):
                    info["recent"] += 1
                    flags = [x.strip() for x in (row.get("Flag") or "").split(";") if x.strip()]
                    bad = [x for x in flags if x != "RECENT"]
                    if bad:
                        info["flagged"] += 1
                        for x in bad:
                            info["flag_counts"][x] = info["flag_counts"].get(x, 0) + 1
                        if len(info["items"]) < 30:
                            info["items"].append((row.get("WebRoot", "-"), row.get("RelPath", ""), ";".join(bad)))
        else:
            txt = os.path.join(self.root, "meta", "web_recent.txt")
            if os.path.isfile(txt):
                for line in open(txt, encoding="utf-8", errors="replace"):
                    s = line.strip()
                    if s and not s.startswith("=="):
                        info["recent"] += 1
        self.web = info
        return info

    def walk(self):
        logs_dir = os.path.join(self.root, "logs")
        if os.path.isdir(logs_dir):
            for dirpath, _dirs, files in os.walk(logs_dir):
                for fn in sorted(files):
                    p = os.path.join(dirpath, fn)
                    rel = os.path.relpath(p, self.root)
                    self.process_log(p, rel)
                    self.scan_text_for_ioc(p, rel)
        else:
            log("warn: no logs/ directory under %s" % self.root)
        # IOC 扫描其它文本证据目录
        for sub in ("config", "history", "persistence", "proc"):
            d = os.path.join(self.root, sub)
            if not os.path.isdir(d):
                continue
            for dirpath, _dirs, files in os.walk(d):
                for fn in sorted(files):
                    p = os.path.join(dirpath, fn)
                    rel = os.path.relpath(p, self.root)
                    self.scan_text_for_ioc(p, rel)

    # ---------- report ----------
    def write_outputs(self):
        os.makedirs(self.out_dir, exist_ok=True)
        self.events.sort(key=lambda e: e[0])
        tpath = os.path.join(self.out_dir, "timeline.csv")
        with open(tpath, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(["time", "epoch", "source", "kind", "sev", "user", "ip", "summary"])
            for e in self.events:
                w.writerow([e[1], e[0], e[2], e[3], e[4], e[5], e[6], e[7]])
        hpath = os.path.join(self.out_dir, "ioc_hits.csv")
        with open(hpath, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(["time", "file", "line_no", "indicator", "line"])
            for h in self.hits:
                w.writerow(list(h))
        mpath = os.path.join(self.out_dir, "analysis.md")
        with open(mpath, "w", encoding="utf-8") as f:
            f.write(self.render_md())
        return tpath, hpath, mpath

    def _top_lines(self, counter, n=10):
        out = []
        for k, v in counter.most_common(n):
            out.append("  - %s: %d" % (k if k else "(空)", v))
        return out

    def render_md(self):
        L = []
        L.append("# Linux 应急响应分析报告")
        L.append("")
        L.append("- 采集目录: `%s`" % self.root)
        L.append("- 分析时间: %s" % time.strftime("%Y-%m-%d %H:%M:%S"))
        L.append("- 时间窗: %s ~ %s" % (fmt_ts(self.start) if self.start else "<未指定>",
                                        fmt_ts(self.end) if self.end else "<未指定>"))
        L.append("- 扫描日志文件: %d；事件: %d；IOC 命中: %d" % (self.files_scanned, len(self.events), len(self.hits)))
        L.append("")
        L.append("## 结论速览")
        L.append("")
        L.append("- SSH 登录成功 **%d** 次；登录失败 **%d** 次" % (sum(self.auth_ok_user.values()), sum(self.auth_fail_user.values())))
        L.append("- sudo 提权命令 **%d** 条" % len(self.sudo_cmds))
        L.append("- Web 可疑请求 **%d** 条；Web 访问事件 **%d** 条" % (sum(self.web_susp.values()), self.by_kind.get("web_access", 0)))
        L.append("- 审计事件 **%d** 条；异常系统/journal 日志 **%d** 条" % (self.by_kind.get("audit", 0), self.by_kind.get("journal", 0) + self.by_kind.get("system", 0)))
        L.append("- IOC 命中 **%d** 条" % len(self.hits))
        L.append("")
        L.append("## 事件类型统计")
        for k, v in self.by_kind.most_common():
            L.append("- %s: %d" % (k, v))
        L.append("")
        L.append("## SSH 登录")
        L.append("")
        L.append("### 成功登录（用户）")
        L.extend(self._top_lines(self.auth_ok_user) or ["  - 无"])
        L.append("### 成功登录来源 IP")
        L.extend(self._top_lines(self.auth_ok_ip) or ["  - 无"])
        L.append("### 失败登录（用户）")
        L.extend(self._top_lines(self.auth_fail_user) or ["  - 无"])
        L.append("### 失败登录来源 IP")
        L.extend(self._top_lines(self.auth_fail_ip) or ["  - 无"])
        L.append("")
        L.append("### sudo 命令（最多 50 条）")
        if self.sudo_cmds:
            for t, u, c in self.sudo_cmds[:50]:
                L.append("- `%s` %s: `%s`" % (t, u, c))
        else:
            L.append("- 无")
        L.append("")
        L.append("## Web 访问")
        L.append("")
        L.append("### 状态码")
        for k, v in self.web_status.most_common(20):
            L.append("- %s: %d" % (k, v))
        L.append("### Top 来源 IP")
        L.extend(self._top_lines(self.web_ip) or ["  - 无"])
        L.append("### 可疑请求 URI")
        if self.web_susp:
            for k, v in self.web_susp.most_common(30):
                L.append("- %d x `%s`" % (v, k[:250]))
        else:
            L.append("- 无")
        L.append("### Web 错误日志统计")
        if self.web_err:
            for k, v in self.web_err.most_common(10):
                L.append("- %s: %d" % (k, v))
        else:
            L.append("- 无")
        L.append("")
        L.append("## Web 根目录与近期文件（M14）")
        L.append("")
        w = getattr(self, "web", None) or {}
        L.append("- Web 根目录 **%d** 个；自定义日志路径 **%d** 条（已拷贝 **%d**、缺失 **%d**、未解析 **%d**）" % (
            len(w.get("roots", [])), len(w.get("logpaths", [])), w.get("copied", 0),
            w.get("missing", 0), w.get("unresolved", 0)))
        L.append("- 时间窗内近期 Web 文件 **%d** 个，其中带可疑标记 **%d** 个（详见采集目录 webroot_recent.csv）" % (
            w.get("recent", 0), w.get("flagged", 0)))
        fc = w.get("flag_counts") or {}
        if fc:
            L.append("- 标记分布：" + "、".join("%s=%d" % (k, v) for k, v in sorted(fc.items(), key=lambda x: -x[1])))
        for wr, rp, fl in (w.get("items") or [])[:20]:
            L.append("  - `%s/%s` [%s]" % (wr, rp, fl))
        L.append("")
        L.append("## 审计事件（audit）类型")
        if self.audit_types:
            for k, v in self.audit_types.most_common(20):
                L.append("- %s: %d" % (k, v))
        else:
            L.append("- 无")
        L.append("")
        L.append("## IOC 命中（最多 100 条）")
        if self.hits:
            for h in self.hits[:100]:
                L.append("- `%s` %s:%s [%s] `%s`" % (h[0] or "-", h[1], h[2], h[3], h[4][:200]))
        else:
            L.append("- 无")
        L.append("")
        L.append("## 产物")
        L.append("- `timeline.csv`: 事件时间线（time,epoch,source,kind,sev,user,ip,summary）")
        L.append("- `ioc_hits.csv`: IOC 命中明细（time,file,line_no,indicator,line）")
        L.append("- `analysis.md`: 本报告")
        L.append("")
        L.append("## 说明")
        L.append("- 分析器只处理文本日志；二进制文件（wtmp/btmp/lastlog/sqlite 等）已跳过，请用专用工具查看。")
        L.append("- 无行首时间戳的日志行（续行）不进入时间线；IOC 扫描逐行进行，不依赖时间戳。")
        L.append("- 未解析 evtx/journal JSON；journal 以 short-iso 文本行解析。")
        return "\n".join(L) + "\n"

    def archive_outputs(self):
        """把 analysis.md / timeline.csv / ioc_hits.csv 打包到 tmp 目录（默认 /tmp），返回压缩包路径。"""
        if self.no_archive:
            return None
        try:
            d = self.archive_dir
            if not d:
                d = "/tmp" if (os.path.isdir("/tmp") and os.access("/tmp", os.W_OK)) else tempfile.gettempdir()
            os.makedirs(d, exist_ok=True)
            base = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(os.path.normpath(self.root)))[:40] or "case"
            path = os.path.join(d, "ir_analysis_%s_%s.tar.gz" % (base, time.strftime("%Y%m%d_%H%M%S")))
            n = 1
            while os.path.exists(path):
                path = os.path.join(d, "ir_analysis_%s_%s_%d.tar.gz" % (base, time.strftime("%Y%m%d_%H%M%S"), n))
                n += 1
            with tarfile.open(path, "w:gz") as tf:
                for name in ("analysis.md", "timeline.csv", "ioc_hits.csv"):
                    p = os.path.join(self.out_dir, name)
                    if os.path.exists(p):
                        tf.add(p, arcname=name)
            return path
        except Exception as e:
            log("warn: archive failed: %s" % e)
            return None

    def run(self):
        self.load_iocs()
        self.walk()
        self.load_web_info()
        tpath, hpath, mpath = self.write_outputs()
        print("analyzed: files=%d events=%d ioc_hits=%d out=%s" % (self.files_scanned, len(self.events), len(self.hits), self.out_dir))
        print("web: roots=%d recent=%d flagged=%d" % (len(self.web.get("roots", [])), self.web.get("recent", 0), self.web.get("flagged", 0)))
        print("timeline=%s" % tpath)
        print("hits=%s" % hpath)
        apath = self.archive_outputs()
        if apath:
            print("archive=%s" % apath)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="ir_analyze_linux.py",
                                 description="Linux 应急响应离线分析器 v%s（Python3 标准库）" % VERSION)
    ap.add_argument("collect_dir", help="ir_collect_linux.sh 的采集输出目录")
    ap.add_argument("--start", default=None, help='时间窗开始 "YYYY-MM-DD HH:MM"')
    ap.add_argument("--end", default=None, help='时间窗结束 "YYYY-MM-DD HH:MM"')
    ap.add_argument("--ioc", default=None, help="IOC 文件（默认读取 <采集目录>/meta/ioc.txt）")
    ap.add_argument("--out", default=None, help="输出目录（默认 <采集目录>/analysis）")
    ap.add_argument("--archive-dir", default=None, help="分析结果压缩包输出目录（默认 /tmp）")
    ap.add_argument("--no-archive", action="store_true", help="不生成分析结果压缩包")
    args = ap.parse_args(argv)

    if not os.path.isdir(args.collect_dir):
        print("collect_dir not found: %s" % args.collect_dir, file=sys.stderr)
        return 2
    try:
        start = parse_date_arg(args.start) if args.start else None
        end = parse_date_arg(args.end) if args.end else None
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 2
    if start is not None and end is not None and end < start:
        print("--end is earlier than --start", file=sys.stderr)
        return 2

    out_dir = args.out or os.path.join(args.collect_dir, "analysis")
    az = Analyzer(args.collect_dir, start, end, args.ioc, out_dir,
                  archive_dir=args.archive_dir, no_archive=args.no_archive)
    az.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
