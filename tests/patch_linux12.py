# -*- coding: utf-8 -*-
"""Linux v1.2：对齐 Windows v1.5 的 M14 能力（Web 根/自定义日志发现 + 近期文件可疑标记）。
运行: python tests/patch_linux12.py
"""
import io
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SH = os.path.join(ROOT, "ir_collect_linux.sh")
PYA = os.path.join(ROOT, "ir_analyze_linux.py")
TEST = os.path.join(HERE, "test_linux.py")
README = os.path.join(ROOT, "README.md")


def rd(p):
    with io.open(p, "r", encoding="utf-8", newline="") as f:
        return f.read()


def wr(p, s):
    with io.open(p, "w", encoding="utf-8", newline="") as f:
        f.write(s)


def rep(s, old, new, n=1):
    assert s.count(old) == n, "replace count %d != %d for %r" % (s.count(old), n, old[:80])
    return s.replace(old, new)


# ---------------- ir_collect_linux.sh ----------------
s = rd(SH)
assert "\r\n" not in s
s = rep(s, 'VERSION="1.1"', 'VERSION="1.2"')
# 移除 old web_recent block in do_meta
old_block = '''  # Web/应用目录近期变更文件（按时间窗，最多 500 条，便于找 webshell/落地脚本）
  {
    echo "== Web/应用目录近期变更（php/jsp/aspx/sh/py/pl/war/jar；窗口=${WIN_START:-最近3天} ~ ${WIN_END:-现在}；最多 500 条）=="
    local roots=() d
    for d in /var/www /www /opt /srv /home; do [ -d "$R$d" ] && roots+=("$R$d"); done
    if [ "${#roots[@]}" -gt 0 ]; then
      if [ -n "$WIN_START" ]; then
        tmo 60 find "${roots[@]}" -maxdepth 6 -xdev -type f \\( -name '*.php' -o -name '*.phtml' -o -name '*.jsp' -o -name '*.jspx' -o -name '*.asp' -o -name '*.aspx' -o -name '*.sh' -o -name '*.py' -o -name '*.pl' -o -name '*.war' -o -name '*.jar' \\) -newermt "@$WIN_START_EPOCH" ! -newermt "@$((WIN_END_EPOCH + 1))" -printf '%TY-%Tm-%Td %TH:%TM:%TS %10s %p\\n' 2>/dev/null | sort | tail -n 500
      else
        tmo 60 find "${roots[@]}" -maxdepth 6 -xdev -type f \\( -name '*.php' -o -name '*.phtml' -o -name '*.jsp' -o -name '*.jspx' -o -name '*.asp' -o -name '*.aspx' -o -name '*.sh' -o -name '*.py' -o -name '*.pl' -o -name '*.war' -o -name '*.jar' \\) -mtime -3 -printf '%TY-%Tm-%Td %TH:%TM:%TS %10s %p\\n' 2>/dev/null | sort | tail -n 500
      fi
    fi
  } > "$OUT/meta/web_recent.txt" 2>&1
  trim_file "$OUT/meta/web_recent.txt"
  return 0
}'''
new_block = '''  return 0
}'''
s = rep(s, old_block, new_block)

do_web = r'''# M2 web：从 Web 配置发现根目录与自定义日志路径，补拷日志并扫描近期文件（对齐 Windows v1.5 M14）
do_web() {
  local pat f d v mt size fp base lowbase flags ext sha relpath wr relweb n=0
  local cfg_files=() scan_roots=()
  local CFG_PATS=(
    "/etc/nginx/nginx.conf" "/etc/nginx/conf.d/*.conf" "/etc/nginx/sites-enabled/*" "/etc/nginx/sites-available/*"
    "/etc/apache2/apache2.conf" "/etc/apache2/sites-enabled/*" "/etc/apache2/conf-enabled/*"
    "/etc/httpd/conf/httpd.conf" "/etc/httpd/conf.d/*.conf"
    "/www/server/nginx/conf/nginx.conf" "/www/server/nginx/conf/vhost/*.conf"
    "/www/server/apache/conf/httpd.conf" "/www/server/apache/conf/vhost/*.conf"
    "/www/server/panel/vhost/nginx/*.conf" "/www/server/panel/vhost/apache/*.conf" "/www/server/panel/vhost/tomcat/*.xml"
    "/usr/local/nginx/conf/nginx.conf" "/usr/local/nginx/conf/vhost/*.conf"
    "/usr/local/apache/conf/httpd.conf" "/usr/local/apache/conf/extra/*.conf"
    "/usr/local/tomcat/conf/server.xml" "/opt/tomcat/conf/server.xml" "/opt/tomcat*/conf/server.xml"
  )
  local raw="$OUT/meta/.web_raw.txt" roots_s="$OUT/meta/.web_roots.txt" logs_s="$OUT/meta/.web_logs.txt"
  : > "$raw"
  for pat in "${CFG_PATS[@]}"; do
    for f in $R$pat; do
      [ -f "$f" ] && cfg_files+=("$f")
    done
  done
  if [ "${#cfg_files[@]}" -gt 0 ]; then
    awk '
      function clean(x) { gsub(/;|"/, "", x); gsub(/^[ \t]+|[ \t]+$/, "", x); return x }
      {
        line = $0; sub(/^[ \t]+/, "", line)
        if (line == "" || substr(line, 1, 1) == "#") next
        n = split(line, a, /[ \t]+/)
        k = tolower(a[1])
        if (k == "root" || k == "documentroot") {
          v = clean(a[2]); if (substr(v, 1, 1) == "/") print "ROOT\t" v
        } else if (k == "alias") {
          v = (n >= 3) ? a[3] : a[2]; v = clean(v)
          if (substr(v, 1, 1) == "/") print "ROOT\t" v
        } else if (k == "access_log" || k == "error_log" || k == "errorlog" || k == "customlog") {
          v = clean(a[2]); if (substr(v, 1, 1) == "/") print "LOGPATH\t" v
        }
      }' "${cfg_files[@]}" >> "$raw" 2>/dev/null
    grep -hoE '(appBase|docBase|directory)="[^"]+"' "${cfg_files[@]}" 2>/dev/null | awk -F'"' '{
      k = $1; sub(/=$/, "", k); v = $2
      if (substr(v, 1, 1) == "/") {
        if (k == "appBase" || k == "docBase") print "ROOT\t" v; else print "LOGPATH\t" v
      }
    }' >> "$raw"
  fi
  awk -F'\t' '$1 == "ROOT" && $2 != "" { print $2 }' "$raw" | sort -u > "$roots_s"
  awk -F'\t' '$1 == "LOGPATH" && $2 != "" { print $2 }' "$raw" | sort -u > "$logs_s"
  for d in /var/www /var/www/html /www/wwwroot /usr/share/nginx/html /var/lib/tomcat*/webapps /opt/tomcat/webapps /usr/local/tomcat/webapps /data/www /home/wwwroot; do
    [ -d "$R$d" ] && echo "$d" >> "$roots_s"
  done
  sort -u "$roots_s" -o "$roots_s"
  {
    echo "# Web 根目录与自定义日志路径发现（M2 web）"
    while IFS= read -r v; do [ -n "$v" ] && echo "ROOT $v"; done < "$roots_s"
    while IFS= read -r v; do [ -n "$v" ] && echo "LOGPATH $v"; done < "$logs_s"
    while IFS= read -r v; do
      [ -n "$v" ] || continue
      if [ -f "$R$v" ]; then
        collect_log "$R$v" "${v#/}"
        echo "COPIED_LOG $v"
      else
        echo "LOG_MISSING $v"
      fi
    done < "$logs_s"
  } > "$OUT/meta/web_paths.txt" 2>&1

  local lines="$OUT/meta/.web_lines.txt" csv="$OUT/webroot_recent.csv"
  : > "$lines"
  for d in /var/www /www /opt /srv /home; do
    [ -d "$R$d" ] && scan_roots+=("$d")
  done
  while IFS= read -r d; do
    [ -n "$d" ] || continue
    [ -d "$R$d" ] && scan_roots+=("$d")
  done < "$roots_s"
  if [ "${#scan_roots[@]}" -gt 0 ]; then
    for d in "${scan_roots[@]}"; do
      if [ -n "$WIN_START" ]; then
        tmo 60 find "$R$d" -maxdepth 8 -xdev -type f \( -iname '*.php' -o -iname '*.phtml' -o -iname '*.php5' -o -iname '*.php7' -o -iname '*.phar' -o -iname '*.jsp' -o -iname '*.jspx' -o -iname '*.asp' -o -iname '*.aspx' -o -iname '*.ashx' -o -iname '*.asmx' -o -iname '*.sh' -o -iname '*.py' -o -iname '*.pl' -o -iname '*.war' -o -iname '*.jar' \) -newermt "@$WIN_START_EPOCH" ! -newermt "@$((WIN_END_EPOCH + 1))" -printf '%TY-%Tm-%Td %TH:%TM:%TS\t%s\t%p\n' 2>/dev/null >> "$lines"
      else
        tmo 60 find "$R$d" -maxdepth 8 -xdev -type f \( -iname '*.php' -o -iname '*.phtml' -o -iname '*.php5' -o -iname '*.php7' -o -iname '*.phar' -o -iname '*.jsp' -o -iname '*.jspx' -o -iname '*.asp' -o -iname '*.aspx' -o -iname '*.ashx' -o -iname '*.asmx' -o -iname '*.sh' -o -iname '*.py' -o -iname '*.pl' -o -iname '*.war' -o -iname '*.jar' \) -mtime -7 -printf '%TY-%Tm-%Td %TH:%TM:%TS\t%s\t%p\n' 2>/dev/null >> "$lines"
      fi
    done
  fi
  awk -F'\t' '!seen[$3]++' "$lines" | head -n 1000 > "$lines.u"; mv "$lines.u" "$lines"

  echo "Server,WebRoot,RelPath,Extension,Size,Mtime,Sha256,Flag" > "$csv"
  {
    echo "== Web/应用目录近期变更（窗口=${WIN_START:-最近7天} ~ ${WIN_END:-现在}；最多 1000 条；详见 webroot_recent.csv）=="
  } > "$OUT/meta/web_recent.txt"
  while IFS=$'\t' read -r mt size fp; do
    [ -n "$fp" ] || continue
    relpath="${fp#"$R"}"
    wr="-"; relweb="$relpath"
    for d in "${scan_roots[@]}"; do
      case "$relpath" in
        "$d"/*) if [ "$wr" = "-" ] || [ "${#d}" -gt "${#wr}" ]; then wr="$d"; relweb="${relpath#"$d"/}"; fi ;;
      esac
    done
    base="$(basename "$fp")"
    ext="$(printf '%s' "${base##*.}" | tr 'A-Z' 'a-z')"
    lowbase="$(printf '%s' "$base" | tr 'A-Z' 'a-z')"
    flags="RECENT"
    if printf '%s' "$lowbase" | grep -Eiq '^(eval|cmd|shell|webshell|wso|b374k|behinder|godzilla|caidao|hack|backdoor|upload|1|xx|mm|test)[0-9]*\.(php[0-9]?|phtml|phar|jsp|jspx|asp|aspx|sh|py|pl)$' || printf '%s' "$lowbase" | grep -Eiq '(webshell|backdoor|godzilla|behinder|b374k|wso)'; then
      flags="$flags;SUSPICIOUS_NAME"
    fi
    if printf '%s' "$lowbase" | grep -Eiq '\.(php[0-9]?|phtml|phar|jsp|jspx|asp|aspx|ashx|asmx)\.(jpg|jpeg|png|gif|ico|bmp|txt|zip|rar|7z|bak|old|tmp|dat)$'; then
      flags="$flags;DOUBLE_EXT"
    fi
    case "$ext" in
      php|php5|php7|phtml|phar|jsp|jspx|asp|aspx|ashx|asmx|sh|py|pl)
        if [ "$size" -le 10485760 ] 2>/dev/null && grep -aEiq 'eval[[:space:]]*\([[:space:]]*(\$_(POST|GET|REQUEST|COOKIE|SERVER)|base64_decode|gzinflate|gzuncompress|str_rot13)|assert[[:space:]]*\([[:space:]]*\$_(POST|GET|REQUEST|COOKIE)|(shell_exec|passthru|system|popen)[[:space:]]*\([[:space:]]*\$_(POST|GET|REQUEST|COOKIE)|Runtime\.getRuntime\(\)\.exec\(|ProcessBuilder\(' "$fp" 2>/dev/null; then
          flags="$flags;WEBSHELL_HINT"
        fi ;;
    esac
    sha="-"
    if [ "$size" -le 10485760 ] 2>/dev/null && command -v sha256sum >/dev/null 2>&1; then
      sha="$(sha256sum "$fp" 2>/dev/null | cut -d' ' -f1)"
      [ -n "$sha" ] || sha="-"
    fi
    printf '%s,%s,%s,%s,%s,%s,%s,%s\n' "-" "$wr" "$relweb" "$ext" "$size" "$mt" "$sha" "$flags" >> "$csv"
    printf '%s %s %s %s %s\n' "$mt" "$size" "$sha" "$flags" "$relpath" >> "$OUT/meta/web_recent.txt"
    n=$((n + 1))
  done < "$lines"
  rm -f "$raw" "$roots_s" "$logs_s" "$lines"
  return 0
}

'''
s = rep(s, "do_logs() {", do_web + "do_logs() {")
s = rep(s, 'run_mod "M1 meta" do_meta\n', 'run_mod "M1 meta" do_meta\nrun_mod "M2 web" do_web\n')
wr(SH, s)

# ---------------- ir_analyze_linux.py ----------------
a = rd(PYA)
a = rep(a, 'VERSION = "1.0"', 'VERSION = "1.1"')
method = '''    def load_web_info(self):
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

'''
a = rep(a, "    def walk(self):", method + "    def walk(self):", 1)

sec = '''        L.append("## Web 根目录与近期文件（M14）")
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
'''
a = rep(a, '        L.append("## 审计事件（audit）类型")', sec + '        L.append("## 审计事件（audit）类型")', 1)

a = rep(a, '''        self.load_iocs()
        self.walk()
        tpath, hpath, mpath = self.write_outputs()
        print("analyzed: files=%d events=%d ioc_hits=%d out=%s" % (self.files_scanned, len(self.events), len(self.hits), self.out_dir))''',
'''        self.load_iocs()
        self.walk()
        self.load_web_info()
        tpath, hpath, mpath = self.write_outputs()
        print("analyzed: files=%d events=%d ioc_hits=%d out=%s" % (self.files_scanned, len(self.events), len(self.hits), self.out_dir))
        print("web: roots=%d recent=%d flagged=%d" % (len(self.web.get("roots", [])), self.web.get("recent", 0), self.web.get("flagged", 0)))''')
wr(PYA, a)

# ---------------- tests/test_linux.py ----------------
t = rd(TEST)
t = rep(t, "import tempfile\n", "import tempfile\nimport time\n")
t = rep(t, '''        write_f(os.path.join(d, "meta", "ioc.txt"), "203.0.113.9\\nevil.example\\n")''',
'''        write_f(os.path.join(d, "meta", "ioc.txt"), "203.0.113.9\\nevil.example\\n")
        write_f(os.path.join(d, "meta", "web_paths.txt"), "# web\\nROOT /www/wwwroot/site\\nLOGPATH /www/wwwlogs/site_custom.log\\nCOPIED_LOG /www/wwwlogs/site_custom.log\\nLOG_MISSING /www/wwwlogs/none.log\\n")
        write_f(os.path.join(d, "webroot_recent.csv"), "Server,WebRoot,RelPath,Extension,Size,Mtime,Sha256,Flag\\n-,/www/wwwroot/site,shell.php,php,32,2026-12-24 10:00:00,-,RECENT;SUSPICIOUS_NAME;WEBSHELL_HINT\\n")''')
t = rep(t, '''        assert "continuation line" not in tl
        print("analyzer mock OK")''',
'''        assert "continuation line" not in tl
        assert "web:" in r.stdout, "no web line: " + r.stdout
        assert "Web 根目录与近期文件（M14）" in md and "shell.php" in md, "web section missing"
        print("analyzer mock OK")''')
t = rep(t, '''        write_f(os.path.join(d, "tmp", "evil.sh"), "#!/bin/sh\\nid\\n")''',
'''        write_f(os.path.join(d, "tmp", "evil.sh"), "#!/bin/sh\\nid\\n")
        write_f(os.path.join(d, "etc", "nginx", "conf.d", "site.conf"),
                "server {\\n    listen 80;\\n    root /www/wwwroot/site;\\n    access_log /www/wwwlogs/site_custom.log;\\n    error_log /www/wwwlogs/site_err.log;\\n}\\n")
        write_f(os.path.join(d, "www", "wwwlogs", "site_custom.log"),
                '203.0.113.9 - - [24/Dec/2026:10:00:00 +0800] "GET /shell.php?cmd=id HTTP/1.1" 200 10 "-" "curl/7.68"\\n')
        write_f(os.path.join(d, "www", "wwwroot", "site", "shell.php"), "<?php eval($_POST['x']); ?>\\n")
        write_f(os.path.join(d, "www", "wwwroot", "site", "img", "logo.php.jpg"), "GIF89a\\n")
        mt = time.mktime(time.strptime("2026-12-24 10:00:00", "%Y-%m-%d %H:%M:%S"))
        for fp in (os.path.join(d, "www", "wwwroot", "site", "shell.php"),
                   os.path.join(d, "www", "wwwroot", "site", "img", "logo.php.jpg")):
            os.utime(fp, (mt, mt))''')
t = rep(t, '''        assert os.path.exists(os.path.join(out_dir, "meta", "web_recent.txt")), "web_recent missing"''',
'''        assert os.path.exists(os.path.join(out_dir, "meta", "web_recent.txt")), "web_recent missing"
        wp = open(os.path.join(out_dir, "meta", "web_paths.txt"), encoding="utf-8", errors="replace").read()
        assert "ROOT /www/wwwroot/site" in wp, "web root not discovered: " + wp[:300]
        assert "LOGPATH /www/wwwlogs/site_custom.log" in wp, "custom log path not discovered"
        assert "COPIED_LOG /www/wwwlogs/site_custom.log" in wp, "custom log not recorded"
        assert os.path.exists(os.path.join(out_dir, "logs", "www", "wwwlogs", "site_custom.log")), "custom log not collected"
        wcsv = open(os.path.join(out_dir, "webroot_recent.csv"), encoding="utf-8", errors="replace").read()
        assert "WEBSHELL_HINT" in wcsv and "SUSPICIOUS_NAME" in wcsv, "webshell flags missing: " + wcsv[:600]
        assert "logo.php.jpg" in wcsv and "DOUBLE_EXT" in wcsv, "double ext flag missing"''')
wr(TEST, t)

# ---------------- README ----------------
r = rd(README)
old_meta = "`web_recent.txt`（/var/www、/www、/opt、/srv、/home 下时间窗内变更的 php/jsp/aspx/sh/py/pl/war/jar 等，最多 500 条）"
new_meta = "`web_paths.txt`（从 nginx/apache/tomcat/宝塔配置发现的 ROOT/LOGPATH/COPIED_LOG/LOG_MISSING）、`web_recent.txt` 与采集根目录 `webroot_recent.csv`（时间窗内变更的 php/jsp/aspx/sh/py/pl/war/jar 等，最多 1000 条，带 SUSPICIOUS_NAME/DOUBLE_EXT/RECENT，≤10MB 附 sha256）"
r = rep(r, old_meta, new_meta)
r = rep(r, "## 验收测试", "## 验收测试", 1)
r = rep(r, "- Linux v1.1（2026-12-24）", "- Linux v1.2（2026-12-24）：对齐 Windows v1.5 的 M14——新增 `do_web` 模块（M2 web）：从 /etc/nginx、/etc/apache2、/etc/httpd、宝塔 `/www/server/*`、/usr/local nginx/apache/tomcat、/opt/tomcat 等配置解析 root/alias/DocumentRoot/access_log/error_log/CustomLog/appBase/docBase/AccessLogValve directory，发现 Web 根与自定义日志；自定义日志按时间窗补拷到 `logs/<原路径>` 并记 `meta/web_paths.txt`（ROOT/LOGPATH/COPIED_LOG/LOG_MISSING）；新增结构化 `webroot_recent.csv` 与可疑标记（含内容 WEBSHELL_HINT），分析器新增 `## Web 根目录与近期文件（M14）` 章节与 stdout `web:` 行；`test_linux.py` 夹具补配置解析/自定义日志/webshell 标记断言，`TEST_LINUX OK`。\n- Linux v1.1（2026-12-24）", 1)
wr(README, r)
print("PATCH_LINUX12 OK")
