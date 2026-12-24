#!/usr/bin/env bash
# ir_collect_linux.sh — 轻量 Linux 应急响应现场取证采集器 v1.0
# 只读采集：日志(按时间窗过滤)、配置、持久化、进程网络、容器、快照、数据库线索、IOC 匹配
# 依赖：bash、coreutils、grep、sed、awk、find、sha256sum；python3 可选（用于日志时间窗过滤）
set -u

VERSION="1.3"
R="${IR_ROOT:-}"          # 仅测试用：伪造根目录；生产留空
OUT=""
WIN_START=""; WIN_END=""
WIN_START_EPOCH=""; WIN_END_EPOCH=""; WIN_START_YEAR=0; WIN_START_MONTH=0
IOC_FILE=""
MAX_MB=200; TAIL_MB=20; TOTAL_CAP_MB=400
NO_JOURNAL=0
NO_ARCHIVE=0
ARCHIVE_DIR="${IR_TMP_DIR:-/tmp}"
ARCHIVE_PATH=""
USE_PY=0
OUT_BYTES=0
MAX_BYTES=$((MAX_MB * 1024 * 1024))
TAIL_BYTES=$((TAIL_MB * 1024 * 1024))
TOTAL_CAP=0

usage() {
  cat <<EOF
ir_collect_linux.sh v$VERSION — 轻量 Linux 应急响应取证采集器

用法: $0 [选项]
  -o, --out DIR            输出目录（默认 /tmp/ir_logs_<主机名>_<时间>，/tmp 不可写则当前目录）
  -s, --start "时间"       时间窗开始（本地时间，默认最近 24 小时）
  -e, --end "时间"         时间窗结束（默认当前时间）
  -i, --ioc FILE           IOC 文件（默认自动找脚本同目录或当前目录的 ioc.txt）
  -m, --max-file-mb N      单文件上限 MB（默认 200，超过则截尾或跳过）
  -t, --tail-mb N          超过上限时保留尾部 MB（默认 20）
  -c, --total-cap-mb N     输出总量软上限 MB（默认 400，0=不限）
  -n, --no-journal         不采集 systemd journal
  -z, --no-archive         不把输出目录打包成 tar.gz
      --archive-dir DIR    压缩包目录（默认 /tmp，可用环境变量 IR_TMP_DIR 覆盖）
  -h, --help               显示帮助

示例:
  $0 -s "2026-12-24 00:00" -e "2026-12-24 12:00" -i ioc.txt -o /tmp/ir_case
说明:
  只读采集，不改动系统；建议 root 运行（非 root 会跳过不可读文件并记入 errors.txt）。
  不带任何参数直接运行等同：时间窗=最近 24 小时，输出到 /tmp/ir_logs_<主机名>_<时间>，自动打包到 /tmp。
  输出目录结构：meta/ logs/ config/ history/ persistence/ proc/ containers/ snapshots/ db/ summary.md errors.txt skipped_big.txt manifest.sha256
  采集结束默认把整个输出目录打包为 /tmp/<输出目录名>.tar.gz，并打印 archive=<路径>（-z 关闭）。
EOF
}

log_err() { printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$OUT/errors.txt"; }
rel_of() { local p="$1"; p="${p#"${R}"}"; p="${p#/}"; printf '%s' "$p"; }
budget_ok() { [ "$TOTAL_CAP" -le 0 ] || [ "$OUT_BYTES" -lt "$TOTAL_CAP" ]; }
tmo() {
  local sec="$1"; shift
  if command -v timeout >/dev/null 2>&1; then timeout "$sec" "$@"; else "$@"; fi
}
trim_file() {
  local f="$1" sz
  [ -f "$f" ] || return 0
  sz=$(stat -c %s "$f" 2>/dev/null || echo 0)
  if [ "$sz" -gt "$MAX_BYTES" ]; then
    if [ "$TAIL_BYTES" -gt 0 ]; then
      tail -c "$TAIL_BYTES" "$f" > "$f.cut" 2>/dev/null && mv "$f.cut" "$f"
      printf '%s | generated size=%s | trimmed to tail %sMB\n' "$f" "$sz" "$TAIL_MB" >> "$OUT/skipped_big.txt"
      sz=$(stat -c %s "$f" 2>/dev/null || echo 0)
    else
      rm -f "$f"; sz=0
      printf '%s | generated size=%s | dropped (max cap)\n' "$f" "$sz" >> "$OUT/skipped_big.txt"
    fi
  fi
  OUT_BYTES=$((OUT_BYTES + sz))
}

# 复制文件（cap 策略：>MaxFileMB 保留尾部 TailMB；总量超 TOTAL_CAP 跳过）
copy_capped() {
  local src="$1" dest="$2" sz
  [ -f "$src" ] || return 0
  mkdir -p "$(dirname "$dest")" 2>/dev/null || { log_err "mkdir failed: $dest"; return 0; }
  if ! budget_ok; then
    printf '%s | skipped (total cap %sMB reached)\n' "$src" "$TOTAL_CAP_MB" >> "$OUT/skipped_big.txt"
    return 0
  fi
  sz=$(stat -c %s "$src" 2>/dev/null || echo 0)
  if [ "$sz" -gt "$MAX_BYTES" ]; then
    if [ "$TAIL_BYTES" -gt 0 ]; then
      tail -c "$TAIL_BYTES" "$src" > "$dest" 2>>"$OUT/errors.txt" || { log_err "tail failed: $src"; return 0; }
      printf '%s | size=%s | tail=%sMB\n' "$src" "$sz" "$TAIL_MB" >> "$OUT/skipped_big.txt"
      local nsz; nsz=$(stat -c %s "$dest" 2>/dev/null || echo 0); OUT_BYTES=$((OUT_BYTES + nsz))
    else
      printf '%s | size=%s | skipped (>max, tail=0)\n' "$src" "$sz" >> "$OUT/skipped_big.txt"
    fi
  else
    cp -p "$src" "$dest" 2>>"$OUT/errors.txt" || { log_err "cp failed: $src"; return 0; }
    OUT_BYTES=$((OUT_BYTES + sz))
  fi
}

# 用 python3 对文本日志做时间窗过滤
py_filter() {
  python3 - "$1" "$2" "$3" "$4" "$5" <<'PY'
import re, sys, time
src, s, e, sy, sm = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
M = {'Jan':1,'Feb':2,'Mar':3,'Apr':4,'May':5,'Jun':6,'Jul':7,'Aug':8,'Sep':9,'Oct':10,'Nov':11,'Dec':12}
iso   = re.compile(r'^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})')
slash = re.compile(r'^(\d{4})/(\d{2})/(\d{2})[ T](\d{2}):(\d{2}):(\d{2})')
sysl  = re.compile(r'^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})')
web   = re.compile(r'\[(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})')
tom   = re.compile(r'^(\d{2})-([A-Za-z]{3})-(\d{4}) (\d{2}):(\d{2}):(\d{2})')
aud   = re.compile(r'audit\((\d{9,})(?:\.\d+)?:')

def ep(y, mo, d, h, mi, se):
    return int(time.mktime((y, mo, d, h, mi, se, 0, 0, -1)))

def parse(line):
    m = iso.match(line)
    if m:
        try: return ep(*map(int, m.groups()))
        except Exception: return None
    m = aud.search(line)
    if m: return int(m.group(1))
    m = slash.match(line)
    if m:
        try: return ep(*map(int, m.groups()))
        except Exception: return None
    m = sysl.match(line)
    if m and m.group(1) in M:
        mo = M[m.group(1)]; y = sy
        if mo < sm: y += 1
        elif mo > sm + 1: y -= 1
        try: return ep(y, mo, int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)))
        except Exception: return None
    m = tom.match(line)
    if m and m.group(2).capitalize() in M:
        try: return ep(int(m.group(3)), M[m.group(2).capitalize()], int(m.group(1)), int(m.group(4)), int(m.group(5)), int(m.group(6)))
        except Exception: return None
    m = web.search(line)
    if m and m.group(2).capitalize() in M:
        try: return ep(int(m.group(3)), M[m.group(2).capitalize()], int(m.group(1)), int(m.group(4)), int(m.group(5)), int(m.group(6)))
        except Exception: return None
    return None

out = sys.stdout
last_ok = False
with open(src, 'r', errors='replace') as f:
    for line in f:
        ts = parse(line)
        if ts is not None:
            if s <= ts <= e:
                out.write(line); last_ok = True
            else:
                last_ok = False
        elif last_ok:
            out.write(line)   # 无时间戳的续行（堆栈/多行消息）跟随上一行
PY
}

# 文本日志：窗口过滤（有 python3 且文件不超上限时），否则整文件/截尾拷贝
collect_log() {
  local src="$1" rel="${2#/}" dest sz
  [ -f "$src" ] || return 0
  rel="${rel#/}"
  dest="$OUT/logs/$rel"
  case "$rel" in *.gz|*.xz|*.bz2|*.zst|*.zip) return 0;; esac
  if ! budget_ok; then printf '%s | skipped (total cap)\n' "$src" >> "$OUT/skipped_big.txt"; return 0; fi
  sz=$(stat -c %s "$src" 2>/dev/null || echo 0)
  if [ -n "$WIN_START" ] && [ "$USE_PY" -eq 1 ] && [ "$sz" -le "$MAX_BYTES" ]; then
    mkdir -p "$(dirname "$dest")" 2>/dev/null
    if py_filter "$src" "$WIN_START_EPOCH" "$WIN_END_EPOCH" "$WIN_START_YEAR" "$WIN_START_MONTH" > "$dest.tmp" 2>>"$OUT/errors.txt"; then
      mv "$dest.tmp" "$dest"
      OUT_BYTES=$((OUT_BYTES + $(stat -c %s "$dest" 2>/dev/null || echo 0)))
      return 0
    else
      rm -f "$dest.tmp"; log_err "time filter failed, fallback copy: $src"
    fi
  fi
  copy_capped "$src" "$dest"
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      -o|--out) OUT="${2:-}"; shift 2 ;;
      -s|--start) WIN_START="${2:-}"; shift 2 ;;
      -e|--end) WIN_END="${2:-}"; shift 2 ;;
      -i|--ioc) IOC_FILE="${2:-}"; shift 2 ;;
      -m|--max-file-mb) MAX_MB="${2:-}"; shift 2 ;;
      -t|--tail-mb) TAIL_MB="${2:-}"; shift 2 ;;
      -c|--total-cap-mb) TOTAL_CAP_MB="${2:-}"; shift 2 ;;
      -n|--no-journal) NO_JOURNAL=1; shift ;;
      -z|--no-archive) NO_ARCHIVE=1; shift ;;
      --archive-dir) ARCHIVE_DIR="${2:-/tmp}"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
  done
  case "$MAX_MB" in ''|*[!0-9]*) echo "invalid --max-file-mb" >&2; exit 2;; esac
  case "$TAIL_MB" in ''|*[!0-9]*) echo "invalid --tail-mb" >&2; exit 2;; esac
  case "$TOTAL_CAP_MB" in ''|*[!0-9]*) echo "invalid --total-cap-mb" >&2; exit 2;; esac
}

init_run() {
  if [ -z "$OUT" ]; then
    local _obase="${TMPDIR:-/tmp}"
    [ -d "$_obase" ] && [ -w "$_obase" ] || _obase="."
    OUT="${_obase%/}/ir_logs_$(hostname 2>/dev/null | tr -cd 'A-Za-z0-9._-' | cut -c1-32)_$(date +%Y%m%d_%H%M%S)"
    [ -n "$OUT" ] || OUT="./ir_logs_${RANDOM}"
  fi
  if [ -z "$IOC_FILE" ]; then
    local _sdir
    _sdir="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
    if [ -n "$_sdir" ] && [ -f "$_sdir/ioc.txt" ]; then IOC_FILE="$_sdir/ioc.txt"; elif [ -f "./ioc.txt" ]; then IOC_FILE="./ioc.txt"; fi
  fi
  mkdir -p "$OUT" || { echo "cannot create OUT: $OUT" >&2; exit 1; }
  OUT="$(cd "$OUT" && pwd)"
  mkdir -p "$OUT"/meta "$OUT"/logs "$OUT"/config "$OUT"/history "$OUT"/persistence "$OUT"/proc "$OUT"/containers "$OUT"/snapshots "$OUT"/db
  : > "$OUT/errors.txt"; : > "$OUT/skipped_big.txt"; : > "$OUT/ioc_hits.txt"; : > "$OUT/run_info.txt"; : > "$OUT/manifest.sha256"

  MAX_BYTES=$((MAX_MB * 1024 * 1024))
  TAIL_BYTES=$((TAIL_MB * 1024 * 1024))
  if [ "$TOTAL_CAP_MB" -gt 0 ]; then TOTAL_CAP=$((TOTAL_CAP_MB * 1024 * 1024)); else TOTAL_CAP=0; fi

  if command -v python3 >/dev/null 2>&1 && python3 -c 'import sys' >/dev/null 2>&1; then USE_PY=1; else USE_PY=0; fi

  if [ -z "$WIN_START" ]; then
    WIN_START="$(date -d '24 hours ago' '+%Y-%m-%d %H:%M:%S' 2>/dev/null || true)"
  fi
  if [ -n "$WIN_START" ]; then
    WIN_START_EPOCH=$(date -d "$WIN_START" +%s 2>/dev/null) || { echo "invalid --start time: $WIN_START" >&2; exit 2; }
    WIN_START_YEAR=$(date -d "$WIN_START" +%Y)
    WIN_START_MONTH=$(date -d "$WIN_START" +%-m)
  fi
  if [ -n "$WIN_END" ]; then
    WIN_END_EPOCH=$(date -d "$WIN_END" +%s 2>/dev/null) || { echo "invalid --end time: $WIN_END" >&2; exit 2; }
  else
    WIN_END_EPOCH=$(date +%s)
    WIN_END="$(date '+%Y-%m-%d %H:%M:%S')"
  fi
  if [ -n "$WIN_START" ] && [ "$WIN_END_EPOCH" -lt "$WIN_START_EPOCH" ]; then
    echo "--end is earlier than --start" >&2; exit 2
  fi
  if [ -n "$WIN_START" ] && [ "$USE_PY" -eq 0 ]; then
    log_err "python3 not available: logs will be copied whole/tail instead of time-filtered"
  fi
  cat > "$OUT/case_info.txt" <<EOF
collector=ir_collect_linux.sh v$VERSION
host=$(hostname 2>/dev/null)
collected_at=$(date -Is)
window_start=${WIN_START:-}
window_end=${WIN_END:-}
max_file_mb=$MAX_MB tail_mb=$TAIL_MB total_cap_mb=$TOTAL_CAP_MB
python3_filter=$USE_PY
EOF
  printf 'run: %s\n' "$*"
}

do_meta() {
  {
    echo "== 基本信息 =="
    echo "时间: $(date -Is)"
    echo "主机名: $(hostname 2>/dev/null)"
    echo "当前用户: $(id 2>&1)"
    echo "内核: $(uname -a 2>&1)"
    echo "发行版:"
    cat "$R/etc/os-release" 2>/dev/null
    echo "uptime: $(uptime 2>&1)"
    command -v timedatectl >/dev/null 2>&1 && tmo 10 timedatectl 2>&1
    echo "SELinux: $(command -v getenforce >/dev/null 2>&1 && getenforce 2>&1)"
    command -v aa-status >/dev/null 2>&1 && tmo 10 aa-status 2>&1 | head -n 15
    echo "== CPU/内存/磁盘 =="
    nproc 2>/dev/null
    command -v lscpu >/dev/null 2>&1 && lscpu 2>/dev/null | head -n 30
    free -m 2>/dev/null
    df -hT 2>/dev/null
    command -v lsblk >/dev/null 2>&1 && lsblk 2>/dev/null
    echo "内核参数: $(tr '\0' ' ' < "$R/proc/cmdline" 2>/dev/null)"
  } > "$OUT/meta/host.txt" 2>&1
  trim_file "$OUT/meta/host.txt"

  {
    echo "== 网络配置/连接 =="
    command -v ip >/dev/null 2>&1 && tmo 15 ip -s addr 2>&1
    command -v ip >/dev/null 2>&1 && tmo 15 ip route 2>&1
    command -v ip >/dev/null 2>&1 && tmo 15 ip neigh 2>&1
    command -v ss >/dev/null 2>&1 && tmo 20 ss -tulpn 2>&1
    command -v ss >/dev/null 2>&1 && tmo 20 ss -tnp 2>&1
    command -v ss >/dev/null 2>&1 || { command -v netstat >/dev/null 2>&1 && tmo 20 netstat -tulpn 2>&1; }
    echo "== /etc/resolv.conf =="; cat "$R/etc/resolv.conf" 2>/dev/null
    echo "== /etc/hosts =="; cat "$R/etc/hosts" 2>/dev/null
    echo "== /proc/net/arp =="; cat "$R/proc/net/arp" 2>/dev/null
    echo "== 防火墙 =="
    command -v iptables >/dev/null 2>&1 && tmo 15 iptables -nvL 2>&1 | head -n 300
    command -v nft >/dev/null 2>&1 && tmo 15 nft list ruleset 2>&1 | head -n 300
    command -v firewall-cmd >/dev/null 2>&1 && tmo 15 firewall-cmd --list-all 2>&1
    command -v ufw >/dev/null 2>&1 && tmo 15 ufw status verbose 2>&1
  } > "$OUT/meta/network.txt" 2>&1
  trim_file "$OUT/meta/network.txt"

  {
    echo "== 本地账户 =="
    grep -v '^#' "$R/etc/passwd" 2>/dev/null
    echo "== UID>=1000 =="
    awk -F: '$3>=1000 {print $1":"$3":"$6":"$7}' "$R/etc/passwd" 2>/dev/null
    echo "== 最近登录 (last -F) =="
    tmo 15 last -F -n 50 2>/dev/null
    echo "== 失败登录 (lastb) =="
    tmo 15 lastb -n 50 2>/dev/null
    echo "== who =="
    who -a 2>/dev/null
    echo "== sudo 组 =="
    getent group sudo wheel admin 2>/dev/null
    echo "== /proc/modules =="
    cat "$R/proc/modules" 2>/dev/null | head -n 200
  } > "$OUT/meta/users.txt" 2>&1
  trim_file "$OUT/meta/users.txt"

  {
    echo "== 进程 =="
    tmo 30 ps -eo pid,ppid,user,lstart,etime,stat,cmd --sort=pid 2>/dev/null || ps auxww 2>/dev/null
    if command -v lsof >/dev/null 2>&1; then
      echo "== lsof -i =="; tmo 30 lsof -nP -i 2>/dev/null | head -n 2000
    fi
    echo "== systemd 单元 =="
    command -v systemctl >/dev/null 2>&1 && tmo 20 systemctl list-units --all --no-pager 2>&1
    command -v systemctl >/dev/null 2>&1 && tmo 20 systemctl list-timers --all --no-pager 2>&1
    command -v systemctl >/dev/null 2>&1 && tmo 20 systemctl --failed --no-pager 2>&1
  } > "$OUT/proc/process.txt" 2>&1
  trim_file "$OUT/proc/process.txt"

  # 软件包清单（便于离线核对版本/漏洞）
  {
    echo "== 已安装软件包 =="
    if command -v rpm >/dev/null 2>&1; then tmo 30 rpm -qa 2>/dev/null | sort
    elif command -v dpkg-query >/dev/null 2>&1; then tmo 30 dpkg-query -W -f='${Package} ${Version} ${Status}\n' 2>/dev/null
    fi
    echo "== 最近安装/升级（dpkg/yum/dnf 日志尾部）=="
    tail -n 300 "$R/var/log/dpkg.log" 2>/dev/null
    tail -n 300 "$R/var/log/yum.log" 2>/dev/null
    tail -n 300 "$R/var/log/dnf.log" 2>/dev/null
  } > "$OUT/meta/packages.txt" 2>&1
  trim_file "$OUT/meta/packages.txt"

  # 常见落地目录（/tmp /var/tmp /dev/shm）可疑文件
  {
    echo "== /tmp /var/tmp /dev/shm 列表 =="
    for d in /tmp /var/tmp /dev/shm; do
      [ -d "$R$d" ] && { echo "--- $d"; ls -la "$R$d" 2>/dev/null | head -n 200; }
    done
    echo "== 可疑可执行/脚本（maxdepth 3）=="
    tmo 30 find "$R/tmp" "$R/var/tmp" "$R/dev/shm" -maxdepth 3 -type f \( -perm -u+x -o -name '*.sh' -o -name '*.py' -o -name '*.elf' -o -name '*.bin' -o -name '*.out' \) 2>/dev/null | head -n 200
  } > "$OUT/meta/tmp_suspicious.txt" 2>&1
  trim_file "$OUT/meta/tmp_suspicious.txt"

  return 0
}

# M2 web：从 Web 配置发现根目录与自定义日志路径，补拷日志并扫描近期文件（对齐 Windows v1.5 M14）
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
        tmo 60 find "$R$d" -maxdepth 8 -xdev -type f \( -iname '*.php' -o -iname '*.phtml' -o -iname '*.php5' -o -iname '*.php7' -o -iname '*.phar' -o -iname '*.jsp' -o -iname '*.jspx' -o -iname '*.asp' -o -iname '*.aspx' -o -iname '*.ashx' -o -iname '*.asmx' -o -iname '*.sh' -o -iname '*.py' -o -iname '*.pl' -o -iname '*.war' -o -iname '*.jar' -o -iname '*.php.*' -o -iname '*.jsp.*' -o -iname '*.asp.*' -o -iname '*.aspx.*' \) -newermt "@$WIN_START_EPOCH" ! -newermt "@$((WIN_END_EPOCH + 1))" -printf '%TY-%Tm-%Td %TH:%TM:%TS\t%s\t%p\n' 2>/dev/null >> "$lines"
      else
        tmo 60 find "$R$d" -maxdepth 8 -xdev -type f \( -iname '*.php' -o -iname '*.phtml' -o -iname '*.php5' -o -iname '*.php7' -o -iname '*.phar' -o -iname '*.jsp' -o -iname '*.jspx' -o -iname '*.asp' -o -iname '*.aspx' -o -iname '*.ashx' -o -iname '*.asmx' -o -iname '*.sh' -o -iname '*.py' -o -iname '*.pl' -o -iname '*.war' -o -iname '*.jar' -o -iname '*.php.*' -o -iname '*.jsp.*' -o -iname '*.asp.*' -o -iname '*.aspx.*' \) -mtime -7 -printf '%TY-%Tm-%Td %TH:%TM:%TS\t%s\t%p\n' 2>/dev/null >> "$lines"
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

do_logs() {
  local p f
  # 常见系统/安全日志
  local SYS_LOGS="/var/log/auth.log /var/log/secure /var/log/syslog /var/log/messages /var/log/kern.log /var/log/cron /var/log/cron.log /var/log/daemon.log /var/log/maillog /var/log/mail.log /var/log/debug /var/log/ufw.log /var/log/fail2ban.log /var/log/audit/audit.log /var/log/dpkg.log /var/log/yum.log /var/log/dnf.log /var/log/cloud-init.log /var/log/cloud-init-output.log /var/log/samba/log.smbd /var/log/xferlog /var/log/secure.log /var/log/httpd/error_log /var/log/httpd/access_log"
  for p in $SYS_LOGS; do
    collect_log "$R$p" "$p"
  done

  # Web/数据库/中间件日志（通配）
  local GLOBS="/var/log/nginx/*.log /var/log/apache2/*.log /var/log/httpd/*_log /var/log/tomcat*/*.log /var/log/tomcat*/*.out /var/log/mysql/*.log /var/log/mariadb/*.log /var/log/redis/*.log /var/log/redis_*.log /var/log/postgresql/*.log /var/log/rabbitmq/*.log /var/log/elasticsearch/*.log /var/log/vsftpd.log /var/log/pure-ftpd/*.log /var/log/proftpd/* /var/log/zabbix/*.log /var/log/grafana/*.log /var/log/containers/*.log /var/log/pods/*/*.log /www/wwwlogs/*.log /www/server/nginx/logs/*.log /www/server/apache/logs/*.log /usr/local/nginx/logs/*.log /usr/local/apache/logs/*.log /usr/local/tomcat/logs/*.log /opt/*/logs/*.log /opt/*/log/*.log"
  local pat
  for pat in $GLOBS; do
    for f in $R$pat; do
      [ -f "$f" ] || continue
      collect_log "$f" "$(rel_of "$f")"
    done
  done

  # 二进制登录记录
  for p in /var/log/wtmp /var/log/btmp /var/log/lastlog; do
    [ -f "$R$p" ] || continue
    copy_capped "$R$p" "$OUT/logs/${p#/}"
  done
  if [ -f "$R/var/log/wtmp" ]; then
    tmo 20 last -F -f "$R/var/log/wtmp" 2>/dev/null | head -n 3000 > "$OUT/logs/var/log/wtmp_decoded.txt" 2>&1
    trim_file "$OUT/logs/var/log/wtmp_decoded.txt"
  fi
  if [ -f "$R/var/log/btmp" ]; then
    tmo 20 lastb -f "$R/var/log/btmp" 2>/dev/null | head -n 2000 > "$OUT/logs/var/log/btmp_decoded.txt" 2>&1
    trim_file "$OUT/logs/var/log/btmp_decoded.txt"
  fi

  # dmesg
  if command -v dmesg >/dev/null 2>&1; then
    tmo 20 dmesg -T 2>>"$OUT/errors.txt" | tail -n 3000 > "$OUT/logs/dmesg.txt"
    trim_file "$OUT/logs/dmesg.txt"
  fi

  # systemd journal
  if [ "$NO_JOURNAL" -eq 0 ] && command -v journalctl >/dev/null 2>&1; then
    if [ -z "$R" ] || [ -d "$R/run/systemd/system" ]; then
      mkdir -p "$OUT/logs/journal"
      if [ -n "$WIN_START" ]; then
        tmo 120 journalctl --since "@$WIN_START_EPOCH" --until "@$WIN_END_EPOCH" --no-pager -o short-iso > "$OUT/logs/journal/journal.log" 2>>"$OUT/errors.txt" || log_err "journalctl export failed or timed out"
      else
        tmo 120 journalctl -n 20000 --no-pager -o short-iso > "$OUT/logs/journal/journal.log" 2>>"$OUT/errors.txt" || log_err "journalctl export failed or timed out"
      fi
      trim_file "$OUT/logs/journal/journal.log"
      tmo 20 journalctl --list-boots --no-pager > "$OUT/logs/journal/boots.txt" 2>>"$OUT/errors.txt" || true
      trim_file "$OUT/logs/journal/boots.txt"
    fi
  fi
  return 0
}

do_config() {
  local pat f rel
  local CFG_PATTERNS=(
    "/etc/passwd" "/etc/shadow" "/etc/group" "/etc/gshadow" "/etc/sudoers" "/etc/sudoers.d/*"
    "/etc/ssh/sshd_config" "/etc/ssh/sshd_config.d/*" "/etc/ssh/ssh_config" "/etc/ssh/ssh_config.d/*" "/etc/ssh/ssh_host_*_key.pub"
    "/etc/pam.d/*" "/etc/security/*" "/etc/login.defs" "/etc/profile" "/etc/profile.d/*" "/etc/bash.bashrc" "/etc/bashrc" "/etc/shells" "/etc/environment"
    "/etc/crontab" "/etc/anacrontab" "/etc/at.deny" "/etc/at.allow" "/etc/cron.d/*" "/etc/cron.hourly/*" "/etc/cron.daily/*" "/etc/cron.weekly/*" "/etc/cron.monthly/*"
    "/etc/systemd/system/*" "/etc/systemd/system/*/*" "/usr/lib/systemd/system/*.service"
    "/etc/init.d/*" "/etc/rc.local" "/etc/rc.d/*"
    "/etc/ld.so.preload" "/etc/ld.so.conf" "/etc/ld.so.conf.d/*"
    "/etc/hosts" "/etc/hostname" "/etc/hosts.allow" "/etc/hosts.deny" "/etc/resolv.conf" "/etc/nsswitch.conf"
    "/etc/netplan/*" "/etc/network/interfaces" "/etc/network/interfaces.d/*" "/etc/sysconfig/network*" "/etc/sysconfig/network-scripts/*"
    "/etc/iptables/*" "/etc/ufw/*" "/etc/nftables.conf" "/etc/firewalld/*" "/etc/audit/*" "/etc/audisp/*" "/etc/rsyslog.conf" "/etc/rsyslog.d/*" "/etc/logrotate.conf" "/etc/logrotate.d/*" "/etc/syslog-ng/*"
    "/etc/nginx/*" "/etc/nginx/*/*" "/etc/apache2/*" "/etc/apache2/*/*" "/etc/httpd/*" "/etc/httpd/*/*"
    "/etc/tomcat*" "/etc/tomcat*/*" "/etc/mysql/*" "/etc/mysql/*/*" "/etc/my.cnf" "/etc/redis*" "/etc/postgresql/*/*" "/etc/postgresql/*/*/*"
    "/etc/docker/*" "/etc/containerd/*" "/etc/kubernetes/*" "/etc/kubernetes/manifests/*"
    "/etc/samba/*" "/etc/vsftpd*" "/etc/pure-ftpd/*" "/etc/proftpd*"
    "/etc/dconf/db/*" "/etc/xdg/autostart/*"
    "/etc/ssl/openssl.cnf" "/etc/modules" "/etc/modules-load.d/*" "/etc/sysctl.conf" "/etc/sysctl.d/*"
    "/etc/aliases" "/etc/mail/*" "/etc/zabbix/*" "/etc/grafana/*" "/etc/prometheus/*" "/etc/nagios/*"
    "/www/server/nginx/conf/*" "/www/server/nginx/conf/*/*" "/www/server/apache/conf/*" "/www/server/apache/conf/*/*"
    "/www/server/php/*/etc/php.ini" "/www/server/php/*/etc/php-fpm.conf" "/www/server/cron/*" "/www/server/panel/vhost/*"
    "/usr/local/nginx/conf/*" "/usr/local/nginx/conf/*/*" "/usr/local/apache/conf/*" "/usr/local/tomcat/conf/*"
    "/data/wwwlogs/*" "/data/nginx/*" "/data/apache/*"
  )
  for pat in "${CFG_PATTERNS[@]}"; do
    for f in $R$pat; do
      [ -f "$f" ] || continue
      rel="$(rel_of "$f")"
      copy_capped "$f" "$OUT/config/$rel"
    done
  done

  # 用户目录关键文件（ssh/历史/启动项/配置）
  local base
  for base in "$R/root" "$R"/home/*; do
    [ -d "$base" ] || continue
    for pat in ".ssh/authorized_keys" ".ssh/known_hosts" ".ssh/config" ".ssh/rc" ".bashrc" ".bash_profile" ".profile" ".bash_logout" ".zshrc" ".zprofile" ".cshrc" ".login" ".bash_history" ".zsh_history" ".ksh_history" ".mysql_history" ".psql_history" ".rediscli_history" ".python_history" ".sqlite_history" ".node_repl_history" ".lesshst" ".viminfo" ".wget-hsts" ".config/autostart/*" ".local/share/automount"; do
      for f in "$base"/$pat; do
        [ -f "$f" ] || continue
        rel="$(rel_of "$f")"
        case "$(basename "$f")" in
          *history) copy_capped "$f" "$OUT/history/$rel" ;;
          *) copy_capped "$f" "$OUT/config/$rel" ;;
        esac
      done
    done
  done
  return 0
}

do_persistence() {
  local f
  {
    echo "== /etc/crontab =="; cat "$R/etc/crontab" 2>/dev/null
    echo; echo "== /etc/cron.d =="
    for f in $R/etc/cron.d/*; do [ -f "$f" ] && { echo "--- ${f#"$R"}"; cat "$f"; }; done
    echo; echo "== /var/spool/cron =="
    for f in $R/var/spool/cron/* $R/var/spool/cron/crontabs/*; do [ -f "$f" ] && { echo "--- ${f#"$R"}"; cat "$f"; }; done
    echo; echo "== at 队列 =="; command -v atq >/dev/null 2>&1 && tmo 10 atq 2>&1
    echo; echo "== /etc/cron.* 列表 =="; ls -la "$R"/etc/cron.* 2>/dev/null
    echo; echo "== crontab -l (当前用户) =="; command -v crontab >/dev/null 2>&1 && tmo 10 crontab -l 2>&1
    echo; echo "== at 任务目录 =="; ls -la "$R"/var/spool/at* 2>/dev/null | head -n 100
  } > "$OUT/persistence/cron.txt" 2>&1
  trim_file "$OUT/persistence/cron.txt"

  {
    echo "== 自定义 systemd unit =="
    for f in $R/etc/systemd/system/*.service $R/etc/systemd/system/*/*.service $R/etc/systemd/system/*.timer; do
      [ -f "$f" ] && { echo "--- ${f#"$R"}"; cat "$f"; }
    done
    echo; echo "== 可疑 unit（ExecStart 指向 /tmp /dev/shm /var/tmp /home /root） =="
    grep -rnE '^(ExecStart|ExecStartPre|ExecStartPost)=.*(/tmp/|/dev/shm/|/var/tmp/|/home/|/root/)' $R/etc/systemd/system $R/usr/lib/systemd/system 2>/dev/null | head -n 200
    echo; echo "== init 脚本 =="; ls -la "$R"/etc/init.d 2>/dev/null | head -n 200
    grep -rlE '/tmp/|/dev/shm/|/var/tmp/' "$R"/etc/init.d 2>/dev/null | head -n 50
    echo; echo "== rc*.d 启动链接 =="; ls -la "$R"/etc/rc*.d 2>/dev/null | head -n 300
    echo; echo "== /etc/systemd/system 链接 =="; ls -la "$R"/etc/systemd/system 2>/dev/null | head -n 200
  } > "$OUT/persistence/systemd.txt" 2>&1
  trim_file "$OUT/persistence/systemd.txt"

  {
    echo "== /etc/ld.so.preload =="; cat "$R/etc/ld.so.preload" 2>/dev/null || true
    echo; echo "== ld.so.conf.d =="; for f in $R/etc/ld.so.conf.d/*; do [ -f "$f" ] && { echo "--- ${f#"$R"}"; cat "$f"; }; done
    echo; echo "== 内核模块列表 =="; cat "$R/proc/modules" 2>/dev/null
    echo; echo "== /etc/modules =="; cat "$R/etc/modules" 2>/dev/null
    echo; echo "== /etc/modules-load.d =="; for f in $R/etc/modules-load.d/*; do [ -f "$f" ] && { echo "--- ${f#"$R"}"; cat "$f"; }; done
  } > "$OUT/persistence/ld_preload_modules.txt" 2>&1
  trim_file "$OUT/persistence/ld_preload_modules.txt"

  {
    echo "== authorized_keys 汇总 =="
    local f
    for f in $R/root/.ssh/authorized_keys $R/home/*/.ssh/authorized_keys $R/root/.ssh/rc $R/home/*/.ssh/rc; do
      [ -f "$f" ] && { echo "--- ${f#"$R"}"; cat "$f"; echo; }
    done
    echo "== /etc/sudoers.d =="
    for f in $R/etc/sudoers.d/*; do [ -f "$f" ] && { echo "--- ${f#"$R"}"; cat "$f"; }; done
    echo "== 非系统 shell 用户 =="
    awk -F: '$3>=1000 && $7 !~ /(nologin|false)$/ {print $1":"$3":"$6":"$7}' "$R/etc/passwd" 2>/dev/null
    echo "== 空口令账户 =="
    awk -F: '$2=="::" || $2=="" {print $1}' "$R/etc/shadow" 2>/dev/null
  } > "$OUT/persistence/ssh_sudo_users.txt" 2>&1
  trim_file "$OUT/persistence/ssh_sudo_users.txt"
  return 0
}

do_containers() {
  {
    echo "== docker ps -a =="; command -v docker >/dev/null 2>&1 && tmo 20 docker ps -a --no-trunc 2>&1
    echo; echo "== docker images =="; command -v docker >/dev/null 2>&1 && tmo 20 docker images --digests 2>&1
    echo; echo "== docker info =="; command -v docker >/dev/null 2>&1 && tmo 20 docker info 2>&1
    echo; echo "== docker inspect（运行中容器，前 5000 行）=="
    if command -v docker >/dev/null 2>&1; then
      local ids; ids=$(tmo 10 docker ps -q 2>/dev/null | tr '\n' ' ')
      [ -n "$ids" ] && tmo 20 docker inspect $ids 2>&1 | head -n 5000
    fi
    echo; echo "== docker 目录 =="; ls -la "$R/var/lib/docker/containers" 2>&1 | head -n 100
    echo; echo "== podman =="; command -v podman >/dev/null 2>&1 && tmo 20 podman ps -a 2>&1
    echo; echo "== kubectl =="; command -v kubectl >/dev/null 2>&1 && tmo 20 kubectl get pods -A -o wide 2>&1 | head -n 100
    echo; echo "== /proc/1/cgroup =="; cat "$R/proc/1/cgroup" 2>/dev/null
  } > "$OUT/containers/containers.txt" 2>&1
  trim_file "$OUT/containers/containers.txt"
  return 0
}

do_snapshots() {
  {
    echo "== LVM =="
    command -v vgs >/dev/null 2>&1 && tmo 15 vgs 2>&1
    command -v lvs >/dev/null 2>&1 && tmo 15 lvs -a -o +devices 2>&1
    command -v pvs >/dev/null 2>&1 && tmo 15 pvs 2>&1
    echo; echo "== device-mapper =="; command -v dmsetup >/dev/null 2>&1 && tmo 15 dmsetup table 2>&1 | head -n 200
    echo; echo "== btrfs =="; command -v btrfs >/dev/null 2>&1 && tmo 15 btrfs subvolume list "$R/" 2>&1 | head -n 100; command -v btrfs >/dev/null 2>&1 && btrfs filesystem show 2>&1 | head -n 50
    echo; echo "== zfs =="; command -v zfs >/dev/null 2>&1 && tmo 15 zfs list -t snapshot 2>&1 | head -n 200; command -v zpool >/dev/null 2>&1 && zpool list 2>&1
    echo; echo "== mdraid =="; cat "$R/proc/mdstat" 2>/dev/null
  } > "$OUT/snapshots/snapshots.txt" 2>&1
  trim_file "$OUT/snapshots/snapshots.txt"
  return 0
}

do_db() {
  local f rel i=0
  {
    echo "== 数据库进程 =="
    tmo 15 ps -eo pid,user,cmd 2>/dev/null | grep -E '[m]ysqld|[m]ariadbd|[p]ostgres|[r]edis-server|[m]ongod' || true
    echo; echo "== 数据目录 =="
    for d in /var/lib/mysql /var/lib/mariadb /var/lib/postgresql /var/lib/redis /var/lib/mongodb /var/lib/clickhouse; do
      [ -d "$R$d" ] && { echo "--- $d"; ls -la "$R$d" 2>/dev/null | head -n 40; }
    done
    echo; echo "== mysql 账户/数据库（本机免密尝试） =="
    command -v mysql >/dev/null 2>&1 && tmo 15 mysql -e "SELECT user,host,plugin FROM mysql.user; SHOW DATABASES;" 2>&1 | head -n 100
    command -v mariadb >/dev/null 2>&1 && tmo 15 mariadb -e "SELECT user,host,plugin FROM mysql.user; SHOW DATABASES;" 2>&1 | head -n 100
  } > "$OUT/db/db_info.txt" 2>&1
  trim_file "$OUT/db/db_info.txt"

  # SQLite/数据库文件线索（限深、限 100MB、最多复制前 20 个）
  tmo 60 find "$R/var/www" "$R/opt" "$R/srv" "$R/home" "$R/usr/local" -maxdepth 4 -xdev -type f \( -name '*.sqlite' -o -name '*.sqlite3' -o -name '*.db' \) -size -100M 2>/dev/null | head -n 500 > "$OUT/db/sqlite_files.txt"
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    i=$((i + 1)); [ "$i" -le 20 ] || break
    rel="$(rel_of "$f")"
    copy_capped "$f" "$OUT/db/sqlite/$rel"
  done < "$OUT/db/sqlite_files.txt"
  return 0
}

do_ioc() {
  : > "$OUT/meta/ioc.txt"
  [ -n "$IOC_FILE" ] && [ -f "$IOC_FILE" ] || return 0
  grep -v '^[[:space:]]*$' "$IOC_FILE" 2>/dev/null | head -n 2000 > "$OUT/meta/ioc.txt"
  [ -s "$OUT/meta/ioc.txt" ] || return 0
  grep -rIinaF -f "$OUT/meta/ioc.txt" "$OUT/logs" "$OUT/config" "$OUT/history" "$OUT/persistence" "$OUT/proc" 2>/dev/null \
    | head -n 5000 | sed "s#^${OUT}/##" > "$OUT/ioc_hits.txt"
  return 0
}

do_summary() {
  local files_n ioc_n err_n skip_n
  files_n=$(find "$OUT" -type f 2>/dev/null | wc -l)
  ioc_n=$(wc -l < "$OUT/ioc_hits.txt" 2>/dev/null || echo 0)
  err_n=$(wc -l < "$OUT/errors.txt" 2>/dev/null || echo 0)
  skip_n=$(wc -l < "$OUT/skipped_big.txt" 2>/dev/null || echo 0)
  {
    echo "# Linux 应急响应取证摘要"
    echo
    echo "- 采集时间: $(date -Is)"
    echo "- 主机: $(hostname 2>/dev/null)"
    echo "- 采集器: ir_collect_linux.sh v$VERSION"
    echo "- 时间窗: ${WIN_START:-<未指定>} ~ ${WIN_END:-$(date '+%Y-%m-%d %H:%M:%S')}"
    echo "- 运行用户: $(id 2>&1)"
    if [ "$(id -u 2>/dev/null)" = "0" ]; then echo "- 权限: root（完整）"; else echo "- 权限: 非 root（不可读文件已跳过，见 errors.txt）"; fi
    if [ "$USE_PY" -eq 1 ]; then echo "- 日志时间窗过滤: python3 可用"; else echo "- 日志时间窗过滤: python3 不可用，日志为整文件/尾部拷贝"; fi
    echo "- 证据文件: $files_n 个；大小: $(du -sh "$OUT" 2>/dev/null | awk '{print $1}')；errors: $err_n 行；skipped: $skip_n 行；IOC 命中: $ioc_n 行"
    echo
    echo "## 产物清单"
    echo
    echo "### logs/"
    find "$OUT/logs" -type f 2>/dev/null | sort | while IFS= read -r f; do
      printf -- '- %s (%s bytes)\n' "${f#"$OUT"/}" "$(stat -c %s "$f" 2>/dev/null || echo 0)"
    done
    echo
    echo "### config/ 与 history/"
    echo "- config 文件数: $(find "$OUT/config" -type f 2>/dev/null | wc -l)；history 文件数: $(find "$OUT/history" -type f 2>/dev/null | wc -l)"
    echo
    echo "### persistence/ 与 proc/ 与其他"
    find "$OUT" -type f -not -path "$OUT/logs/*" -not -path "$OUT/config/*" -not -path "$OUT/history/*" -not -path "$OUT/analysis/*" 2>/dev/null | sed "s#^${OUT}/##" | sort | head -n 200 | while IFS= read -r rel; do
      printf -- '- %s\n' "$rel"
    done
    echo
    echo "## 提示"
    echo "- 下一步可用 ir_analyze_linux.py 对该目录做离线分析：\`python3 ir_analyze_linux.py <采集目录> [--start ...] [--end ...] [--ioc ioc.txt]\`"
    echo "- 非 root 时 /var/log 下部分日志（如 auth.log）、/etc/shadow、journal 可能缺失；见 errors.txt"
  } > "$OUT/summary.md" 2>&1
  printf 'logs=%s config=%s errors=%s skipped=%s ioc_hits=%s bytes=%s\n' \
    "$(find "$OUT/logs" -type f 2>/dev/null | wc -l)" "$(find "$OUT/config" -type f 2>/dev/null | wc -l)" "$err_n" "$skip_n" "$ioc_n" "$OUT_BYTES" >> "$OUT/summary.md"
  printf 'IR Collect Linux done -> %s\n' "$OUT"
  printf 'logs=%s config=%s errors=%s skipped=%s ioc_hits=%s\n' "$(find "$OUT/logs" -type f 2>/dev/null | wc -l)" "$(find "$OUT/config" -type f 2>/dev/null | wc -l)" "$err_n" "$skip_n" "$ioc_n"
}

do_manifest() {
  if command -v sha256sum >/dev/null 2>&1; then
    ( cd "$OUT" && find . -type f ! -name manifest.sha256 -print0 2>/dev/null | sort -z | xargs -0 sha256sum 2>/dev/null ) > "$OUT/manifest.sha256.tmp" && mv "$OUT/manifest.sha256.tmp" "$OUT/manifest.sha256" || true
  fi
}

# 采集完成后把整个输出目录打包到 ARCHIVE_DIR（默认 /tmp）
do_archive() {
  [ "$NO_ARCHIVE" -eq 1 ] && return 0
  if ! command -v tar >/dev/null 2>&1; then
    log_err "tar not found: archive skipped"; return 0
  fi
  mkdir -p "$ARCHIVE_DIR" 2>/dev/null || { log_err "cannot create archive dir: $ARCHIVE_DIR"; return 0; }
  local base path
  base=$(basename "$OUT")
  path="$ARCHIVE_DIR/${base}.tar.gz"
  [ -e "$path" ] && path="$ARCHIVE_DIR/${base}_$(date +%H%M%S).tar.gz"
  if tar -czf "$path" -C "$(dirname "$OUT")" "$base" 2>/dev/null; then
    ARCHIVE_PATH="$path"
    printf 'archive=%s\n' "$path" | tee -a "$OUT/run_info.txt"
    printf 'archive=%s\n' "$path"
  else
    rm -f "$path"
    log_err "archive failed: $path"
  fi
  return 0
}

run_mod() {
  local name="$1"; shift
  local t0 t1 rc
  t0=$(date +%s)
  "$@"
  rc=$?
  t1=$(date +%s)
  if [ "$rc" -eq 0 ]; then
    printf '[OK] %s (%ss)\n' "$name" "$((t1 - t0))" | tee -a "$OUT/run_info.txt"
  else
    printf '[FAIL] %s (%ss) rc=%s\n' "$name" "$((t1 - t0))" "$rc" | tee -a "$OUT/run_info.txt"
    log_err "module $name failed rc=$rc"
  fi
}

main() {
  local args_copy="$*"
  parse_args "$@"
  init_run $args_copy
  run_mod "M1 meta" do_meta
run_mod "M2 web" do_web
  run_mod "M2 proc/containers" do_containers
  run_mod "M3 logs" do_logs
  run_mod "M4 config" do_config
  run_mod "M5 persistence" do_persistence
  run_mod "M6 snapshots" do_snapshots
  run_mod "M7 db" do_db
  run_mod "M8 ioc" do_ioc
  do_summary
  do_manifest
  run_mod "M9 archive" do_archive
}

if [ "${IR_NO_MAIN:-0}" != "1" ]; then
  main "$@"
fi
