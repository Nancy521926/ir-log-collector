# 应急响应取证工具（Windows: ir_gui.py + ir_collect.ps1 + ir_analyze.py ｜ Linux: ir_collect_linux.sh + ir_analyze_linux.py）

轻量、只读的应急响应取证工具：一键采集现场证据 + 本地离线分析。
- **Windows 版**：兼容 PowerShell 2.0 / .NET 2.0（Server 2008 R2）与 5.1，无外部依赖。
- **Linux 版**：单个 bash 采集脚本 + Python3 标准库分析器，无第三方依赖。

## 最快用法

双击 `启动界面.bat` → 选好取证时间段（默认最近 24 小时）→ 点 **开始一键取证**：自动采集 → 自动分析 → 自动打开 `analysis\analysis.md`。

## 两行命令

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\ir_collect.ps1 -IncidentStart "2026-11-26 00:00" -IncidentEnd "2026-11-28 00:00" -IOC .\ioc.txt -Out E:\case\ir_logs
python .\ir_analyze.py E:\case\ir_logs --start "2026-11-26 00:00" --end "2026-11-28 00:00" --ioc .\ioc.txt
```

非管理员也能跑，缺权限模块降级并写入 summary（`缺权限模块：M3` 等）。

## 图形界面（ir_gui.py + 启动界面.bat）

双击 `启动界面.bat`，或 `python ir_gui.py`。tkinter 标准库实现，无第三方依赖；界面只负责传参与展示，底下调用的仍是同一套 ir_collect.ps1 / ir_analyze.py。

启动器查找顺序：`python\pythonw.exe`（随工具附带的便携 Python 3.10 精简运行时，约 34MB，无需目标机安装 Python）→ PATH 里的 `pythonw.exe` / `pyw.exe` → 常见安装路径（`D:\Base\apps\python310\current`、`%LocalAppData%\Programs\Python\Python310`、`%ProgramFiles%\Python310`）→ PATH 里的 `python.exe`（控制台版窗口）→ 都没有则改用系统自带 PowerShell 直接采集（默认最近 24 小时，只采集；输出目录 `C:\case\ir_logs_<主机>_<时间>`，拷回分析机再跑 `ir_analyze.py`）。拷到目标机时请把整个文件夹（含 `python\`）一起拷走。

- **一键取证**：**开始一键取证** 只读采集当前主机的全部应急现场（系统/安全/应用日志、Web 日志与配置、服务与进程、启动项与注册表、账户与计划任务、网络配置与连接、数据库线索、PowerShell 历史、用户目录痕迹、Prefetch、卷影副本、磁盘工件、浏览器全 Profile、可疑进程内存转储与样本、域控/容器线索、IOC 等），采集成功后自动调用分析器（含结构化解析），完成后按勾选自动打开报告。
- 取证时间段：开始/结束（`YYYY-MM-DD HH:MM`），带「最近 24 小时 / 3 天 / 7 天」快捷填充；默认最近 24 小时。
- **高级选项**默认折叠：输出目录（留空 `C:\case\ir_logs_<主机>_<时间>`）、IOC 文件（可选，每行一个失陷指标）、单文件上限 / 尾部保留 / 总量上限 / SOC 日志天数（默认 200 / 20 / 400 / 3）、「完成后自动打开分析报告」、「同时抓内存镜像（体积大）」、「转储可疑进程内存并拷贝样本（Top3，需管理员）」。
- 其他按钮：**停止**（结束当前进程树）、**分析已有目录…**（对已有采集目录重新分析）、**打开分析报告**、**打开取证目录**。
- 运行中进度条滚动、日志区实时回显；采集目录与报告路径自动记录在状态栏。

## 分析器（ir_analyze.py，Python3 标准库）

- 用法：`python ir_analyze.py <采集目录> [--start "YYYY-MM-DD HH:MM"] [--end ...] [--ioc ioc.txt] [--out 默认 <采集目录>\analysis]`
- 不传 `--ioc` 时自动读取 `<采集目录>\meta\ioc.txt`（采集时 `-IOC` 已写入）。
- 时间窗：`--start/--end` 过滤业务日志；分析 nginx error、nginx 访问（combined / proxy_safe，支持 upstream、upstream_status、request_time 等扩展字段）、apache error/access、tomcat `localhost_access_log`、IIS W3C（时间按 UTC+8 换算，UA 中 `+` 还原空格；有完整文件时跳过 `.head/.tail` 抽样件，避免重复）。
- 输出（UTF-8，csv 带 BOM）：`analysis.md`（结论速览 / 按天与状态码统计 / Top IP/URI/UA / 非2xx3xx URI / 时间窗分段摘要（≤6段）/ 新鲜度 stale/stopped / EventLog 覆盖缺口 / errors 与抽样说明 / NAT 提示（含 M8 摘要的代理行） / IOC 命中列表）、`timeline.csv`、`hits.csv`（含前后上下文）、`stats.json`。
- 抽取字段：`ts,source,src_ip,method,uri,status,bytes,ua,host,extra`（nginx error 事件的 client/request/upstream/upstream_status/request_time）。
- 自动调用 `ir_parse.py` 做结构化解析（见下）；解析摘要追加在 `analysis.md` 的「结构化解析」章节，分析器 stdout 另起一行 `parse: ...`。
- 自动调用 `ir_evtx.py` 解析 `evtx_txt\*.xml`（M15 按时间窗导出的 Security/System/Application/PowerShell/TaskScheduler/WinRM/RDP/Defender/Sysmon 事件文本）：输出 `evtx_timeline.csv`（窗口内事件）、`evtx_suspicious.csv`（可疑进程/脚本/服务安装/账户变更/日志清空，带 score 与标签，自动忽略采集器自身的 PowerShell 脚本块）、`evtx_hits.csv`（IOC 命中事件字段）、`evtx_stats.json`，摘要追加在 `analysis.md` 的「Windows 事件日志解析（evtx_txt）」章节，stdout 另起一行 `evtx: ...`。同时读取 `webroot_recent.csv` / `meta\web_paths.txt`，追加「Web 根目录与近期文件（M14）」章节，stdout 另起一行 `web: ...`。

## 结构化解析器（ir_parse.py，纯标准库）

- 用法：`python ir_parse.py <采集目录> [--out <输出目录>]`（分析器会自动调用）。自身实现 regf hive 二进制解析，不依赖第三方库。
- 解析对象：`registry_hives\`（SYSTEM/SOFTWARE/SAM/DEFAULT 及 `shell\user_hives\*\NTUSER.DAT`）、`disk\Amcache.hve`、`browser\` 下的 Edge/Chrome（History）、Firefox（places.sqlite）。
- 输出（UTF-8，csv 带 BOM）：`reg_autoruns.csv`（Run/RunOnce/Winlogon/AppInit 等自启点）、`reg_services.csv`（服务 ImagePath/ServiceDll/Start）、`reg_userassist.csv`（UserAssist 执行记录，ROT13 解码、运行次数与最后运行时间）、`amcache.csv`（Amcache 程序条目）、`browser_history.csv` / `browser_visits.csv` / `browser_downloads.csv`（URL、标题、访问次数、最近访问时间）、`parse_summary.txt`。
- 限制：不解析 SRUM（ESE 数据库，建议 ESEDatabaseView/dissect.esedb）、不解析 Shimcache 二进制、不解密 Cookies/Login Data、不解析 SAM 口令哈希（建议 Impacket secretsdump 离线解析）。

## 现场证据（采集器）

- **M14 Web 根目录 / 近期文件 / 自定义日志路径（v1.5）**：从 IIS `applicationHost.config`（`physicalPath` / `logFile directory`）、nginx `root|alias|access_log|error_log`、Apache `DocumentRoot|Alias|ErrorLog|CustomLog`、Tomcat `server.xml` 的 `appBase|docBase|AccessLogValve` 及常见默认目录（inetpub/wwwroot、C:\nginx\html、Apache htdocs、phpstudy、tomcat webapps 等）发现 Web 根；发现的自定义日志路径（绝对路径或相对站点根）补齐拷贝到 `<server>\logs\` 并记入 `meta\web_paths.txt`（ROOT / LOGPATH / COPIED_LOG / LOG_UNRESOLVED / LOG_MISSING）。对每个 Web 根在时间窗内（默认最近 7 天，可被 `-IncidentStart/-IncidentEnd` 覆盖）扫描近期变更的 Web 脚本/配置/可执行文件（深度≤8、最多 1000 行、≤10MB 计算 sha256，跳过 node_modules/.git/.svn），写 `webroot_recent.csv`（Flag：SUSPICIOUS_NAME / DOUBLE_EXT / RECENT）。
- **M15 EVTX 事件文本导出（v1.5）**：按时间窗用 `wevtutil qe /q:"*[System[TimeCreated[@SystemTime>=... and <=...]]]" /f:xml /c:20000 /rd:true` 导出 Security、System、Application、PowerShell/Operational、Windows PowerShell、TaskScheduler、WinRM、RDP×2、Defender、Sysmon 到 `evtx_txt\<Channel>.xml`（UTF-8），覆盖/条数/截断信息写 `evtx_txt_info.txt`，供离线分析器解析。
- **M12 可疑进程内存转储与样本**：按评分（热路径 temp/public/appdata、可疑命令参数如 -enc/-w hidden/下载执行、无签名）筛选 Top N 进程（默认 3，`-ProcDumpTop 3`）；对 Top N 用系统自带 `rundll32 comsvcs.dll MiniDump <pid> <dmp> full` 生成 `proc\memory\proc_<pid>_<name>.dmp`（上限 `-ProcDumpMaxMB` 300），并把映像拷贝到 `samples\<pid>_<name>` 同时记录 sha256 到 `proc\suspicious_processes.csv`；Top N 之外只记录不 hash/不 dump。
- **M13 域控/容器**：发现 `C:\Windows\NTDS\NTDS.dit` 且管理员时经 VSS 快照拷贝 `domain\ntds.dit`、`domain\gpo\`（Policies）、`domain\sysvol\`；`domain\domain_info.txt` 记录域信息；`meta\containers.txt` 记录 docker/wsl 线索。
- **浏览器全 Profile**：Edge / Chrome 遍历 `User Data\*\`（Default、Profile *、System Profile 等）收集 History、Login Data、Cookies、Web Data、Bookmarks、Preferences；Firefox 遍历 `Profiles\*` 收集 places.sqlite、cookies.sqlite、key4.db、logins.json、prefs.js、downloads.sqlite。
- **注册表完整 hive**：`registry_hives\` 导出 SYSTEM/SOFTWARE/SECURITY/SAM/DEFAULT，另经 VSS 取各用户 NTUSER.DAT 到 `shell\user_hives\`（用于离线解析 UserAssist/Shimcache/Amcache）。

## Linux 版（ir_collect_linux.sh + ir_analyze_linux.py）

把两个文件拷到目标机（建议 root 运行，无需安装任何东西；python3 可选，仅用于日志时间窗过滤）：

```bash
chmod +x ir_collect_linux.sh ir_analyze_linux.py
sudo ./ir_collect_linux.sh                  # 零参数：最近 24 小时，输出 /tmp/ir_logs_<主机名>_<时间>，自动打包到 /tmp
sudo ./ir_collect_linux.sh -s "2026-12-24 00:00" -e "2026-12-24 23:59" -i ioc.txt -o /tmp/ir_case
python3 ir_analyze_linux.py /tmp/ir_case --start "2026-12-24 00:00" --end "2026-12-24 23:59" --ioc ioc.txt
```

零参数直接执行时：时间窗默认最近 24 小时、输出目录默认 `/tmp/ir_logs_<主机名>_<时间>`、IOC 自动找脚本同目录或当前目录的 `ioc.txt`、采集完自动打包到 `/tmp/<输出目录名>.tar.gz` 并打印路径。

**压缩输出**：采集结束默认把整个输出目录打包成 `/tmp/<输出目录名>.tar.gz`（`-z/--no-archive` 关闭，`--archive-dir DIR` 或环境变量 `IR_TMP_DIR` 改目录），stdout 打印 `archive=<路径>`；分析器默认把 `analysis.md / timeline.csv / ioc_hits.csv` 打包成 `/tmp/ir_analysis_<采集目录名>_<时间>.tar.gz`（`--no-archive` 关闭，`--archive-dir DIR` 改目录），stdout 打印 `archive=<路径>`。

参数（`./ir_collect_linux.sh -h`）：

| 参数 | 默认 | 说明 |
|---|---|---|
| `-o, --out` | `/tmp/ir_logs_<主机名>_<时间>`（`/tmp` 不可写则当前目录） | 输出目录（全部产物只落此处） |
| `-s, --start` | 最近 24 小时 | 时间窗开始（本地时间 `YYYY-MM-DD HH:MM[:SS]`） |
| `-e, --end` | 当前时间 | 时间窗结束 |
| `-i, --ioc` | 自动找脚本同目录或当前目录的 `ioc.txt`（没有则空） | IOC 文件（每行一个失陷指标，写入 `meta/ioc.txt` 并做命中匹配） |
| `-m, --max-file-mb` | 200 | 单文件上限 MB（超过保留尾部） |
| `-t, --tail-mb` | 20 | 截尾时保留的尾部 MB |
| `-c, --total-cap-mb` | 400 | 输出总量软上限 MB（0=不限） |
| `-n, --no-journal` | 关 | 不采集 systemd journal |
| `-z, --no-archive` | 关 | 不把采集输出打包成 `/tmp/<输出目录名>.tar.gz` |
| `--archive-dir DIR` | `/tmp` | 压缩包输出目录（也可用 `IR_TMP_DIR` 环境变量覆盖） |

采集内容（只读，按模块记录到 `run_info.txt`；失败写 `errors.txt`）：
- **meta/**：`host.txt`（主机/内核/发行版/CPU/内存/磁盘/SELinux）、`network.txt`（ip addr/route/neigh、ss 连接（无 ss 回退 netstat）、resolv.conf、hosts、ARP、iptables/nft/firewalld/ufw）、`users.txt`（passwd、last/lastb、who、sudo 组、/proc/modules）、`packages.txt`（rpm/dpkg 包清单 + dpkg/yum/dnf 日志尾）、`tmp_suspicious.txt`（/tmp、/var/tmp、/dev/shm 列表及可疑可执行/脚本）、`web_paths.txt`（从 nginx/apache/tomcat/宝塔配置发现的 ROOT/LOGPATH/COPIED_LOG/LOG_MISSING）、`web_recent.txt` 与采集根目录 `webroot_recent.csv`（时间窗内变更的 php/jsp/aspx/sh/py/pl/war/jar 等，最多 1000 条，带 SUSPICIOUS_NAME/DOUBLE_EXT/RECENT，≤10MB 附 sha256）
- **logs/**：`auth.log`、`secure`、`syslog`、`messages`、`kern.log`、`cron`、`mail`、`ufw.log`、`fail2ban.log`、`audit/audit.log`、`dpkg.log`、`yum.log`、`dmesg.txt`、`nginx/apache/httpd/tomcat` 日志、`mysql/mariadb/redis/postgresql/rabbitmq/elasticsearch` 日志、`wtmp/btmp/lastlog` 及解码文本、`journal/journal.log`（journalctl 按时间窗导出，short-iso）+ `boots.txt`；另含宝塔 `/www/wwwlogs/*.log`、`/www/server/nginx|apache/logs`、`/usr/local/nginx|apache|tomcat/logs`、`/opt/*/logs`。文本日志按时间窗过滤（支持 ISO、`YYYY/MM/DD`、syslog `Mon DD HH:MM:SS`、Web `[dd/Mon/yyyy:...]`、Tomcat、auditd epoch）；无 python3 或超上限时退化为整文件/截尾拷贝。
- **config/**：`/etc/passwd,shadow,group,gshadow,sudoers*,ssh*,pam.d,security,login.defs,profile*,cron*,systemd/system/*,init.d/*,ld.so.preload,ld.so.conf.d*,hosts*,resolv.conf,netplan,network*,iptables/ufw/nftables/firewalld,audit*,rsyslog*,logrotate*,nginx/apache2/httpd/tomcat/mysql/redis/postgresql/docker/containerd/kubernetes/samba/vsftpd 配置, autostart` 等；另含宝塔 `/www/server/nginx|apache/conf`、`/www/server/php/*/etc/php*.conf`、`/www/server/cron/*`、`/www/server/panel/vhost/*`、`/usr/local/nginx|apache|tomcat/conf`、`/data/nginx|apache|wwwlogs`；`root` 与 `/home/*` 的 `.ssh/authorized_keys/config/known_hosts`、`.bashrc/.profile/.zshrc/.config/autostart/*` 等。**history/**：各用户 `.*_history`（bash/zsh/mysql/psql/redis/python 等）。
- **persistence/**：`cron.txt`（/etc/crontab、/etc/cron.d、/var/spool/cron、atq、/var/spool/at*、crontab -l）、`systemd.txt`（自定义 unit 全文 + ExecStart 指向 /tmp、/dev/shm、/var/tmp、/home、/root 的可疑单元 + init.d + rc*.d/systemd 链接）、`ld_preload_modules.txt`（ld.so.preload、modules）、`ssh_sudo_users.txt`（authorized_keys、sudoers.d、非系统 shell 用户、空口令账户）
- **proc/**：`process.txt`（ps 全字段、lsof -i、systemctl list-units/timers/failed）
- **containers/**：docker ps/images/info/inspect（运行中容器）、podman、kubectl pods、/var/lib/docker/containers、/proc/1/cgroup
- **snapshots/**：LVM（vgs/lvs/pvs）、device-mapper、btrfs subvolume/filesystem、zfs/zpool 快照、mdstat
- **db/**：`db_info.txt`（数据库进程、数据目录清单、本机免密 mysql/mariadb 账户与库列表尝试）、`sqlite_files.txt`（/var/www /opt /srv /home /usr/local 下 ≤100MB 的 sqlite/db 线索）+ 前 20 个拷贝到 `db/sqlite/`
- **ioc**：`meta/ioc.txt` + `ioc_hits.txt`（对 logs/config/history/persistence/proc 全量 `grep -F` 固定串匹配）
- 其它：`summary.md`、`errors.txt`、`skipped_big.txt`、`run_info.txt`、`manifest.sha256`、`case_info.txt`

分析器 `ir_analyze_linux.py`（Python3 标准库）：`python3 ir_analyze_linux.py <采集目录> [--start ...] [--end ...] [--ioc ioc.txt] [--out 默认 <采集目录>/analysis]`。解析 auth/secure（SSH 成功/失败/非法用户、sudo 命令、会话）、nginx/apache/httpd/tomcat 与宝塔 `/www/wwwlogs` 访问与错误日志（可疑请求如 ../、union select、/etc/passwd、脚本注入等）、journal/system/cron/auditd 关键事件；自动读取 `meta/ioc.txt` 或 `--ioc` 做 IOC 命中。输出 `analysis.md`、`timeline.csv`（time,epoch,source,kind,sev,user,ip,summary）、`ioc_hits.csv`（time,file,line_no,indicator,line）。

Linux 版限制：无图形界面（命令行）；不解析二进制日志（wtmp/btmp/lastlog 仅解码前 3000 行文本，sqlite 仅收集不解析）；不采集进程内存（Linux 无 comsvcs 等价物，需 LiME/AVML 等外部工具）；不解析 auditd 以外的二进制、不解析 journal 的 JSON 结构（按 short-iso 文本行分析）；不抓磁盘镜像/扇区工件；非 root 运行时部分 `/var/log`、`/etc/shadow`、`journal` 会缺（见 errors.txt）；不主动读取 live 容器的 namespace 内文件；`meta/web_recent.txt` 只列最近 500 条、只看 php/jsp/aspx/sh/py/pl/war/jar 扩展名，不能替代完整 webshell 查杀；日志/配置为“已知常见路径”枚举，自建服务若用非常规目录需自行改 `GLOBS`/`CFG_PATTERNS` 后重跑；已被攻击者删除的历史/日志与内存态无法从本工具取回；本版本已在 Windows Git Bash 用伪造根目录（`IR_ROOT`）做过采集与分析器 mock 测试，尚未在真实 Linux 发行版上实机验证。

## 验收测试

```powershell
python tests\make_mock.py && python tests\test_analyze.py    # 分析器 mock 测试（9 行，窗口过滤/IOC/格式断言）
powershell -NoProfile -ExecutionPolicy Bypass -File tests\test_collect.ps1   # 采集器测试（39 项）
python tests\test_gui.py                                     # GUI 冒烟（时间窗校验 + 分析链路 + 一键取证链路，输出 TEST_GUI OK）
python tests\test_linux.py                                   # Linux 版测试（bash -n + analyzer mock + Git Bash 伪造根目录采集，输出 TEST_LINUX OK）
```

`test_collect.ps1` 覆盖：VRRP/HSRP/网关 MAC 与 nginx 多 server 块解析单测；管理员全量采集（产物完整、manifest sha256 抽验、summary 章节）；临时 `C:\nginx` mock（300MB access.log 头 1MB/尾 20MB 抽样、head/tail 大小、proxy_pass 识别、error 新于 access→stopped、freshness.csv 状态）；以 `NT AUTHORITY\LOCAL SERVICE` 计划任务模拟非管理员（run_info admin=False、summary 仍产出、`缺权限模块：M3`）。测试结束自动清理临时计划任务与 `C:\nginx`。

## 参数（ir_collect.ps1）

| 参数 | 默认 | 说明 |
|---|---|---|
| `-Out` | `C:\case\ir_logs_<主机名>_<yyyyMMdd_HHmmss>` | 输出目录（全部产物只落此处） |
| `-IncidentStart` / `-IncidentEnd` | 空 | 事件窗口，只影响覆盖缺口判定与 summary 标注，不影响全量导出 |
| `-IOC` | 空 | 关键词文件（IP/域名/URL/UA，每行一个），写入 meta 供分析器使用 |
| `-MaxFileMB` | 200 | 单文件超过则走头+尾抽样 |
| `-TailMB` | 20 | 抽样时的尾部大小 |
| `-TotalCapMB` | 400 | 业务日志（M4）全量拷贝的总量上限，超过后的文件走抽样 |
| `-SocDays` | 3 | SOC agent 目录中最近 N 天日志才收（单文件 ≤50MB） |
| `-ProcDumpTop` | 3 | 对评分最高的前 N 个可疑进程做 hash/样本拷贝/minidump；0 关闭 M12 转储 |
| `-ProcDumpMaxMB` | 300 | 单个进程 minidump 上限，超过则记录 note 不保留 |
| `-MemDump` | 关 | 整机内存镜像（需 `tools\winpmem_*`，体积大） |

## 输出目录

```
ir_logs_<host>_<ts>\
├─ meta\            host.txt（主机身份/网络）、ipconfig.txt、arp.txt、route.txt、netstat.txt、hosts.txt、proxy.txt、systeminfo.txt
├─ proc\            processes.csv（名/PID/路径/命令行）、services.csv、sc_query.txt、suspicious_web.csv、suspicious_processes.csv、proc_analysis_info.txt、memory\（可疑进程 minidump）、samples\（可疑进程映像拷贝）
├─ evtx\            *.evtx（各通道导出）   Archive-Security-YYYYMMDD.evtx（最新一份）
├─ evtx_info.txt    通道、maxSize、retention、numberOfLogRecords、最早/最新事件时间、是否已滚动
├─ nginx\           conf\**、logs\**（全量或 .head/.tail）、nginx_T.txt
├─ tomcat\          conf\server.xml、logs\**、access_valve.txt
├─ iis\             W3SVC 日志、applicationHost.config（有 w3wp 才做）
├─ apache\          conf\httpd.conf、logs\
├─ soc\             安全 agent 目录清单与近期日志
├─ persist\         tasks.csv、tasks_dir.csv、run_startup.txt、ifeo.txt、wmi_sub.txt、users.txt、firewall_rules.txt
├─ reg\             Run/RunOnce/Winlogon/AppInit_DLLs/SessionManager .reg 导出
├─ registry_hives\  SYSTEM / SOFTWARE / SECURITY / SAM / DEFAULT 完整 hive（reg save，供离线解析 Shimcache/Amcache/UserAssist 等）
├─ shell\           ps_history\<用户>__ConsoleHost_history.txt、transcripts\（PowerShell 转录）
├─ files\           user_files.txt（桌面/下载/文档/Recent/启动 文件痕迹）
├─ browser\         Edge / Chrome 全 Profile（History/Cookies/Login Data/Web Data/Bookmarks/Preferences）、Firefox 全 Profile（places/cookies/key4/logins/prefs/downloads）、360 默认配置
├─ domain\          domain_info.txt、ntds.dit、gpo\、sysvol\（仅域控且管理员）
├─ db\              db_info.txt（数据库服务/配置/Web 数据文件线索）、conf\、files\
├─ analysis\        ir_analyze.py + ir_parse.py 输出：analysis.md、timeline.csv、hits.csv、stats.json、reg_*.csv、amcache.csv、browser_*.csv、parse_summary.txt
├─ disk\         $MFT（快照卷原始解析）、$UsnJrnl_J.csv（fsutil 导出）、SRUDB.dat、Amcache.hve、disk_info.txt
├─ memory\       memdump_<host>.raw（-MemDump 时由 tools\winpmem* 采集）、memory_info.txt
├─ meta\            另含 dns_cache.txt、sessions.txt、smb.txt、prefetch.txt、shadow_copies.txt、wlan.txt、extra_inventory.txt、ioc.txt
├─ persist\         另含 defender.txt（Defender 状态与排除项）、bits.txt（BITS 任务）
├─ logs_freshness.csv   日志新鲜度表
├─ skipped_big.txt 被跳过的 evtx（>MaxFileMB）
├─ sampling.txt     走头/尾抽样的业务日志偏移说明
├─ errors.txt       模块失败（ERR <模块> <消息>）
├─ run_info.txt     [OK/FAIL/N/A] + 耗时、参数
├─ summary.md       中文结论（UTF-8 BOM）
├─ manifest.csv     rel_path,size,mtime,sha256
└─ meta\manifest.json 主机、用户、时间、参数、模块耗时
```

## 判定规则

- **stale**（logs_freshness.csv / summary）：① `state=stale`：文件 mtime 距今 > 48h 且 service_running=1；② 同类（同子目录）日志中某份 mtime 明显偏旧（早于同类最新 48h 以上）；③ `state=stopped`（疑似停写）：同目录 error 日志最新写入时间晚于 access 日志（同时刻按文件名）3 小时以上。说明列写明命中的规则。
- **已滚动**：`evtx_info.txt` 中每通道最早事件时间晚于 `-IncidentStart` → `rolled=YES`，summary 标「已滚动，事件窗口缺失」。
- **代理/网关**：从 nginx/apache 配置抽 `listen / server_name / proxy_pass / upstream`；有 `proxy_pass` 则在 summary 写「本机是反向代理网关：listen X → proxy_pass Y」，并提醒日志 client 可能是 NAT 地址。ARP 中 `00-00-5e-00-xx-xx` 标「疑似 VRRP 虚拟 IP / NAT 网关」，`00-00-0c-07-ac-xx` 标「疑似 HSRP」。
- **大文件**：业务日志 > `-MaxFileMB` 或 M4 总量超过 `-TotalCapMB` → 用 FileStream Seek 写 `<name>.head`（头 1MB）+ `<name>.tail`（尾 `-TailMB`MB），偏移写入 `sampling.txt`，不记入 `skipped_big.txt`。evtx 超过上限则跳过并写 `skipped_big.txt`。

## 限制

- evtx 只导出不解析（分析器读不到 evtx 内容；事件类异常速览由采集器用 wevtutil XPath 提取）。
- 目标机无某类 Web 服务则该模块记 N/A。
- PS2 无 `Compress-Archive`/`ZipFile`；大文件抽样用 `FileStream`；事件取时间用 `wevtutil qe /f:xml`，不渲染 Message。
- IIS 日志仅当存在 `w3wp` 进程时采集；W3C 格式按 `#Fields:` 动态解析。
- `-TotalCapMB` 只统计 M4 全量拷贝，超大文件抽样不计入全量上限。
- `disk\`：需管理员（VSS 快照在结束时自动删除）；`$MFT` 通过快照卷原始 NTFS 解析提取，上限 1GB（超过截断并在 disk_info.txt 记录 total/bytes/runs）；`$UsnJrnl_J.csv` 为 `fsutil usn readjournal C: csv` 全量导出，可能较大（数十 MB~GB）；`$MFT` 解析覆盖单条 `$DATA` 运行表，极端碎片化（含 attribute list）时有缺口。
- `memory\`：仅在勾选「同时抓内存镜像」或传 `-MemDump` 时执行；依赖 `tools\winpmem_mini_x64_rc2.exe`（Velocidex WinPmem v4.0.rc1，Velocidex 数字签名，SHA-256 `A4D516B6FCAF3B5B1D4EE709CE86F8EABF1D8028B3A83101479B7568B933D21B`；32 位用 `winpmem_mini_x86.exe`）。镜像大小约等于物理内存，耗时数分钟，注意输出盘空间。未实际测试本机内存转储。
- `proc\memory\`（M12）：仅对评分 Top N（默认 3）的可疑进程做 `comsvcs.dll MiniDump full`，需要管理员；`comsvcs` 参数路径不能含空格（脚本会在含空格时跳过并写 note）；转储用系统自带组件，可能被安全软件拦截。样本为映像文件原样拷贝（上限 `-MaxFileMB`），不保证是恶意样本本体。
- 结构化解析：`ir_parse.py` 只解析注册表 hive（regf）与浏览器 SQLite，不解码加密 Cookie/口令；SAM 不解析哈希；SRUM（SRUDB.dat，ESE）未解析，需外部工具；Amcache 只解析 Current 索引条目；UserAssist 覆盖 HKCU 用户 hive。

## 参考的开源 DFIR 工具（取证覆盖面借鉴）

- [Velociraptor](https://github.com/VelociraptorProject/velociraptor)：VQL artifact 化采集、按时间窗/条件过滤、哈希与证据打包
- [DFIR-ORC](https://github.com/DFIR-ORC/dfir-orc)：Windows 证据采集，按挥发度顺序采集、采集清单
- [Live-Forensicator](https://github.com/Johnng007/Live-Forensicator)：Windows 原始工件（hive/Prefetch/$MFT/$UsnJrnl/SRUM/Defender 隔离/浏览器库/RDP 缓存等）、SHA-256 清单、可选加密与内置初筛
- [artifactcollector](https://github.com/forensicanalysis/artifactcollector)：面向多平台的 YAML 可配置工件采集代理
- [KAPE](https://www.kroll.com/kape)：triage 目标/解析目标分离（Targets & Modules）

磁盘/内存工件：`disk\` 通过系统自带 VSS + FileStream/fsutil 实现原生采集（无外部依赖）；内存镜像随工具附带 Velocidex WinPmem 单文件 exe（`tools\`，开源，[WinPmem](https://github.com/Velocidex/WinPmem)）。

本工具主体保持「纯 PowerShell 2.0/5.1 + Python3 标准库、零外部依赖」的轻量落地点：补齐了完整注册表 hive、Defender 排除项、BITS、WLAN、浏览器历史/书签、PowerShell 转录等；`manifest.csv`（含 sha256）等价于开源工具的采集清单。

## 版本

- Linux v1.3（2026-12-24）：零参数即可直接跑——`-s` 默认最近 24 小时、`-o` 默认 `/tmp/ir_logs_<主机名>_<时间>`（`/tmp` 不可写则当前目录）、`-i` 自动找脚本同目录或当前目录 `ioc.txt`；usage 与 README 同步更新；`TEST_LINUX OK`。\n- Linux v1.2（2026-12-24）：对齐 Windows v1.5 的 M14——新增 `do_web` 模块（M2 web）：从 /etc/nginx、/etc/apache2、/etc/httpd、宝塔 `/www/server/*`、/usr/local nginx/apache/tomcat、/opt/tomcat 等配置解析 root/alias/DocumentRoot/access_log/error_log/CustomLog/appBase/docBase/AccessLogValve directory，发现 Web 根与自定义日志；自定义日志按时间窗补拷到 `logs/<原路径>` 并记 `meta/web_paths.txt`（ROOT/LOGPATH/COPIED_LOG/LOG_MISSING）；新增结构化 `webroot_recent.csv` 与可疑标记（含内容 WEBSHELL_HINT），分析器新增 `## Web 根目录与近期文件（M14）` 章节与 stdout `web:` 行；`test_linux.py` 夹具补配置解析/自定义日志/webshell 标记断言，`TEST_LINUX OK`。
- Linux v1.1（2026-12-24）：覆盖补强——修 glob 循环根目录前缀 bug（原 `for f in $R$GLOBS` 仅首个模式带根前缀，fake-root 测试下 `/www/wwwlogs` 等未命中）；新增 `meta/packages.txt`、`meta/tmp_suspicious.txt`、`meta/web_recent.txt`；日志/配置补宝塔（/www/wwwlogs、/www/server/*）、/usr/local nginx/apache/tomcat、/data 路径；持久化补 at 目录、rc*.d 与 systemd 链接；容器补 docker inspect；无 ss 回退 netstat；分析器 Web 分类补 `/www/wwwlogs` 及通用 access/error 日志；`TEST_LINUX OK`。
- Linux v1.0（2026-12-24）：新增 Linux 版——`ir_collect_linux.sh`（bash 采集：时间窗过滤日志、/etc 与家目录配置与历史、cron/systemd/ld.so.preload 持久化、进程网络、容器、LVM/btrfs/ZFS 快照、数据库线索、IOC 命中、manifest.sha256；采集结束默认打包至 `/tmp/<输出目录名>.tar.gz`）+ `ir_analyze_linux.py`（标准库离线分析：SSH/sudo/Web 可疑请求/审计事件时间线 + IOC 命中；默认把分析产物打包至 `/tmp/ir_analysis_<目录名>_<时间>.tar.gz`）；`tests/test_linux.py`（bash -n + analyzer mock + Git Bash 伪造根目录采集，含压缩包校验）通过，输出 `TEST_LINUX OK`。
- v1.4（2026-12-24）：四项补齐——M12 可疑进程内存转储与样本（Top N 评分、`proc\memory\`、`samples\`、`suspicious_processes.csv`）、浏览器全 Profile（Edge/Chrome/Firefox 的 History/Cookies/Login Data/Web Data/bookmarks 等）、M13 域控/容器线索（`domain\`：NTDS/GPO/SYSVOL，`meta\containers.txt`）、`ir_parse.py` 纯标准库结构化解析（hive→自启/服务/UserAssist/Amcache，浏览器 SQLite→历史/下载）；分析器自动调用并把解析摘要写进 `analysis.md`；GUI 增加「转储可疑进程内存并拷贝样本」勾选。已验证：M12 单测（ps_test8 候选 score5，minidump 996959B、样本 491520B、sha256 正常）、ir_parse 解析 out_v14 数据（autoruns=78 services=717 userassist=132 amcache=2 browser=1）、`test_gui` 通过。
- v1.4（2026-12-25）：`启动界面.bat` 修复目标机无 `pythonw` 报错——不再依赖写死的 `D:\Base\...`，按「随包便携运行时 `python\` → PATH pythonw/pyw → 常见安装路径 → PATH python → PowerShell 直接采集」逐级回退；工具目录新增精简便携 Python 3.10 运行时 `python\`（约 34MB，含 tkinter/tcl、sqlite3、标准库；已实测可启动 `ir_gui.py`）；README 同步部署说明。
- v1.3（2026-12-24）：新增 M10 磁盘工件（VSS 快照 → `disk\$MFT`、`$UsnJrnl_J.csv`、`SRUDB.dat`、`Amcache.hve`）与 M11 内存镜像（`-MemDump` + 内置 `tools\winpmem_mini_x64_rc2.exe`，GUI 高级选项勾选）；实机跑通：`$MFT` 407.8MB/3 runs、USN CSV 67.5MB、errors 0、快照自动删除。
- v1.2（2026-12-24）：完善 M9 补充取证——新增完整注册表 hive 导出（registry_hives\）、Defender 状态与排除项、BITS 任务、WLAN 配置、浏览器历史/书签、PowerShell 转录；与开源 DFIR 工具（Velociraptor、DFIR-ORC、Live-Forensicator、artifactcollector、KAPE）的取证覆盖面做了对照补齐（材料来源见下）。
- v1.1（2026-12-24）：新增 M9 补充取证（DNS 缓存、会话、SMB、防火墙规则、PowerShell 历史、用户目录痕迹、Prefetch、卷影副本、数据库线索）；注册表扩展 Winlogon / AppInit_DLLs / SessionManager；GUI 改为「一键取证」（采集成功自动分析，高级选项折叠）。
- v1.0（2026-12-24）：首版。M1–M8、离线分析器、mock 样本与验收脚本。
