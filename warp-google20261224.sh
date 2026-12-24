#!/usr/bin/env bash
# =============================================================================
#  WARP 一键脚本 v2.8 —— Cloudflare 官方客户端 + Google 系动态全走 WARP
#
#  v2.8 变更:
#    - Google 系固定走 IPv4: 分发器按原始 IPv4 目标连接(不再交给 WARP 解析域名), 检测同样走 IPv4;
#      直连与 WARP 模式下都拒绝 Google IPv6 80/443 使其回落 IPv4 (BLOCK_IPV6=0 可关闭)
#    - Endpoint 轮换按最近结果排序: 可用优先, 受限/连不上排最后; 轮换结果同步到菜单标记
#
#  v2.7 变更(稳定性修复, 分流与判定策略不变):
#    - 兼容 Python 3.6 (EL8 默认版本)
#    - 修复 warp-sni 在 Python 3.12+ 下有活动连接时无法停止
#    - 看门狗发现 WARP 模式下 warp-sni 未运行时拉起, 拉不起则摘除规则放行
#    - 手动切换/测试 Endpoint 期间看门狗让行; endpoint-test 中断后也恢复原 Endpoint
#    - 引擎脚本原子替换; rollback 同时恢复 Python 模块; 升级时先停检测守护
#    - 升级安装保留 redsocks 安装来源, 卸载可正确移除
#    - Google 规则无变化时不再每分钟重写(命中计数不再被清零)
#
#  v2.6 变更:
#    - 重做 Gemini 地区限制识别(此前"永远判可用"): 不再依赖单一的 aistudio 跳转, 改为多信号:
#        1) gemini.google.com 首页标记 45631641,null,true(可用) / false(受限)
#        2) 首页内 Google 识别的出口国家码 ,2,1,200,"XXX" 命中不支持名单(GEMINI_UNSUPPORTED_COUNTRIES)
#           (取不到时依次用 jules/opal/flow.google.com 取国家码)
#        3) aistudio.google.com 被跳转到 /docs/available-regions
#        4) 直连无决定性证据时, 与 WARP 出口同一页面差分对照(WARP 可用而直连无正向标记 => 直连受限)
#      回切 DIRECT 需要"正向证据"(标记为 true), 不再把"没发现问题"当作可用。
#    - warp gemini-debug 打印全部判定依据并保存原始页面; 日志每轮输出各信号取值
#    - 新增 warp endpoint-test: 逐个自动测试全部候选 Endpoint 并在菜单第 11 项标出可用/受限/连不上
#
#  v2.5 变更(沿用):
#    - 取消"仅 Gemini 三域名"分流: WARP 模式下 Google 系(Google 官方公布的 IP 段, 80/443 TCP)全部走 WARP。
#      IP 段来源: https://www.gstatic.com/ipranges/goog.json (缓存 7 天), 抓取失败时使用内置主要网段兜底;
#      QUIC(UDP 443) 拒绝以回落 TCP, Google IPv6(80/443) 拒绝以回落 IPv4。
#
#  v2.4 变更(沿用):
#    - WARP 代理未就绪时 2 分钟快速重试(不再空等 30~60 分钟)
#    - 修复 IP 缓存被 tee 截断的竞态
#    - 开机自启动(warp autostart on|off|status)
#    - Endpoint 自动轮换成功后重启 WARP 相关服务(不重启系统; ENDPOINT_SWITCH_ACTION=restart|none, 含防循环保护)
#    - warp google-on / google-off / google-auto (别名 gemini-*) / endpoints / endpoint-set / restart-warp / gemini-debug
#    - 菜单: Google 直连/WARP 手动切换(10)、手动选择 Endpoint(11, 每个候选一个选项)
#
#  设计原则:
#    1. 非 Google 系 (extra.list): 完整保留原版解析机制 + WARP_GOOGLE(redsocks) +
#       WARP_GOOGLE_X6(IPv6回落)，全局 WARP 服务始终保持运行。
#    2. Google 系动态分流:
#       - 默认 DIRECT；多信号判定 Gemini 受限(或与 WARP 出口差分对照直连不可用)时, 整个 Google 系切到 WARP
#       - 30~60 分钟独立随机检测；连续两轮独立直连确认恢复后回归 DIRECT
#       - WARP 出口仍受限自动轮换 Endpoint（游标轮询 + 备份回滚 + 全败暂留 WARP）, 成功后重启 WARP 相关服务
# =============================================================================

trap '' HUP

CONF_DIR=/etc/warp-google
LIB_DIR=/usr/local/lib/warp-google
LOG_DIR=/var/log/warp-google
BACKUP_BASE=/var/backups/warp-google
ENGINE=/usr/local/bin/warp-google
SHORTCUT=/usr/local/bin/warp
PROXY_PORT=40000
REDIR_PORT=12345
SNI_PORT=12350
DIRECT_MARK=0x5752

RED=$'\033[0;31m'; GREEN=$'\033[0;32m'; YELLOW=$'\033[0;33m'; CYAN=$'\033[0;36m'; NC=$'\033[0m'
info() { echo -e "${CYAN}$*${NC}"; }
ok()   { echo -e "${GREEN}✓ $*${NC}"; }
warn() { echo -e "${YELLOW}! $*${NC}"; }
err()  { echo -e "${RED}✗ $*${NC}"; }
die()  { err "$*"; exit 1; }

show_banner() {
    [ -t 1 ] && clear
    echo -e "${CYAN}"
    echo "╔══════════════════════════════════════════════════════╗"
    echo "║   WARP 一键脚本 v2.8 - Google 直连优先 & 动态全走 WARP ║"
    echo "║   extra.list 稳定保留 · 防竞态锁 · 游标轮换 · 随机检测 ║"
    echo "╚══════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

detect_env() {
    [ "$(id -u)" -eq 0 ] || die "请使用 root 运行！"
    [ -f /etc/os-release ] || die "无法检测系统"
    # shellcheck disable=SC1091
    . /etc/os-release
    OS=${ID:-unknown}; OS_LIKE=${ID_LIKE:-}; OS_VER=${VERSION_ID:-}; CODENAME=${VERSION_CODENAME:-}

    case " $OS $OS_LIKE " in
        *" ubuntu "*|*" debian "*) PKG=apt ;;
        *" rhel "*|*" centos "*|*" fedora "*|*" rocky "*|*" almalinux "*|*" ol "*)
            if command -v dnf >/dev/null 2>&1; then PKG=dnf; else PKG=yum; fi ;;
        *) die "不支持的系统: $OS (支持 Debian/Ubuntu/RHEL 系)" ;;
    esac

    case "$(uname -m)" in
        x86_64|amd64)  ARCH=amd64 ;;
        aarch64|arm64) ARCH=arm64 ;;
        *) die "不支持的 CPU 架构: $(uname -m) (WARP 官方仅提供 amd64/arm64)" ;;
    esac

    [ -d /run/systemd/system ] || die "未检测到 systemd，无法安装(容器/精简环境不支持)"
    echo -e "${GREEN}系统: $OS $OS_VER ${CODENAME:+($CODENAME) }$ARCH${NC}"

    case "$(systemd-detect-virt 2>/dev/null)" in
        openvz|lxc|lxc-libvirt) warn "检测到 $(systemd-detect-virt) 容器虚拟化，可能缺少 iptables nat/mark 模块，若失败请换 KVM 机型" ;;
    esac
}

pkg_install() {
    case $PKG in
        apt) DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ;;
        *)   $PKG install -y "$@" ;;
    esac
}

backup_existing() {
    local has_old=0 ts bdir
    [ -e "$ENGINE" ] && has_old=1
    [ -d "$CONF_DIR" ] && has_old=1
    ls /etc/systemd/system/warp-*.service /etc/systemd/system/warp-*.timer >/dev/null 2>&1 && has_old=1
    [ "$has_old" -eq 0 ] && return 0

    ts=$(date +%Y%m%d-%H%M%S)
    bdir="$BACKUP_BASE/$ts"
    mkdir -p "$bdir/systemd" "$bdir/conf"
    [ -e "$ENGINE" ] && cp -a "$ENGINE" "$bdir/warp-google.bin"
    [ -d "$CONF_DIR" ] && cp -a "$CONF_DIR/." "$bdir/conf/"
    [ -d "$LIB_DIR" ] && cp -a "$LIB_DIR" "$bdir/lib"
    cp -a /etc/systemd/system/warp-*.service /etc/systemd/system/warp-*.timer "$bdir/systemd/" 2>/dev/null || true
    command -v iptables-save >/dev/null 2>&1 && iptables-save > "$bdir/iptables.v4.rules" 2>/dev/null || true
    command -v ip6tables-save >/dev/null 2>&1 && ip6tables-save > "$bdir/iptables.v6.rules" 2>/dev/null || true
    {
        echo "# Backup created at $(date -Iseconds)"
        iptables -w -t nat -S WARP_GOOGLE 2>/dev/null || true
        iptables -w -t filter -S WARP_GOOGLE_F 2>/dev/null || true
        ip6tables -w -t filter -S WARP_GOOGLE_X6 2>/dev/null || true
    } > "$bdir/rules-manifest.txt"
    ln -sfn "$bdir" "$BACKUP_BASE/latest"

    # 仅保留最近 5 份带时间戳的备份目录（不删除 manual-*）
    ls -1dt "$BACKUP_BASE"/20* 2>/dev/null | tail -n +6 | xargs -r rm -rf --
    ok "已自动备份原有脚本与配置至: $bdir"
}

write_python_modules() {
    mkdir -p "$LIB_DIR" "$LOG_DIR"

    cat > "$LIB_DIR/sni_proxy.py" << 'SNI_EOF'
#!/usr/bin/env python3
"""
Transparent TCP forwarder for Google traffic (WARP mode).
iptables redirects TCP 80/443 destined to Google IP ranges here; every connection is forwarded
through Cloudflare WARP (SOCKS5 127.0.0.1:PROXY_PORT) to the original destination IPv4 (ATYP=1),
so WARP never resolves the name itself and egress stays IPv4. TLS SNI / HTTP Host is used for stats only.
Connections carrying SO_MARK(DIRECT_MARK) never reach this process (nat chain RETURNs them).
"""
import asyncio
import json
import os
import signal
import socket
import struct
import sys
import time

SO_ORIGINAL_DST = 80
SO_MARK = 36

CONF_FILE = "/etc/warp-google/warp-google.conf"
STATS_FILE = "/run/warp-google/sni-stats.json"


def load_conf():
    cfg = {"PROXY_PORT": 40000, "SNI_PORT": 12350, "DIRECT_MARK": 0x5752}
    if os.path.exists(CONF_FILE):
        with open(CONF_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k in ("PROXY_PORT", "SNI_PORT"):
                    try:
                        cfg[k] = int(v)
                    except ValueError:
                        pass
                elif k == "DIRECT_MARK":
                    try:
                        cfg[k] = int(v, 0)
                    except ValueError:
                        pass
    return cfg


CFG = load_conf()
MAX_STAT_HOSTS = 200  # 限制统计条目, 避免长期运行内存与统计文件无限增长
STATS = {
    "started_at": int(time.time()),
    "warp_total": 0,
    "warp_hosts": {},
}
LAST_FLUSH_TS = 0.0


def flush_stats(force: bool = False):
    global LAST_FLUSH_TS
    now = time.monotonic()
    total = STATS["warp_total"]
    if not force and (now - LAST_FLUSH_TS) < 10.0 and (total % 20 != 1):
        return
    try:
        os.makedirs(os.path.dirname(STATS_FILE), exist_ok=True)
        tmp = STATS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(STATS, f, ensure_ascii=False)
        os.replace(tmp, STATS_FILE)
        LAST_FLUSH_TS = now
    except Exception:
        pass


def set_nodelay(writer: asyncio.StreamWriter):
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass


def parse_tls_sni(data: bytes):
    if len(data) < 5 or data[0] != 0x16:
        return None
    record_len = int.from_bytes(data[3:5], "big")
    if len(data) < 5 + record_len:
        return "NEED_MORE"
    pos = 5
    end = 5 + record_len
    if pos + 4 > end or data[pos] != 0x01:
        return None
    hs_len = int.from_bytes(data[pos + 1:pos + 4], "big")
    pos += 4
    hs_end = min(end, pos + hs_len)
    if pos + 34 > hs_end:
        return None
    pos += 2 + 32
    if pos + 1 > hs_end:
        return None
    sid_len = data[pos]
    pos += 1 + sid_len
    if pos + 2 > hs_end:
        return None
    cs_len = int.from_bytes(data[pos:pos + 2], "big")
    pos += 2 + cs_len
    if pos + 1 > hs_end:
        return None
    comp_len = data[pos]
    pos += 1 + comp_len
    if pos + 2 > hs_end:
        return None
    ext_total = int.from_bytes(data[pos:pos + 2], "big")
    pos += 2
    ext_end = min(hs_end, pos + ext_total)
    while pos + 4 <= ext_end:
        ext_type = int.from_bytes(data[pos:pos + 2], "big")
        ext_len = int.from_bytes(data[pos + 2:pos + 4], "big")
        pos += 4
        if pos + ext_len > ext_end:
            break
        if ext_type == 0x0000 and ext_len >= 2:
            list_len = int.from_bytes(data[pos:pos + 2], "big")
            p = pos + 2
            lend = min(pos + ext_len, p + list_len)
            while p + 3 <= lend:
                name_type = data[p]
                name_len = int.from_bytes(data[p + 1:p + 3], "big")
                p += 3
                if p + name_len > lend:
                    break
                if name_type == 0:
                    host = data[p:p + name_len].decode("ascii", errors="ignore")
                    return host.strip().rstrip(".").lower()
                p += name_len
        pos += ext_len
    return None


def parse_http_host(data: bytes):
    try:
        head = data.split(b"\r\n\r\n", 1)[0].decode("latin1", errors="ignore")
        for line in head.split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() == "host":
                    host = v.strip()
                    if ":" in host:
                        host = host.split(":", 1)[0]
                    return host.rstrip(".").lower()
    except Exception:
        pass
    return None


async def read_initial_payload(reader: asyncio.StreamReader, orig_port: int):
    buf = bytearray()
    deadline = time.monotonic() + 2.0
    while len(buf) < 16384:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        try:
            chunk = await asyncio.wait_for(reader.read(4096), timeout=rem)
        except (asyncio.TimeoutError, Exception):
            break
        if not chunk:
            break
        buf.extend(chunk)
        if buf[0] == 0x16:
            sni = parse_tls_sni(bytes(buf))
            if sni == "NEED_MORE":
                continue
            return bytes(buf), sni
        if orig_port == 80 or buf.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ")):
            if b"\r\n\r\n" in buf:
                return bytes(buf), parse_http_host(bytes(buf))
            continue
        return bytes(buf), None
    if buf and buf[0] == 0x16:
        sni = parse_tls_sni(bytes(buf))
        return bytes(buf), (None if sni == "NEED_MORE" else sni)
    return bytes(buf), parse_http_host(bytes(buf))


def socks_connect_request(orig_ip: str, port: int) -> bytes:
    """固定按原始目标 IPv4 连接(ATYP=1): 交给 WARP 解析域名时可能走 IPv6 出口。"""
    return b"\x05\x01\x00\x01" + socket.inet_aton(orig_ip) + struct.pack("!H", port)


async def open_socks5(port: int, orig_ip: str):
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection("127.0.0.1", CFG["PROXY_PORT"]), timeout=10.0
    )
    try:
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        resp = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
        if resp != b"\x05\x00":
            raise ConnectionError(f"SOCKS5 auth rejected: {resp!r}")
        req = socks_connect_request(orig_ip, port)
        writer.write(req)
        await writer.drain()
        hdr = await asyncio.wait_for(reader.readexactly(4), timeout=10.0)
        if hdr[1] != 0x00:
            raise ConnectionError(f"SOCKS5 connect failed code={hdr[1]}")
        atyp = hdr[3]
        if atyp == 1:
            await reader.readexactly(6)
        elif atyp == 3:
            alen = (await reader.readexactly(1))[0]
            await reader.readexactly(alen + 2)
        elif atyp == 4:
            await reader.readexactly(18)
        return reader, writer
    except Exception:
        writer.close()
        raise


async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter):
    try:
        while True:
            data = await src.read(32768)
            if not data:
                try:
                    if dst.can_write_eof():
                        dst.write_eof()
                        await dst.drain()
                except Exception:
                    pass
                break
            dst.write(data)
            await dst.drain()
    except Exception:
        dst.close()  # 一端异常时关闭对端, 让反向 pipe 也能结束, 避免连接残留


async def handle_client(c_reader: asyncio.StreamReader, c_writer: asyncio.StreamWriter):
    u_writer = None
    try:
        set_nodelay(c_writer)
        raw_sock = c_writer.get_extra_info("socket")
        if raw_sock is None:
            return
        try:
            raw_dst = raw_sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
            _, orig_port, ip_bytes, _ = struct.unpack("!HH4s8s", raw_dst)
            orig_ip = socket.inet_ntoa(ip_bytes)
        except Exception:
            return

        if orig_ip == "127.0.0.1" and orig_port == CFG["SNI_PORT"]:
            return

        initial, host = await read_initial_payload(c_reader, orig_port)
        key = host or f"unknown:{orig_ip}"
        STATS["warp_total"] += 1
        hosts = STATS["warp_hosts"]
        hosts[key] = hosts.get(key, 0) + 1
        if len(hosts) > MAX_STAT_HOSTS:
            top = sorted(hosts.items(), key=lambda kv: kv[1], reverse=True)
            STATS["warp_hosts"] = dict(top[:MAX_STAT_HOSTS // 2])
        u_reader, u_writer = await open_socks5(orig_port, orig_ip)

        set_nodelay(u_writer)
        flush_stats(force=False)

        if initial:
            u_writer.write(initial)
            await u_writer.drain()

        await asyncio.gather(pipe(c_reader, u_writer), pipe(u_reader, c_writer))
    except Exception:
        pass
    finally:
        flush_stats(force=False)
        for w in (u_writer, c_writer):
            if w is not None:
                try:
                    w.close()
                except Exception:
                    pass


async def main():
    stop_event = asyncio.Event()
    loop = asyncio.get_event_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop_event.set)
    try:
        loop.add_signal_handler(signal.SIGUSR1, lambda: flush_stats(force=True))
    except Exception:
        pass

    server = await asyncio.start_server(handle_client, "127.0.0.1", CFG["SNI_PORT"], reuse_address=True)
    flush_stats(force=True)
    try:
        await stop_event.wait()
    finally:
        # 不等待 wait_closed(): Python 3.12.1+ 会等到所有连接结束, 导致 systemctl stop 卡住
        server.close()
        flush_stats(force=True)


def run():
    # 不用 asyncio.run(), 以兼容 Python 3.6
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        loop.run_until_complete(main())
        all_tasks = asyncio.all_tasks if sys.version_info >= (3, 7) else asyncio.Task.all_tasks
        pending = [t for t in all_tasks(loop) if not t.done()]
        for task in pending:
            task.cancel()
        if pending:
            loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
    finally:
        loop.close()


if __name__ == "__main__":
    run()
SNI_EOF
    chmod 755 "$LIB_DIR/sni_proxy.py"

    cat > "$LIB_DIR/gemini_mgr.py" << 'MGR_EOF'
#!/usr/bin/env python3
"""
Gemini Direct-First Dynamic Routing & Health Check Manager.
States: DIRECT | WARP | SWITCHING | ERROR
"""
import datetime
import fcntl
import gzip
import http.client
import json
import logging
from logging.handlers import TimedRotatingFileHandler
import os
import re
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.parse
import zlib

CONF_DIR = "/etc/warp-google"
CONF_FILE = os.path.join(CONF_DIR, "warp-google.conf")
STATE_FILE = os.path.join(CONF_DIR, "gemini-state.json")
STATE_BAK = os.path.join(CONF_DIR, "gemini-state.json.bak")
ENDPOINTS_FILE = os.path.join(CONF_DIR, "endpoints.list")
ENDPOINT_BAK = os.path.join(CONF_DIR, "endpoint-backup.json")
STATE_DIR = "/run/warp-google"
CHECK_LOCK_FILE = os.path.join(STATE_DIR, "gemini-check.lock")
STATE_LOCK_FILE = os.path.join(STATE_DIR, "gemini-state.lock")
LOG_DIR = "/var/log/warp-google"
LOG_FILE = os.path.join(LOG_DIR, "gemini.log")
RESTART_HISTORY_FILE = os.path.join(CONF_DIR, "restart-history.json")
ENGINE = "/usr/local/bin/warp-google"

SO_MARK = 36
UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

# Gemini 地区限制判定(多信号, v2.6):
#   1) gemini.google.com 首页: 标记 45631641,null,true=可用 / 45631641,null,false=受限
#   2) 首页内 Google 识别的出口国家码 ,2,1,200,"XXX" (取不到时依次尝试 jules/opal/flow.google.com) 命中不支持名单=受限
#   3) aistudio.google.com 被跳转到 /docs/available-regions = 受限
#   4) 以上都无决定性证据(UNKNOWN)时, 与 WARP 出口的同一页面做差分对照(WARP 有正向标记而直连没有 => 直连受限)
PROBE_DOMAIN = "aistudio.google.com"
PROBE_URL = "https://aistudio.google.com/"
GEMINI_URL = "https://gemini.google.com/"
REGION_BLOCK_PATH = "/docs/available-regions"
COUNTRY_FALLBACK_HOSTS = ("jules.google.com", "opal.google.com", "flow.google.com")
FLAG_POS = "45631641,null,true"
FLAG_NEG = "45631641,null,false"
COUNTRY_RE = re.compile(r',2,1,200,"([A-Z]{3})"')
UNSUPPORTED_PHRASES = (
    "isn't currently supported in your country", "isn\u2019t currently supported in your country",
    "not currently supported in your country",
    "目前不支持你所在的地区", "目前不支持您所在的地区", "目前不支援你所在的地區", "目前不支援您所在的地區",
)
GOOGLE_SPOT_DOMAINS = ("accounts.google.com", "www.google.com")
ENDPOINT_TEST_FILE = os.path.join(CONF_DIR, "endpoint-test.json")
DEBUG_DIR = LOG_DIR

MAX_BODY = 2 * 1024 * 1024

STOP_REQUESTED = False
ROUND_WAIT = 0


def load_conf():
    cfg = {
        "PROXY_PORT": 40000,
        "SNI_PORT": 12350,
        "DIRECT_MARK": 0x5752,
        "MIN_INTERVAL": 1800,
        "MAX_INTERVAL": 3600,
        "MAX_ENDPOINT_TRIES": 5,
        "ENDPOINT_RETRY_SLEEP": 5,
        "RETRY_INTERVAL": 120,
        "MAX_QUICK_RETRIES": 5,
        "BOOT_WAIT_PROXY": 120,
        "ENDPOINT_SWITCH_ACTION": "restart",
        "RESTART_MIN_INTERVAL": 900,
        "RESTART_MAX_PER_DAY": 6,
        "GEMINI_UNSUPPORTED_COUNTRIES": ["CHN", "RUS", "BLR", "IRN", "PRK", "CUB", "SYR", "HKG", "MAC", "MMR"],
    }
    if os.path.exists(CONF_FILE):
        with open(CONF_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k in ("PROXY_PORT", "SNI_PORT", "MIN_INTERVAL", "MAX_INTERVAL",
                         "MAX_ENDPOINT_TRIES", "ENDPOINT_RETRY_SLEEP",
                         "RETRY_INTERVAL", "MAX_QUICK_RETRIES", "BOOT_WAIT_PROXY",
                         "RESTART_MIN_INTERVAL", "RESTART_MAX_PER_DAY"):
                    try:
                        cfg[k] = int(v)
                    except ValueError:
                        pass
                elif k == "GEMINI_UNSUPPORTED_COUNTRIES":
                    cfg[k] = [x.upper() for x in re.split(r"[,\s]+", v) if x]
                elif k == "ENDPOINT_SWITCH_ACTION":
                    if v.lower() in ("restart", "none"):
                        cfg[k] = v.lower()
                elif k == "DIRECT_MARK":
                    try:
                        cfg[k] = int(v, 0)
                    except ValueError:
                        pass
    return cfg


CFG = load_conf()
if CFG["MAX_INTERVAL"] < CFG["MIN_INTERVAL"]:
    CFG["MAX_INTERVAL"] = CFG["MIN_INTERVAL"]


def setup_logger():
    os.makedirs(LOG_DIR, exist_ok=True)
    logger = logging.getLogger("warp-gemini")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    handler = TimedRotatingFileHandler(
        LOG_FILE, when="D", interval=1, backupCount=7, encoding="utf-8"
    )
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")
    handler.setFormatter(fmt)
    logger.addHandler(handler)
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    logger.addHandler(sh)
    return logger


LOG = setup_logger()


def now_iso(ts=None):
    return datetime.datetime.fromtimestamp(ts or time.time()).strftime("%Y-%m-%d %H:%M:%S")


def default_state():
    return {
        "mode": "DIRECT",
        "last_valid_mode": "DIRECT",
        "direct_recover_streak": 0,
        "last_direct_ok_round": 0,
        "round_id": 0,
        "endpoint_cursor": 0,
        "last_check_start": "",
        "last_check_end": "",
        "last_wait_seconds": 0,
        "next_check_at": "",
        "current_endpoint": "default",
        "verified_endpoint": "",
        "last_direct_ip": "",
        "last_warp_ip": "",
        "last_direct_result": {},
        "last_warp_result": {},
        "last_error": "",
        "quick_retries": 0,
        "endpoint_switched": {},
        "manual": "",
        "flag_marker_ok": False,
    }


def load_state():
    for path in (STATE_FILE, STATE_BAK):
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict) and data.get("last_valid_mode") in ("DIRECT", "WARP"):
                    base = default_state()
                    base.update(data)
                    if base["mode"] in ("SWITCHING", "ERROR"):
                        base["mode"] = base["last_valid_mode"]
                    return base
            except Exception:
                continue
    return default_state()


def save_state(st: dict, backup_first: bool = False):
    os.makedirs(CONF_DIR, exist_ok=True)
    if backup_first and os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as src:
                old = src.read()
            tmp_b = STATE_BAK + ".tmp"
            with open(tmp_b, "w", encoding="utf-8") as dst:
                dst.write(old)
            os.replace(tmp_b, STATE_BAK)
        except Exception:
            pass
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False, indent=2)
    os.replace(tmp, STATE_FILE)


def run_cmd(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except Exception as e:
        return 1, "", str(e)


def wcli(*args, timeout=20):
    return run_cmd(["warp-cli", "--accept-tos", *args], timeout=timeout)


def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("SOCKS5 EOF")
        buf += chunk
    return buf


def _open_outbound_socket(host: str, port: int, timeout: float, mark: int = 0, socks_port: int = 0):
    # 直连与经 WARP 都先在本机解析 IPv4, 与实际分流流量走同一条路径
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    resolved_ips = sorted({i[4][0] for i in infos})
    last_err = None
    if socks_port:
        for info in infos[:3]:
            ip = info[4][0]
            sock = None
            try:
                sock = socket.create_connection(("127.0.0.1", socks_port), timeout)
                sock.sendall(b"\x05\x01\x00")
                if _recv_exact(sock, 2) != b"\x05\x00":
                    raise ConnectionError("SOCKS5 handshake rejected")
                sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(ip) + struct.pack("!H", port))
                hdr = _recv_exact(sock, 4)
                if hdr[1] != 0x00:
                    raise ConnectionError(f"SOCKS5 connect status={hdr[1]}")
                if hdr[3] == 3:
                    _recv_exact(sock, _recv_exact(sock, 1)[0] + 2)
                else:
                    _recv_exact(sock, 18 if hdr[3] == 4 else 6)
                return sock, resolved_ips
            except Exception as e:
                last_err = e
                if sock is not None:
                    sock.close()
        raise last_err or ConnectionError("SOCKS5 connect failed")
    for fam, stype, proto, _, sa in infos:
        s = socket.socket(fam, stype, proto)
        s.settimeout(timeout)
        try:
            if mark:
                s.setsockopt(socket.SOL_SOCKET, SO_MARK, mark)
            s.connect(sa)
            return s, resolved_ips
        except Exception as e:
            last_err = e
            s.close()
    raise last_err or ConnectionError("TCP connect failed")


class CustomHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port=None, mark=0, socks_port=0, timeout=12):
        super().__init__(host, port=port, timeout=timeout)
        self._mark = mark
        self._socks_port = socks_port
        self.resolved_ips = []

    def connect(self):
        self.sock, self.resolved_ips = _open_outbound_socket(
            self.host, self.port or 80, self.timeout, self._mark, self._socks_port
        )


class CustomHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port=None, mark=0, socks_port=0, timeout=12, context=None):
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._mark = mark
        self._socks_port = socks_port
        self.resolved_ips = []

    def connect(self):
        sock, self.resolved_ips = _open_outbound_socket(
            self.host, self.port or 443, self.timeout, self._mark, self._socks_port
        )
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def read_body(resp):
    """读取响应体(最多 MAX_BODY)。中途断开时保留已收到的部分,而不是整体丢弃。"""
    chunks, total = [], 0
    try:
        while total < MAX_BODY:
            part = resp.read(min(65536, MAX_BODY - total))
            if not part:
                break
            chunks.append(part)
            total += len(part)
    except Exception:
        pass
    return b"".join(chunks)


def safe_gunzip(raw: bytes) -> bytes:
    """gzip 解压。内容被截断(只收到前半部分)时,仍尽量解出已有内容,避免页面标记丢失。"""
    try:
        return gzip.decompress(raw)
    except Exception:
        pass
    try:
        return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw)
    except Exception:
        return raw


def is_region_block_url(url: str) -> bool:
    """是否为 https://aistudio.google.com/docs/available-regions (Gemini 地区受限的唯一判据)。"""
    try:
        u = urllib.parse.urlparse(url or "")
    except Exception:
        return False
    return (u.hostname or "").lower() == PROBE_DOMAIN and u.path.rstrip("/").lower().endswith(REGION_BLOCK_PATH)


def http_fetch(url: str, mark: int = 0, socks_port: int = 0, max_redirects: int = 5, timeout: int = 12,
               need_body: bool = True, stop_on_region_block: bool = False):
    ctx = ssl.create_default_context()
    cur = url
    redirects = []
    dns_ips = []
    for _ in range(max_redirects + 1):
        u = urllib.parse.urlparse(cur)
        host = u.hostname
        if u.scheme == "http":
            port = u.port or 80
            conn = CustomHTTPConnection(host, port=port, mark=mark, socks_port=socks_port, timeout=timeout)
        else:
            port = u.port or 443
            conn = CustomHTTPSConnection(host, port=port, mark=mark, socks_port=socks_port, timeout=timeout, context=ctx)
        path = (u.path or "/") + (("?" + u.query) if u.query else "")
        try:
            conn.request(
                "GET",
                path,
                headers={
                    "Host": u.netloc,
                    "User-Agent": UA,
                    "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
                    "Accept-Language": "en-US,en;q=0.9",
                    "Accept-Encoding": "gzip, identity",
                    "Cookie": "SOCS=CAI; CONSENT=YES+cb",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            if conn.resolved_ips:
                dns_ips = conn.resolved_ips
            raw = read_body(resp) if need_body else b""
            enc = (resp.getheader("Content-Encoding") or "").lower()
            if "gzip" in enc or raw[:2] == b"\x1f\x8b":
                raw = safe_gunzip(raw)
            body = raw.decode("utf-8", errors="ignore")
            status = resp.status
            loc = resp.getheader("Location")
        finally:
            conn.close()

        if status in (301, 302, 303, 307, 308) and loc:
            nxt = urllib.parse.urljoin(cur, loc)
            redirects.append(nxt)
            if stop_on_region_block and is_region_block_url(nxt):
                # 已拿到决定性的跳转目标, 不必再请求下一跳(避免后续网络问题掩盖结果)
                return {"status": status, "final_url": nxt, "redirects": redirects, "dns_ips": dns_ips, "body": ""}
            cur = nxt
            continue
        return {
            "status": status,
            "final_url": cur,
            "redirects": redirects,
            "dns_ips": dns_ips,
            "body": body,
        }
    return {"status": 310, "final_url": cur, "redirects": redirects, "dns_ips": dns_ips, "body": ""}


def get_egress_ip(mark: int = 0, socks_port: int = 0):
    for url in ("https://api.ipify.org/", "https://api.ip.sb/ip", "https://ifconfig.me/ip"):
        try:
            res = http_fetch(url, mark=mark, socks_port=socks_port, max_redirects=1, timeout=6)
            ip = res["body"].strip()
            socket.inet_aton(ip)
            return ip
        except Exception:
            continue
    return ""


def check_warp_trace():
    try:
        res = http_fetch("https://www.cloudflare.com/cdn-cgi/trace", socks_port=CFG["PROXY_PORT"], timeout=8)
        return ("warp=on" in res["body"]) or ("warp=plus" in res["body"])
    except Exception:
        return False


def classify_error(exc: Exception):
    if isinstance(exc, socket.gaierror):
        return "DNS_ERROR"
    if isinstance(exc, ssl.SSLError):
        return "TLS_ERROR"
    return "NETWORK_ERROR"


def _empty_evidence():
    return {"ok": False, "error": "", "status": 0, "final_url": "", "redirects": 0, "size": 0,
            "flag_true": False, "flag_false": False, "shell": False, "country": "", "phrase": False,
            "login": False, "consent": False, "region_block": False}


def evidence_from_response(res: dict):
    body = res.get("body", "") or ""
    bl = body.lower()
    final_url = res.get("final_url", "") or ""
    m = COUNTRY_RE.search(body)
    urls = list(res.get("redirects") or []) + [final_url]
    return {
        "ok": True, "error": "", "status": res.get("status", 0), "final_url": final_url,
        "redirects": len(res.get("redirects") or []), "size": len(body),
        "flag_true": FLAG_POS in bl, "flag_false": FLAG_NEG in bl,
        "shell": ("wiz_global_data" in bl or "af_initdatacallback" in bl) and len(body) > 5000,
        "country": m.group(1) if m else "",
        "phrase": any(ph in bl for ph in UNSUPPORTED_PHRASES),
        "login": "accounts.google.com" in final_url, "consent": "consent.google.com" in final_url,
        "region_block": any(is_region_block_url(u) for u in urls),
    }


def fetch_evidence(url: str, mark: int = 0, socks_port: int = 0, retries: int = 1, need_body: bool = True, timeout: int = 15):
    last = ""
    for i in range(retries + 1):
        try:
            res = http_fetch(url, mark=mark, socks_port=socks_port, timeout=timeout, need_body=need_body,
                             stop_on_region_block=(PROBE_DOMAIN in url))
            return evidence_from_response(res)
        except Exception as exc:
            last = f"{classify_error(exc)}:{str(exc)[:100]}"
            if i < retries:
                time.sleep(3)
    ev = _empty_evidence()
    ev["error"] = last
    return ev


def probe_gemini(mark: int = 0, socks_port: int = 0):
    g = fetch_evidence(GEMINI_URL, mark, socks_port, retries=1)
    if not g.get("country"):
        for host in COUNTRY_FALLBACK_HOSTS:
            e = fetch_evidence(f"https://{host}/", mark, socks_port, retries=0, timeout=12)
            if e.get("country"):
                g["country"] = e["country"]
                g["country_src"] = host
                break
    a = fetch_evidence(PROBE_URL, mark, socks_port, retries=1, need_body=False, timeout=12)
    return {"gemini": g, "aistudio": a}


def note_marker(st, ev: dict):
    """记录"本机确实观测到过正向标记": 之后才允许把'页面正常但没有正向标记'当作受限。"""
    if st is not None and ev["gemini"].get("flag_true") and not st.get("flag_marker_ok"):
        st["flag_marker_ok"] = True
        LOG.info("已观测到 Gemini 网页版正向标记(45631641,null,true)，标记检测已校准")


def judge_gemini(st, ev: dict):
    """返回 (verdict, detail): GEO_BLOCKED(受限) / AVAILABLE(可用) / UNKNOWN(无决定性证据)"""
    g, a = ev["gemini"], ev["aistudio"]
    country = g.get("country", "")
    reasons = []
    if a.get("region_block"):
        reasons.append("aistudio 被跳转到 available-regions")
    if g.get("flag_false"):
        reasons.append("网页版标记=false")
    if country and country in CFG["GEMINI_UNSUPPORTED_COUNTRIES"]:
        reasons.append(f"Google 识别的出口国家={country}(在不支持名单)")
    if g.get("shell") and not g.get("flag_true") and not g.get("flag_false") and (st or {}).get("flag_marker_ok"):
        reasons.append("网页版正常加载但无正向标记(标记已校准)")
    if reasons:
        return "GEO_BLOCKED", "; ".join(reasons)
    if g.get("flag_true"):
        return "AVAILABLE", "网页版标记=true" + (f", 出口国家={country}" if country else "")
    return "UNKNOWN", "无决定性证据"


def fmt_probe(p: dict):
    ev = p.get("evidence")
    if not ev:
        return ""
    g, a = ev.get("gemini", {}), ev.get("aistudio", {})
    flag = "true" if g.get("flag_true") else ("false" if g.get("flag_false") else "无")
    gerr = "" if g.get("ok", True) else f" 错误={g.get('error', '')}"
    aerr = "" if a.get("ok", True) else f" 错误={a.get('error', '')}"
    return (f"gemini[http={g.get('status', 0)} 标记={flag} 国家={g.get('country') or '?'} "
            f"页面壳={'是' if g.get('shell') else '否'} 不支持文案={'是' if g.get('phrase') else '否'}{gerr}] "
            f"aistudio[http={a.get('status', 0)} 跳转受限页={'是' if a.get('region_block') else '否'}{aerr}]")


def probe_path(mode_label: str, mark: int = 0, socks_port: int = 0, st=None):
    egress_ip = get_egress_ip(mark=mark, socks_port=socks_port)
    ev = probe_gemini(mark=mark, socks_port=socks_port)
    note_marker(st, ev)
    verdict, detail = judge_gemini(st, ev)
    return {"path": mode_label, "egress_ip": egress_ip, "verdict": verdict, "core_detail": detail,
            "evidence": ev, "aux_geo_blocked": [], "domains": {}}


EP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}:\d{1,5})\b")


def read_current_endpoint():
    rc, out, _ = wcli("settings")
    if rc == 0:
        for line in out.splitlines():
            if "endpoint" in line.lower():
                m = EP_RE.search(line)
                if m:
                    return m.group(1)
    return "default"


def set_warp_endpoint(ep: str):
    if ep == "default" or not ep:
        rc, _, _ = wcli("tunnel", "endpoint", "reset")
        if rc != 0:
            rc, _, _ = wcli("clear-custom-endpoint")
        return rc == 0
    rc, _, _ = wcli("tunnel", "endpoint", "set", ep)
    if rc != 0:
        rc, _, _ = wcli("set-custom-endpoint", ep)
    return rc == 0


def reconnect_warp():
    wcli("disconnect")
    time.sleep(1.5)
    run_cmd([ENGINE, "ensure-proxy-mode"])
    wcli("connect")
    for _ in range(30):
        rc, out, _ = wcli("status")
        if rc == 0 and "Connected" in out:
            rc_if, _, _ = run_cmd(["ip", "link", "show", "CloudflareWARP"])
            if rc_if == 0:
                wcli("disconnect")
                return False
            for _ in range(10):
                if check_warp_trace():
                    return True
                time.sleep(1.5)
            return False
        time.sleep(1)
    return False


def load_candidate_endpoints():
    ep_re = re.compile(r"^(default|\d{1,3}(?:\.\d{1,3}){3}:\d{1,5})$")
    cands = []
    if os.path.exists(ENDPOINTS_FILE):
        with open(ENDPOINTS_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if line and ep_re.match(line) and line not in cands:
                    cands.append(line)
    if "default" not in cands:
        cands.append("default")
    return cands


ENDPOINT_RANK = {"ok": 0, "unknown": 1, "": 1, "blocked": 2, "fail": 3}


def record_endpoint_result(ep: str, status: str, detail: str, ip: str = "", country: str = ""):
    """把轮换中的实测结果写回测试记录, 下次排序和菜单标记都用最新值。写失败不影响轮换。"""
    try:
        results, tested_at = load_endpoint_tests()
        results[ep] = {"status": status, "detail": detail, "ip": ip, "country": country, "at": now_iso()}
        with open(ENDPOINT_TEST_FILE + ".tmp", "w", encoding="utf-8") as f:
            json.dump({"tested_at": tested_at, "results": results}, f, ensure_ascii=False, indent=2)
        os.replace(ENDPOINT_TEST_FILE + ".tmp", ENDPOINT_TEST_FILE)
    except Exception as exc:
        LOG.warning("记录 Endpoint 结果失败: %s", exc)


def rotate_endpoint(st: dict):
    old_ep = read_current_endpoint()
    old_ip = get_egress_ip(socks_port=CFG["PROXY_PORT"])
    with open(ENDPOINT_BAK + ".tmp", "w", encoding="utf-8") as f:
        json.dump({"endpoint": old_ep, "warp_ip": old_ip, "saved_at": now_iso()}, f, indent=2)
    os.replace(ENDPOINT_BAK + ".tmp", ENDPOINT_BAK)

    all_cands = load_candidate_endpoints()
    if not all_cands:
        LOG.warning("无可用候选 Endpoint，跳过轮换")
        return False

    cursor = int(st.get("endpoint_cursor", 0)) % len(all_cands)
    ordered = all_cands[cursor:] + all_cands[:cursor]
    tests = load_endpoint_tests()[0]
    # 稳定排序: 同一档内仍按游标顺序轮换; 受限/连不上的排最后(不删除, 仍可能恢复)
    cands = sorted((c for c in ordered if c != old_ep),
                   key=lambda c: ENDPOINT_RANK.get(tests.get(c, {}).get("status", ""), 1))
    max_tries = min(CFG["MAX_ENDPOINT_TRIES"], len(cands))
    if max_tries == 0:
        LOG.warning("无其他候选 Endpoint，跳过轮换")
        return False

    LOG.info("开始 Endpoint 轮换: 当前=%s, 当前WARP_IP=%s, 最大尝试=%d", old_ep, old_ip or "未知", max_tries)
    for idx, cand in enumerate(cands[:max_tries], 1):
        st["endpoint_cursor"] = (all_cands.index(cand) + 1) % len(all_cands)
        LOG.info("Endpoint 尝试 [%d/%d]: %s -> %s", idx, max_tries, old_ep, cand)
        if not set_warp_endpoint(cand):
            LOG.warning("设置 Endpoint 失败: %s", cand)
            record_endpoint_result(cand, "fail", "设置失败")
            continue
        if not reconnect_warp():
            LOG.warning("Endpoint %s 重连 WARP 失败", cand)
            record_endpoint_result(cand, "fail", "重连失败")
            time.sleep(CFG["ENDPOINT_RETRY_SLEEP"])
            continue
        new_ip = get_egress_ip(socks_port=CFG["PROXY_PORT"])
        ip_changed = bool(new_ip and new_ip != old_ip)
        probe = probe_path("WARP_CANDIDATE", socks_port=CFG["PROXY_PORT"], st=st)
        st["last_warp_ip"] = new_ip
        st["last_warp_result"] = probe
        LOG.info(
            "Endpoint=%s | 旧IP=%s -> 新IP=%s (变化=%s) | Gemini判定=%s(%s)",
            cand, old_ip or "?", new_ip or "?", ip_changed, probe["verdict"], probe["core_detail"],
        )
        # 新 Endpoint 必须 WARP 代理真正连通, 且 Gemini 判定不再是受限(AVAILABLE 或 UNKNOWN)才算成功
        if not check_warp_trace():
            LOG.warning("Endpoint %s 下 WARP SOCKS5 代理未真正连通，不视为成功", cand)
            record_endpoint_result(cand, "fail", "WARP 代理未连通")
            time.sleep(CFG["ENDPOINT_RETRY_SLEEP"])
            continue
        record_endpoint_result(
            cand, {"AVAILABLE": "ok", "UNKNOWN": "unknown", "GEO_BLOCKED": "blocked"}[probe["verdict"]],
            probe["core_detail"], new_ip, probe["evidence"]["gemini"].get("country", ""))
        if probe["verdict"] != "GEO_BLOCKED":
            st["current_endpoint"] = cand
            st["verified_endpoint"] = cand
            st["endpoint_switched"] = {"from": old_ep, "to": cand, "at": now_iso()}
            LOG.info("Endpoint %s 验证通过: %s | %s", cand, probe["core_detail"], fmt_probe(probe))
            return True
        time.sleep(CFG["ENDPOINT_RETRY_SLEEP"])

    LOG.error("已尝试 %d 个候选 Endpoint 均未解除限制，回滚至原 Endpoint 并暂留 WARP 状态: %s", max_tries, old_ep)
    set_warp_endpoint(old_ep)
    if reconnect_warp():
        st["current_endpoint"] = old_ep
        st["last_warp_ip"] = get_egress_ip(socks_port=CFG["PROXY_PORT"])
        LOG.info("已回滚至原 Endpoint=%s (IP=%s)，WARP 服务保持连接", old_ep, st["last_warp_ip"] or "?")
    else:
        set_warp_endpoint("default")
        reconnect_warp()
        st["current_endpoint"] = read_current_endpoint()
        LOG.warning("原 Endpoint 回滚重连失败，已回退 default 以确保 WARP 不断连")
    return False


def wait_sni_ready(timeout_sec: float = 5.0):
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", CFG["SNI_PORT"]), timeout=0.5):
                return True
        except Exception:
            time.sleep(0.2)
    return False


def enable_gemini_warp():
    rc1, _, err1 = run_cmd(["systemctl", "start", "warp-sni"])
    if rc1 != 0:
        return False, f"warp-sni 启动失败: {err1}"
    if not wait_sni_ready(5.0):
        run_cmd(["systemctl", "stop", "warp-sni"])
        return False, f"warp-sni 监听端口 {CFG['SNI_PORT']} 未就绪"
    rc2, out2, err2 = run_cmd([ENGINE, "gemini-rules-on"], timeout=90)
    if rc2 != 0:
        run_cmd(["systemctl", "stop", "warp-sni"])
        return False, f"WARP_GEMINI 规则挂载失败: {out2} {err2}"
    return True, ""


def disable_gemini_warp():
    run_cmd([ENGINE, "gemini-rules-off"])
    run_cmd(["systemctl", "stop", "warp-sni"])
    return True


def verify_unmarked_connectivity():
    """不带标记的请求(与普通应用相同路径): WARP 模式下应经 WARP, 直连模式下为本机出口。"""
    ev = probe_gemini(mark=0, socks_port=0)
    verdict, _ = judge_gemini({}, ev)
    res = {"gemini.google.com": {"category": verdict}}
    non_warp = {}
    for d in GOOGLE_SPOT_DOMAINS:
        try:
            r = http_fetch(f"https://{d}/generate_204" if d == "www.google.com" else f"https://{d}/",
                           mark=0, socks_port=0, max_redirects=2, timeout=8, need_body=False)
            non_warp[d] = r["status"]
        except Exception as e:
            non_warp[d] = str(e)
    run_cmd(["systemctl", "kill", "-s", "SIGUSR1", "warp-sni"], timeout=5)
    return res, non_warp


def wait_warp_proxy(max_wait: float):
    deadline = time.monotonic() + max_wait
    while not STOP_REQUESTED:
        if check_warp_trace():
            return True
        if time.monotonic() >= deadline:
            break
        time.sleep(5)
    return False


def load_restart_history():
    try:
        with open(RESTART_HISTORY_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return [int(x) for x in data if isinstance(x, (int, float))]
    except Exception:
        return []


def save_restart_history(hist):
    os.makedirs(CONF_DIR, exist_ok=True)
    tmp = RESTART_HISTORY_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(hist[-20:], f)
    os.replace(tmp, RESTART_HISTORY_FILE)


def restart_allowed():
    """防循环: 距上次自动重启不足 RESTART_MIN_INTERVAL, 或 24 小时内已达 RESTART_MAX_PER_DAY 次, 则不再重启。"""
    now = time.time()
    hist = load_restart_history()
    if hist and now - max(hist) < CFG["RESTART_MIN_INTERVAL"]:
        return False, f"距上次自动重启仅 {int(now - max(hist))} 秒(<{CFG['RESTART_MIN_INTERVAL']})"
    recent = [t for t in hist if now - t < 86400]
    if len(recent) >= CFG["RESTART_MAX_PER_DAY"]:
        return False, f"24 小时内已自动重启 {len(recent)} 次(上限 {CFG['RESTART_MAX_PER_DAY']})"
    return True, ""


def post_endpoint_switch_action(st: dict):
    """Endpoint 轮换成功(新 Endpoint 已验证)后执行的动作: restart(重启 WARP 相关服务) | none"""
    action = CFG["ENDPOINT_SWITCH_ACTION"]
    sw = st.get("endpoint_switched") or {}
    st["mode"] = "WARP"
    st["last_valid_mode"] = "WARP"
    try:
        save_state(st, backup_first=False)
    except Exception as exc:
        LOG.warning("保存状态失败(继续执行后续动作): %s", exc)

    if action == "none":
        LOG.info("Endpoint 已切换 %s -> %s，ENDPOINT_SWITCH_ACTION=none，不重启服务", sw.get("from"), sw.get("to"))
        return
    ok, why = restart_allowed()
    if not ok:
        LOG.warning("Endpoint 已切换 %s -> %s，但触发防循环保护，本次不重启 WARP 服务: %s", sw.get("from"), sw.get("to"), why)
        return
    hist = load_restart_history()
    hist.append(int(time.time()))
    save_restart_history(hist)
    run_cmd(["systemctl", "reset-failed", "warp-google-post-switch.service", "warp-google-post-switch.timer"])
    # 用独立的 systemd 临时单元执行: 重启过程会停止本守护进程自身, 不能由本进程直接执行
    rc, _, err = run_cmd(["systemd-run", "--on-active=15s", "--unit=warp-google-post-switch", ENGINE, "restart-warp"])
    if rc == 0:
        LOG.warning("Endpoint 已切换 %s -> %s，15 秒后自动重启 WARP 相关服务 (warp-svc/redsocks/sni/检测守护)", sw.get("from"), sw.get("to"))
    else:
        save_restart_history(hist[:-1])
        LOG.error("计划重启 WARP 服务失败: %s", err)


def cmd_restart_status():
    hist = load_restart_history()
    ok, why = restart_allowed()
    print(f"ENDPOINT_SWITCH_ACTION = {CFG['ENDPOINT_SWITCH_ACTION']}  (restart=重启 WARP 相关服务, none=不处理)")
    print(f"最小间隔={CFG['RESTART_MIN_INTERVAL']}s  每日上限={CFG['RESTART_MAX_PER_DAY']}")
    print("历史自动重启: " + (", ".join(now_iso(t) for t in hist[-5:]) if hist else "无"))
    print("当前是否允许自动重启: " + ("是" if ok else f"否 ({why})"))


def restore_boot_state():
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(STATE_LOCK_FILE, "w") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        st = load_state()
        mode = st.get("last_valid_mode", "DIRECT")
        if st.get("manual") == "DIRECT":
            mode = "DIRECT"
        if mode == "WARP":
            if check_warp_trace() or wait_warp_proxy(30):
                ok, err = enable_gemini_warp()
                if ok:
                    st["mode"] = "WARP"
                    LOG.info("重启/启动恢复状态: WARP (Google 全系走 WARP)")
                else:
                    disable_gemini_warp()
                    st["mode"] = "ERROR"
                    st["last_error"] = err
                    LOG.error("恢复 WARP 规则失败，已故障放行: %s", err)
            else:
                disable_gemini_warp()
                LOG.warning("启动时 WARP 代理尚未就绪，暂保持直连放行等待首轮检测")
        else:
            disable_gemini_warp()
            st["mode"] = "DIRECT"
            LOG.info("启动默认/恢复状态: DIRECT (Google 全系直连，全局 WARP 与 extra.list 规则不受影响)")
        save_state(st, backup_first=False)


def compute_wait(st: dict, quick: bool):
    """quick=True 表示本轮因 WARP 代理未就绪/规则挂载失败而未完成, 缩短间隔重试(最多 MAX_QUICK_RETRIES 次)。"""
    if quick and int(st.get("quick_retries", 0)) < CFG["MAX_QUICK_RETRIES"]:
        st["quick_retries"] = int(st.get("quick_retries", 0)) + 1
        return max(30, CFG["RETRY_INTERVAL"]), True
    if not quick:
        st["quick_retries"] = 0
    return CFG["MIN_INTERVAL"] + secrets.randbelow(CFG["MAX_INTERVAL"] - CFG["MIN_INTERVAL"] + 1), False


def switch_to_warp(st: dict, why: str):
    """DIRECT -> WARP。返回 quick(是否需要快速重试)。"""
    st["mode"] = "SWITCHING"
    save_state(st, backup_first=True)
    LOG.warning("准备将 Google 全系切换为走 WARP (依据: %s)...", why)
    if not check_warp_trace():
        st["mode"] = "ERROR"
        st["last_error"] = "WARP SOCKS5 代理不可用，保留 DIRECT 防断网"
        LOG.error(st["last_error"])
        return True
    ok, err = enable_gemini_warp()
    if not ok:
        disable_gemini_warp()
        st["mode"] = "ERROR"
        st["last_error"] = err
        LOG.error("启用 WARP 分流失败并已回滚: %s", err)
        return True
    st["mode"] = "WARP"
    st["last_valid_mode"] = "WARP"
    st["direct_recover_streak"] = 0
    st["last_error"] = ""
    w_probe = probe_path("WARP", socks_port=CFG["PROXY_PORT"], st=st)
    st["last_warp_ip"] = w_probe["egress_ip"]
    st["last_warp_result"] = w_probe
    e2e, non_warp = verify_unmarked_connectivity()
    LOG.info(
        "已切换至 WARP | WARP_IP=%s | WARP出口判定=%s(%s) | %s | 端到端=%s | Google抽检(经WARP)=%s",
        w_probe["egress_ip"] or "?", w_probe["verdict"], w_probe["core_detail"], fmt_probe(w_probe),
        {k: v["category"] for k, v in e2e.items()}, non_warp,
    )
    if w_probe["verdict"] == "GEO_BLOCKED":
        LOG.warning("当前 WARP 出口同样受 Gemini 地区限制，启动 Endpoint 自动轮换...")
        if rotate_endpoint(st):
            post_endpoint_switch_action(st)
    return False


def run_check_round():
    global ROUND_WAIT
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(CHECK_LOCK_FILE, "w") as clf:
        try:
            fcntl.flock(clf, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            LOG.warning("已有检测任务正在运行，跳过本次并发触发(60 秒后重试)")
            ROUND_WAIT = 60
            return ROUND_WAIT

        with open(STATE_LOCK_FILE, "w") as slf:
            fcntl.flock(slf, fcntl.LOCK_EX)
            st = load_state()
            st["round_id"] = int(st.get("round_id", 0)) + 1
            rid = st["round_id"]
            st["last_check_start"] = now_iso()
            manual = st.get("manual", "")
            if manual == "DIRECT":
                disable_gemini_warp()
                st["mode"] = "DIRECT"
                st["last_valid_mode"] = "DIRECT"
                st["direct_recover_streak"] = 0
                ROUND_WAIT = CFG["MIN_INTERVAL"] + secrets.randbelow(CFG["MAX_INTERVAL"] - CFG["MIN_INTERVAL"] + 1)
                st["last_wait_seconds"] = ROUND_WAIT
                st["next_check_at"] = now_iso(time.time() + ROUND_WAIT)
                save_state(st, backup_first=False)
                LOG.info("Google 全系已手动锁定为 DIRECT，跳过自动检测 (恢复自动: warp google-auto)")
                return ROUND_WAIT
            cur_mode = "WARP" if manual == "WARP" else st.get("last_valid_mode", "DIRECT")
            cur_ep = read_current_endpoint()
            st["current_endpoint"] = cur_ep
            quick = False

            LOG.info("======== 第 %d 轮 Gemini 健康检测开始 | 当前模式=%s | Endpoint=%s ========", rid, cur_mode, cur_ep)

            if cur_mode == "DIRECT":
                disable_gemini_warp()
                d_probe = probe_path("DIRECT", mark=CFG["DIRECT_MARK"], st=st)
                st["last_direct_ip"] = d_probe["egress_ip"]
                st["last_direct_result"] = d_probe
                verdict = d_probe["verdict"]
                LOG.info("DIRECT 检测结果: IP=%s | 判定=%s(%s) | %s", d_probe["egress_ip"] or "?", verdict,
                         d_probe["core_detail"], fmt_probe(d_probe))

                switch = verdict == "GEO_BLOCKED"
                why = d_probe["core_detail"]
                if not switch and verdict == "UNKNOWN":
                    # 差分对照: 直连没有决定性证据时, 看 WARP 出口的同一页面
                    if check_warp_trace():
                        wd = probe_path("WARP_DIFF", socks_port=CFG["PROXY_PORT"], st=st)
                        dg = d_probe["evidence"]["gemini"]
                        wg = wd["evidence"]["gemini"]
                        LOG.info("差分对照: 直连=%s | WARP出口=%s(%s) WARP_IP=%s | %s", verdict, wd["verdict"],
                                 wd["core_detail"], wd["egress_ip"] or "?", fmt_probe(wd))
                        if wd["verdict"] == "AVAILABLE":
                            switch, why = True, "差分对照: 直连无正向证据而 WARP 出口 Gemini 可用"
                        elif wd["verdict"] != "GEO_BLOCKED" and dg.get("phrase") and not wg.get("phrase"):
                            switch, why = True, "差分对照: 直连页面出现\"不支持\"文案而 WARP 出口没有"
                    else:
                        LOG.warning("直连无决定性证据，差分对照需要 WARP 代理但暂不可用，稍后快速重试")
                        quick = True

                if switch:
                    if switch_to_warp(st, why):
                        quick = True
                else:
                    st["mode"] = "DIRECT"
                    st["last_valid_mode"] = "DIRECT"
                    st["last_error"] = "" if verdict == "AVAILABLE" else f"direct_probe:{verdict}"
                    if verdict == "UNKNOWN":
                        LOG.warning("直连无法确认 Gemini 是否受限(无决定性证据)，保持 DIRECT。可用 warp gemini-debug 查看详情")

            else:
                if check_warp_trace():
                    ok, err = enable_gemini_warp()
                    if not ok:
                        disable_gemini_warp()
                        st["last_error"] = err
                        quick = True
                        LOG.error("WARP_GEMINI 规则异常，已临时放行: %s", err)
                else:
                    disable_gemini_warp()
                    st["last_error"] = "WARP 代理暂不可用，Google 全系临时放行直连"
                    quick = True
                    LOG.warning(st["last_error"])

                w_probe = probe_path("WARP", socks_port=CFG["PROXY_PORT"], st=st)
                st["last_warp_ip"] = w_probe["egress_ip"]
                st["last_warp_result"] = w_probe
                LOG.info("WARP 出口检测: IP=%s | 判定=%s(%s) | %s", w_probe["egress_ip"] or "?", w_probe["verdict"],
                         w_probe["core_detail"], fmt_probe(w_probe))
                if w_probe["verdict"] == "GEO_BLOCKED":
                    st["mode"] = "SWITCHING"
                    save_state(st, backup_first=True)
                    rotated = rotate_endpoint(st)
                    st["mode"] = "WARP"
                    if rotated:
                        post_endpoint_switch_action(st)

                d_probe = probe_path("DIRECT_BYPASS", mark=CFG["DIRECT_MARK"], st=st)
                st["last_direct_ip"] = d_probe["egress_ip"]
                st["last_direct_result"] = d_probe
                d_verdict = d_probe["verdict"]
                LOG.info("独立直连旁路检测(SO_MARK): IP=%s | 判定=%s(%s) | %s", d_probe["egress_ip"] or "?",
                         d_verdict, d_probe["core_detail"], fmt_probe(d_probe))

                if manual:
                    LOG.info("Google 全系已手动锁定为 WARP，跳过直连恢复判定 (恢复自动: warp google-auto)")
                elif d_verdict == "AVAILABLE":
                    if st.get("last_direct_ok_round", 0) != rid:
                        st["direct_recover_streak"] = int(st.get("direct_recover_streak", 0)) + 1
                        st["last_direct_ok_round"] = rid
                    streak = st["direct_recover_streak"]
                    LOG.info("直连恢复检测正常: 连续成功次数 = %d/2", streak)
                    if streak >= 2:
                        st["mode"] = "SWITCHING"
                        save_state(st, backup_first=True)
                        disable_gemini_warp()
                        e2e, non_warp = verify_unmarked_connectivity()
                        st["mode"] = "DIRECT"
                        st["last_valid_mode"] = "DIRECT"
                        st["direct_recover_streak"] = 0
                        st["last_error"] = ""
                        LOG.info(
                            "直连连续两次独立确认恢复(有正向证据)，已关闭 Google 全系 WARP 分流回归 DIRECT (全局 WARP 与 extra.list 保持运行) | 验证=%s | Google抽检(直连)=%s",
                            {k: v["category"] for k, v in e2e.items()}, non_warp,
                        )
                else:
                    if st.get("direct_recover_streak", 0) != 0:
                        LOG.info("直连未出现正向证据(%s)，连续成功计数归零，保持 WARP", d_verdict)
                    st["direct_recover_streak"] = 0

            wait_sec, was_quick = compute_wait(st, quick)
            end_ts = time.time()
            st["last_check_end"] = now_iso(end_ts)
            st["last_wait_seconds"] = wait_sec
            st["next_check_at"] = now_iso(end_ts + wait_sec)
            save_state(st, backup_first=False)
            LOG.info(
                "======== 第 %d 轮检测结束 | 当前状态=%s | 连续直连正常=%d | 下轮等待=%d 秒(约 %.1f 分钟)%s | 预计下轮=%s ========",
                rid, st["mode"], st["direct_recover_streak"], wait_sec, wait_sec / 60.0,
                " [快速重试]" if was_quick else "", st["next_check_at"],
            )
            ROUND_WAIT = wait_sec
    return ROUND_WAIT


def handle_sigterm(signum, frame):
    global STOP_REQUESTED
    STOP_REQUESTED = True


def run_daemon():
    signal.signal(signal.SIGTERM, handle_sigterm)
    signal.signal(signal.SIGINT, handle_sigterm)
    if CFG["BOOT_WAIT_PROXY"] > 0:
        LOG.info("等待 WARP SOCKS5 代理就绪(最多 %d 秒)...", CFG["BOOT_WAIT_PROXY"])
        if wait_warp_proxy(CFG["BOOT_WAIT_PROXY"]):
            LOG.info("WARP 代理已就绪")
        else:
            LOG.warning("等待超时，WARP 代理仍未就绪，仍将继续(后续轮次会快速重试)")
    try:
        restore_boot_state()
    except Exception as exc:
        LOG.exception("启动状态恢复异常(继续进入检测循环): %s", exc)
    while not STOP_REQUESTED:
        wait_sec = 0
        try:
            wait_sec = int(run_check_round() or 0)
        except Exception as exc:
            LOG.exception("检测轮次发生未捕获异常: %s", exc)
            wait_sec = 300
        if wait_sec < 30 or wait_sec > max(CFG["MAX_INTERVAL"], 3600):
            wait_sec = CFG["MIN_INTERVAL"] + secrets.randbelow(CFG["MAX_INTERVAL"] - CFG["MIN_INTERVAL"] + 1)
        slept = 0
        while slept < wait_sec and not STOP_REQUESTED:
            step = min(5, wait_sec - slept)
            time.sleep(step)
            slept += step


def cmd_status():
    st = load_state()
    print(json.dumps(st, ensure_ascii=False, indent=2))


class _Locks:
    def __init__(self, files):
        self.files = files

    def close(self):
        for f in self.files:
            f.close()


def acquire_state_lock():
    """手动操作用锁(调用方负责 close)。顺序与 run_check_round 一致(先 check 后 state), 避免死锁。
    持有 check 锁可让看门狗让行, 不会在断开/重连 WARP 时互相干扰。"""
    os.makedirs(STATE_DIR, exist_ok=True)
    files = [open(CHECK_LOCK_FILE, "w"), open(STATE_LOCK_FILE, "w")]
    for i in range(36):
        try:
            for f in files:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)  # 本进程重复加锁无副作用
            return _Locks(files)
        except BlockingIOError:
            if i == 0:
                print("检测任务正在运行，等待其结束(最多 180 秒)...")
            time.sleep(5)
    _Locks(files).close()
    print("等待超时，请稍后重试")
    return None


def cmd_force(target: str):
    """target: WARP | DIRECT 手动锁定; AUTO 恢复自动检测。"""
    lf = acquire_state_lock()
    if lf is None:
        return 1
    try:
        st = load_state()
        if target == "AUTO":
            st["manual"] = ""
            save_state(st, backup_first=True)
            print("已恢复 Gemini 自动检测切换(下一轮检测起生效; 立即检测: warp gemini-check)。")
            return 0
        if target == "WARP":
            if not check_warp_trace():
                print("WARP 代理不可用，无法切换")
                return 1
            ok, err = enable_gemini_warp()
            if not ok:
                disable_gemini_warp()
                print(f"启用失败: {err}")
                return 1
            st.update(mode="WARP", last_valid_mode="WARP", direct_recover_streak=0, last_error="", manual="WARP")
            print("Google 全系已手动锁定为 WARP 模式(全部走 WARP)。自动检测不会再把它切回直连。")
        else:
            disable_gemini_warp()
            st.update(mode="DIRECT", last_valid_mode="DIRECT", direct_recover_streak=0, last_error="", manual="DIRECT")
            print("Google 全系已手动锁定为 直连(DIRECT)。自动检测不会再把它切到 WARP。")
        save_state(st, backup_first=True)
        return 0
    finally:
        lf.close()


def cmd_mode_label():
    st = load_state()
    base = "WARP 模式(Google 全系走 WARP)" if st.get("last_valid_mode") == "WARP" else "直连模式(DIRECT)"
    print(f"{base} [{'手动锁定' if st.get('manual') else '自动检测'}]")


# ================= 手动选择 Endpoint =================
def load_endpoint_tests():
    try:
        with open(ENDPOINT_TEST_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data.get("results", {}), data.get("tested_at", "")
    except Exception:
        return {}, ""


def cmd_endpoints():
    cur = read_current_endpoint()
    tests, tested_at = load_endpoint_tests()
    print(f"CURRENT|{cur}")
    for i, ep in enumerate(load_candidate_endpoints(), 1):
        r = tests.get(ep, {})
        print(f"{i}|{ep}|{1 if ep == cur else 0}|{r.get('status', '')}|{r.get('ip', '')}|{r.get('country', '')}")
    print(f"TESTED|{tested_at}")


def cmd_set_endpoint(ep: str):
    ep = (ep or "").strip()
    cands = load_candidate_endpoints()
    if ep not in cands:
        print(f"'{ep}' 不在候选清单(endpoints.list)中。可选: {', '.join(cands)}")
        return 1
    lf = acquire_state_lock()
    if lf is None:
        return 1
    try:
        st = load_state()
        old = read_current_endpoint()
        old_ip = get_egress_ip(socks_port=CFG["PROXY_PORT"])
        print(f"切换 Endpoint: {old} -> {ep}  (会短暂断开并重连 WARP, 约 10~30 秒)...")
        if not (set_warp_endpoint(ep) and reconnect_warp()):
            print("✗ 设置或重连失败，回滚到原 Endpoint...")
            set_warp_endpoint(old)
            if not reconnect_warp():
                set_warp_endpoint("default")
                reconnect_warp()
            st["current_endpoint"] = read_current_endpoint()
            save_state(st, backup_first=False)
            print(f"已回滚，当前 Endpoint = {st['current_endpoint']}")
            return 1
        new_ip = get_egress_ip(socks_port=CFG["PROXY_PORT"])
        probe = probe_path("WARP_MANUAL", socks_port=CFG["PROXY_PORT"], st=st)
        st["current_endpoint"] = ep
        st["last_warp_ip"] = new_ip
        st["last_warp_result"] = probe
        if probe["verdict"] == "AVAILABLE":
            st["verified_endpoint"] = ep
        save_state(st, backup_first=False)
        LOG.info("手动切换 Endpoint: %s -> %s | WARP_IP %s -> %s | Gemini判定=%s(%s)", old, ep, old_ip or "?", new_ip or "?",
                 probe["verdict"], probe["core_detail"])
        print(f"✓ 已切换并连通: Endpoint={ep}  WARP 出口 IP={new_ip or '?'}")
        if probe["verdict"] == "GEO_BLOCKED":
            print(f"! 该 Endpoint 下 Gemini 仍受限: {probe['core_detail']}")
            print("  若 Google 处于 WARP 模式, 下一轮自动检测会据此轮换到其他 Endpoint。")
        elif probe["verdict"] == "AVAILABLE":
            print(f"  Gemini 判定可用: {probe['core_detail']}")
        else:
            print("  Gemini 无法确认(无决定性证据), 可用 warp gemini-debug 查看详情。")
        return 0
    finally:
        lf.close()


def _test_one_endpoint(ep: str, st: dict):
    if not (set_warp_endpoint(ep) and reconnect_warp()):
        return {"status": "fail", "detail": "设置或重连失败", "ip": "", "country": "", "at": now_iso()}
    if not check_warp_trace():
        return {"status": "fail", "detail": "WARP 代理未连通", "ip": "", "country": "", "at": now_iso()}
    ip = get_egress_ip(socks_port=CFG["PROXY_PORT"])
    p = probe_path("WARP_TEST", socks_port=CFG["PROXY_PORT"], st=st)
    status = {"AVAILABLE": "ok", "UNKNOWN": "unknown", "GEO_BLOCKED": "blocked"}[p["verdict"]]
    return {"status": status, "detail": p["core_detail"], "ip": ip,
            "country": p["evidence"]["gemini"].get("country", ""), "at": now_iso()}


STATUS_TEXT = {"ok": "✓ 可用", "unknown": "? 已连通,Gemini 无法确认", "blocked": "✗ Gemini 受限", "fail": "✗ 连不上"}


def cmd_test_endpoints():
    cands = load_candidate_endpoints()
    if not cands:
        print("候选清单为空")
        return 1
    lf = acquire_state_lock()
    if lf is None:
        return 1
    try:
        st = load_state()
        orig = read_current_endpoint()
        print(f"将逐个测试 {len(cands)} 个候选 Endpoint (当前: {orig})。")
        print("测试期间 WARP 会反复断开重连, Google 流量可能短暂中断; 测完自动恢复原 Endpoint。\n")
        results = {}
        try:
            for i, ep in enumerate(cands, 1):
                print(f"[{i}/{len(cands)}] {ep} ...", flush=True)
                r = _test_one_endpoint(ep, st)
                results[ep] = r
                extra = f"  出口IP={r['ip'] or '?'} 国家={r['country'] or '?'}" if r["status"] != "fail" else ""
                print(f"      => {STATUS_TEXT[r['status']]}  ({r['detail']}){extra}", flush=True)
        finally:
            # 即使 Ctrl+C 或异常中断, 也恢复原 Endpoint
            print(f"\n恢复原 Endpoint: {orig} ...")
            if not (set_warp_endpoint(orig) and reconnect_warp()):
                set_warp_endpoint("default")
                reconnect_warp()
            st["current_endpoint"] = read_current_endpoint()
            save_state(st, backup_first=False)
        os.makedirs(CONF_DIR, exist_ok=True)
        with open(ENDPOINT_TEST_FILE + ".tmp", "w", encoding="utf-8") as f:
            json.dump({"tested_at": now_iso(), "results": results}, f, ensure_ascii=False, indent=2)
        os.replace(ENDPOINT_TEST_FILE + ".tmp", ENDPOINT_TEST_FILE)
        good = [ep for ep, r in results.items() if r["status"] == "ok"]
        maybe = [ep for ep, r in results.items() if r["status"] == "unknown"]
        print(f"\n测试完成: 可用 {len(good)} 个" + (f" ({', '.join(good)})" if good else "") +
              (f"; 已连通但无法确认 {len(maybe)} 个" if maybe else ""))
        print("可在 warp 菜单第 11 项中查看标记并选择切换。")
        LOG.info("Endpoint 逐个测试完成: %s", {ep: r["status"] for ep, r in results.items()})
        return 0
    finally:
        lf.close()


def _dbg_path(label: str, **kw):
    ip = get_egress_ip(**kw) or "?"
    print(f"\n[{label}] 出口 IP: {ip}")
    ev = probe_gemini(**kw)
    g, a = ev["gemini"], ev["aistudio"]
    print(f"  gemini.google.com: ok={g.get('ok')} http={g['status']} 最终URL={g['final_url'][:90]} 正文={g['size']} 字节"
          + (f" 错误={g['error']}" if not g.get("ok") else ""))
    print(f"      正向标记(45631641,null,true)={g['flag_true']}  负向标记(...false)={g['flag_false']}  页面壳={g['shell']}")
    print(f"      Google 识别出口国家={g.get('country') or '?'}" + (f" (取自 {g['country_src']})" if g.get("country_src") else "")
          + f"  命中不支持名单={g.get('country', '') in CFG['GEMINI_UNSUPPORTED_COUNTRIES']}")
    print(f"      页面含\"不支持\"文案={g['phrase']}  登录跳转={g['login']}  同意页={g['consent']}")
    print(f"  aistudio.google.com: ok={a.get('ok')} http={a['status']} 最终URL={a['final_url'][:90]}  跳转到 available-regions={a['region_block']}"
          + (f" 错误={a['error']}" if not a.get("ok") else ""))
    verdict, detail = judge_gemini(load_state(), ev)
    print(f"  => 判定: {verdict}  ({detail})")
    # 保存原始页面, 便于人工核对(用 grep 搜索标记/文案)
    try:
        res = http_fetch(GEMINI_URL, timeout=15, need_body=True, **kw)
        os.makedirs(DEBUG_DIR, exist_ok=True)
        fn = os.path.join(DEBUG_DIR, f"debug-gemini-{label.split()[0].lower()}.html")
        with open(fn, "w", encoding="utf-8") as f:
            f.write(res["body"])
        print(f"  原始页面已保存: {fn}  (可用 grep -o '45631641,null,[a-z]*' 或 grep -io 'supported in your' 核对)")
    except Exception as exc:
        print(f"  保存原始页面失败: {exc}")
    return verdict


def cmd_debug():
    print("== Gemini 地区限制诊断 (多信号: 网页版标记 / Google 识别的出口国家 / aistudio 跳转 / 直连-WARP 差分) ==")
    st = load_state()
    print(f"当前状态: mode={st.get('mode')} last_valid_mode={st.get('last_valid_mode')} manual={st.get('manual') or '无'} "
          f"endpoint={st.get('current_endpoint')} 标记已校准={st.get('flag_marker_ok')}")
    print(f"不支持国家名单: {','.join(CFG['GEMINI_UNSUPPORTED_COUNTRIES'])}")
    dv = _dbg_path("DIRECT (SO_MARK 旁路)", mark=CFG["DIRECT_MARK"])
    print(f"\nWARP SOCKS5 127.0.0.1:{CFG['PROXY_PORT']} 代理可用: {check_warp_trace()}")
    wv = _dbg_path("WARP (SOCKS5)", socks_port=CFG["PROXY_PORT"])
    print(f"\n汇总: 直连={dv}  WARP={wv}")
    if dv == "UNKNOWN" and wv == "AVAILABLE":
        print("=> 直连无证据而 WARP 可用: 守护进程下一轮会按\"差分对照\"切到 WARP; 也可立即手动切换: warp google-on")
    elif dv == "GEO_BLOCKED":
        print("=> 直连受限: 守护进程下一轮会自动切到 WARP; 也可立即手动切换: warp google-on")
    elif dv == "AVAILABLE":
        print("=> 直连可用。")
    else:
        print("=> 直连无法判定且 WARP 也无正向证据: 请把本输出连同 debug-gemini-*.html 里的关键字发给我进一步分析。")


if __name__ == "__main__":
    sub = sys.argv[1] if len(sys.argv) > 1 else "status"
    if sub == "daemon":
        run_daemon()
    elif sub == "once":
        run_check_round()
        sys.exit(0)
    elif sub == "restore":
        restore_boot_state()
    elif sub == "status":
        cmd_status()
    elif sub == "debug":
        cmd_debug()
    elif sub == "force-warp":
        sys.exit(cmd_force("WARP"))
    elif sub == "force-direct":
        sys.exit(cmd_force("DIRECT"))
    elif sub == "force-auto":
        sys.exit(cmd_force("AUTO"))
    elif sub == "mode-label":
        cmd_mode_label()
    elif sub == "restart-status":
        cmd_restart_status()
    elif sub == "endpoints":
        cmd_endpoints()
    elif sub == "test-endpoints":
        sys.exit(cmd_test_endpoints())
    elif sub == "set-endpoint":
        sys.exit(cmd_set_endpoint(sys.argv[2] if len(sys.argv) > 2 else ""))
    else:
        print(f"Unknown command: {sub}", file=sys.stderr)
        sys.exit(1)
MGR_EOF
    chmod 755 "$LIB_DIR/gemini_mgr.py"
}

write_engine() {
    mkdir -p "$CONF_DIR" "$LIB_DIR" "$LOG_DIR"
    write_python_modules
    # 先写临时文件再 mv: 引擎可能正在被看门狗等执行, 原地覆盖会让 bash 读到错位内容
    cat > "$ENGINE.new" << 'ENGINE_EOF'
#!/usr/bin/env bash
# WARP-GOOGLE-ENGINE v2.8
# extra.list 非 Google 分流走 WARP_GOOGLE + redsocks(12345) + WARP_GOOGLE_X6(IPv6回落)
# Google 系(WARP 模式下全部走 WARP)由 gemini_mgr.py + sni_proxy.py 动态管理; Google IPv6 始终回落 IPv4

CONF_DIR=/etc/warp-google
LIB_DIR=/usr/local/lib/warp-google
LOG_DIR=/var/log/warp-google
BACKUP_BASE=/var/backups/warp-google
# shellcheck disable=SC1091
[ -f "$CONF_DIR/warp-google.conf" ] && . "$CONF_DIR/warp-google.conf"
PROXY_PORT=${PROXY_PORT:-40000}
REDIR_PORT=${REDIR_PORT:-12345}
SNI_PORT=${SNI_PORT:-12350}
DIRECT_MARK=${DIRECT_MARK:-0x5752}
BLOCK_IPV6=${BLOCK_IPV6:-1}

CHAIN=WARP_GOOGLE         # nat/OUTPUT : extra.list TCP 重定向到 redsocks
CHAIN_F=WARP_GOOGLE_F     # filter/OUTPUT : extra.list 拒绝 UDP 443
CHAIN_X6=WARP_GOOGLE_X6   # ip6tables filter/OUTPUT : 仅对 extra.list 域名阻断 IPv6，强制回落 IPv4
CHAIN_6=WARP_GOOGLE6      # v2.0 遗留 Google IPv6 屏蔽链(v2.4 清理)
CHAIN_G=WARP_GEMINI       # nat/OUTPUT : Google IP 段 80/443 重定向到分发器(WARP 模式; 链名沿用旧版以便升级清理)
CHAIN_GF=WARP_GEMINI_F    # filter/OUTPUT : Google IP 段拒绝 UDP 443(QUIC 回落 TCP)
CHAIN_G6=WARP_GEMINI6     # ip6tables filter/OUTPUT : Google IPv6 段 80/443 拒绝(回落 IPv4, 仅 WARP 模式挂载)

STATE_DIR=/run/warp-google
GEMINI_HOSTS="gemini.google.com aistudio.google.com generativelanguage.googleapis.com"   # 额外解析, 与 Google IP 段取并集
# Google 官方 IP 段离线兜底(抓取 goog.json 失败且无缓存时使用)
GOOGLE_RANGES_FALLBACK_V4="64.233.160.0/19 66.102.0.0/20 66.249.64.0/19 72.14.192.0/18 74.125.0.0/16 108.177.0.0/17 142.250.0.0/15 172.217.0.0/16 172.253.0.0/16 173.194.0.0/16 192.178.0.0/15 209.85.128.0/17 216.58.192.0/19 216.239.32.0/19"
GOOGLE_RANGES_FALLBACK_V6="2001:4860::/32 2404:6800::/32 2607:f8b0::/32 2800:3f0::/32 2a00:1450::/32 2c0f:fb50::/32"
EXCLUDES="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4"
EXCLUDES_GEMINI="$EXCLUDES 162.159.0.0/16 188.114.96.0/20"
WARP_DOMAINS="api.cloudflareclient.com engage.cloudflareclient.com connectivity.cloudflareclient.com zero-trust-client.cloudflareclient.com"

RED=$'\033[0;31m'; GREEN=$'\033[0;32m'; YELLOW=$'\033[0;33m'; CYAN=$'\033[0;36m'; NC=$'\033[0m'
say()  { echo -e "$*"; }
log()  { echo "$*"; logger -t warp-google "$*" 2>/dev/null; return 0; }

wcli() { timeout 15 warp-cli --accept-tos "$@"; }
is_connected() { wcli status 2>/dev/null | grep -Eq 'Status update:[[:space:]]*Connected'; }

wait_daemon() {
    local i out
    for i in $(seq 1 "${1:-30}"); do
        out=$(wcli status 2>&1)
        echo "$out" | grep -qi 'unable to connect' || return 0
        sleep 1
    done
    return 1
}

ensure_registered() {
    local i
    wcli registration show >/dev/null 2>&1 && return 0
    for i in 1 2 3; do
        wcli registration new >/dev/null 2>&1 || wcli register >/dev/null 2>&1
        wcli registration show >/dev/null 2>&1 && return 0
        sleep 3
    done
    return 1
}

ensure_proxy_mode() {
    wcli mode proxy >/dev/null 2>&1 || wcli set-mode proxy >/dev/null 2>&1 || return 1
    wcli proxy port "$PROXY_PORT" >/dev/null 2>&1 || wcli set-proxy-port "$PROXY_PORT" >/dev/null 2>&1 || return 1
    return 0
}

guard_no_fulltunnel() {
    if ip link show CloudflareWARP >/dev/null 2>&1; then
        wcli disconnect >/dev/null 2>&1
        return 1
    fi
    return 0
}

connect_wait() {
    local i
    wcli connect >/dev/null 2>&1
    for i in $(seq 1 40); do
        is_connected && return 0
        sleep 1
    done
    return 1
}

proxy_ok() {
    curl -s -m 8 --socks5-hostname "127.0.0.1:${PROXY_PORT}" \
        https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null | grep -Eq '^warp=(on|plus)'
}
wait_proxy() { local i; for i in $(seq 1 "${1:-20}"); do proxy_ok && return 0; sleep 2; done; return 1; }
redsocks_ok() { systemctl is-active --quiet warp-redsocks; }

cmd_setup_warp() {
    systemctl enable --now warp-svc >/dev/null 2>&1
    wait_daemon 40 || { say "${RED}✗ warp-svc 未能启动 (查看: journalctl -u warp-svc -n 50)${NC}"; return 1; }
    wcli disconnect >/dev/null 2>&1
    ensure_registered || { say "${RED}✗ WARP 设备注册失败${NC}"; return 1; }
    ensure_proxy_mode || { say "${RED}✗ 无法切换到代理模式，已中止且不会连接 WARP${NC}"; return 1; }
    say "${GREEN}✓ 已确认代理模式 (SOCKS5 127.0.0.1:${PROXY_PORT})，开始连接...${NC}"
    connect_wait || { say "${RED}✗ WARP 连接超时${NC}"; return 1; }
    guard_no_fulltunnel || { say "${RED}✗ 检测到全局隧道网卡，已紧急断开${NC}"; return 1; }
    wait_proxy 15 || { say "${RED}✗ WARP 已连接但代理不通${NC}"; return 1; }
    return 0
}

extra_list_sig() {
    stat -c '%Y:%s' "$CONF_DIR/extra.list" 2>/dev/null || echo "none"
}

collect_targets() {
    local f="$CONF_DIR/extra.list" line sig prev_sig cache="$STATE_DIR/extra-ips.cache" sigf="$STATE_DIR/extra-ips.sig" tmp
    [ -f "$f" ] || return 0
    mkdir -p "$STATE_DIR"
    sig=$(extra_list_sig)
    prev_sig=$(cat "$sigf" 2>/dev/null || echo "")
    if [ "$sig" != "$prev_sig" ]; then
        rm -f "$cache"
        echo "$sig" > "$sigf"
    fi

    # v2.4: 先写临时文件再 mv。旧版用 `| tee "$cache"` 时 tee 会在 cat 读取前就把缓存截断, IP 累积失效
    tmp=$(mktemp "$STATE_DIR/.extra.XXXXXX") || return 0
    {
        [ -f "$cache" ] && cat "$cache"
        while IFS= read -r line || [ -n "$line" ]; do
            line="${line%%#*}"; line="${line//[[:space:]]/}"
            [ -z "$line" ] && continue
            if [[ "$line" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$ ]]; then
                echo "$line"
            elif [[ "$line" =~ ^[A-Za-z0-9._-]+$ ]]; then
                getent ahostsv4 "$line" 2>/dev/null | awk '{print $1}'
                command -v dig >/dev/null 2>&1 && dig +short +time=2 +tries=1 A "$line" 2>/dev/null
            fi
        done < "$f"
    } | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$' | sort -u > "$tmp"
    mv -f "$tmp" "$cache"
    cat "$cache"
}

collect_extra_v6() {
    local f="$CONF_DIR/extra.list" line
    [ -f "$f" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%%#*}"; line="${line//[[:space:]]/}"
        [ -z "$line" ] && continue
        if [[ "$line" =~ ^[0-9a-fA-F:]+(/[0-9]+)?$ ]] && [[ "$line" == *:* ]]; then
            echo "$line"
        elif [[ "$line" =~ ^[A-Za-z0-9._-]+$ ]]; then
            getent ahostsv6 "$line" 2>/dev/null | awk '{print $1}'
        fi
    done | grep -E '^[0-9a-fA-F:]+(/[0-9]+)?$' | sort -u
}

collect_gemini_v4() {
    # Google 对同一域名按查询轮换返回不同 IP; 解析次数太少会漏掉部分 IP(漏掉的 IP 不会被重定向 => 直连 => 仍被地区限制)。
    # v2.4: 多轮解析 + 可选 dig 补充 + 缓存累积(先写临时文件再 mv, 避免旧版 tee 截断缓存)
    local d i tmp cache="$STATE_DIR/gemini-ips.cache"
    mkdir -p "$STATE_DIR"
    tmp=$(mktemp "$STATE_DIR/.gemini.XXXXXX") || return 0
    {
        [ -f "$cache" ] && cat "$cache"
        for i in 1 2 3 4; do
            for d in $GEMINI_HOSTS; do
                getent ahostsv4 "$d" 2>/dev/null | awk '{print $1}'
                if [ "$i" = 1 ] && command -v dig >/dev/null 2>&1; then
                    dig +short +time=2 +tries=1 A "$d" 2>/dev/null
                    dig +short +time=2 +tries=1 A "$d" @8.8.8.8 2>/dev/null
                fi
            done
        done
    } | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u > "$tmp"
    mv -f "$tmp" "$cache"
    cat "$cache"
}

collect_gemini_v6() {
    local d
    for d in $GEMINI_HOSTS; do
        getent ahostsv6 "$d" 2>/dev/null | awk '{print $1}'
    done | grep -E '^[0-9a-fA-F:]+$' | sort -u
}

# 输出 Google 官方公布的 IP 段(IPv4+IPv6, 每行一个)。优先 goog.json(缓存 7 天), 失败用内置兜底。
google_ranges() {
    local c="$CONF_DIR/google-ranges.txt" failm="$STATE_DIR/google-ranges.fail" tmp="" now age=999999999 fage=999999999
    now=$(date +%s)
    [ -s "$c" ] && age=$(( now - $(stat -c %Y "$c" 2>/dev/null || echo 0) ))
    [ -f "$failm" ] && fage=$(( now - $(stat -c %Y "$failm" 2>/dev/null || echo 0) ))
    if [ "$age" -gt 604800 ] && [ "$fage" -gt 3600 ]; then
        mkdir -p "$STATE_DIR"
        tmp=$(mktemp "$STATE_DIR/.gr.XXXXXX") || tmp=""
        if [ -n "$tmp" ] && curl -fsS -m 12 --connect-timeout 5 https://www.gstatic.com/ipranges/goog.json 2>/dev/null \
            | python3 -c 'import sys, json
for p in json.load(sys.stdin).get("prefixes", []):
    v = p.get("ipv4Prefix") or p.get("ipv6Prefix")
    if v:
        print(v)' > "$tmp" 2>/dev/null && [ "$(wc -l < "$tmp")" -ge 20 ]; then
            mv -f "$tmp" "$c"; rm -f "$failm"
        else
            [ -n "$tmp" ] && rm -f "$tmp"
            touch "$failm"
        fi
    fi
    if [ -s "$c" ]; then
        cat "$c"
    else
        printf '%s\n' $GOOGLE_RANGES_FALLBACK_V4 $GOOGLE_RANGES_FALLBACK_V6
    fi
}

collect_google_v4() {
    { google_ranges | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$'; collect_gemini_v4; } | sort -u
}

collect_google_v6() {
    { google_ranges | grep -E '^[0-9a-fA-F:]+/[0-9]+$'; collect_gemini_v6; } | sort -u
}

warp_endpoints() {
    local d ep
    for d in $WARP_DOMAINS; do getent ahostsv4 "$d" 2>/dev/null | awk '{print $1}'; done
    ep=$(timeout 5 warp-cli --accept-tos settings 2>/dev/null | awk -F: '/[Ee]ndpoint/ {gsub(/[[:space:]]/,"",$2); print $2}' | head -n1)
    [[ "$ep" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && echo "$ep"
}

restore() { local bin=$1 file=$2; "$bin" -w --noflush < "$file" 2>/dev/null || "$bin" --noflush < "$file"; }
has_v6() { [ -r /proc/net/if_inet6 ] && command -v ip6tables-restore >/dev/null 2>&1 && ip6tables -w -L -n >/dev/null 2>&1; }
has_v4_default() { [ -n "$(ip -4 route show default 2>/dev/null)" ]; }

rules_present() { iptables -w -t nat -C OUTPUT -p tcp -j "$CHAIN" 2>/dev/null; }
gemini_rules_present() { iptables -w -t nat -C OUTPUT -p tcp -j "$CHAIN_G" 2>/dev/null; }

drop_chain() {
    local bin=$1 table=$2 chain=$3; shift 3
    command -v "$bin" >/dev/null 2>&1 || return 0
    while "$bin" -w -t "$table" -D OUTPUT "$@" -j "$chain" 2>/dev/null; do :; done
    "$bin" -w -t "$table" -F "$chain" 2>/dev/null
    "$bin" -w -t "$table" -X "$chain" 2>/dev/null
    return 0
}

rules_on() {
    command -v iptables-restore >/dev/null 2>&1 || { say "${RED}缺少 iptables-restore${NC}"; return 1; }
    local f4 ff fx6 targets targets6 eps n t t6
    targets=$(collect_targets)
    if [ -z "$targets" ]; then
        rules_off_extra
        return 0
    fi
    f4=$(mktemp); ff=$(mktemp); fx6=$(mktemp)
    eps=$(warp_endpoints | sort -u)

    { echo "*nat"; echo ":$CHAIN - [0:0]"
      echo "-A $CHAIN -m mark --mark $DIRECT_MARK -j RETURN"
      for n in $EXCLUDES $eps; do echo "-A $CHAIN -d $n -j RETURN"; done
      for t in $targets; do echo "-A $CHAIN -p tcp -d $t -j REDIRECT --to-ports $REDIR_PORT"; done
      echo "COMMIT"; } > "$f4"

    { echo "*filter"; echo ":$CHAIN_F - [0:0]"
      echo "-A $CHAIN_F -m mark --mark $DIRECT_MARK -j RETURN"
      for n in $EXCLUDES $eps; do echo "-A $CHAIN_F -d $n -j RETURN"; done
      for t in $targets; do echo "-A $CHAIN_F -p udp --dport 443 -d $t -j REJECT --reject-with icmp-port-unreachable"; done
      echo "COMMIT"; } > "$ff"

    if ! restore iptables-restore "$f4"; then
        rm -f "$f4" "$ff" "$fx6"
        say "${RED}写入 WARP_GOOGLE nat 规则失败${NC}"; return 1
    fi
    restore iptables-restore "$ff" || say "${YELLOW}! extra.list QUIC 拦截规则写入失败${NC}"

    iptables -w -t nat -C OUTPUT -p tcp -j "$CHAIN" 2>/dev/null || iptables -w -t nat -I OUTPUT 1 -p tcp -j "$CHAIN"
    iptables -w -C OUTPUT -p udp --dport 443 -j "$CHAIN_F" 2>/dev/null || iptables -w -I OUTPUT 1 -p udp --dport 443 -j "$CHAIN_F" 2>/dev/null

    if [ "$BLOCK_IPV6" = 1 ] && has_v6 && has_v4_default; then
        targets6=$(collect_extra_v6)
        if [ -n "$targets6" ]; then
            { echo "*filter"; echo ":$CHAIN_X6 - [0:0]"
              echo "-A $CHAIN_X6 -m mark --mark $DIRECT_MARK -j RETURN"
              for t6 in $targets6; do
                  echo "-A $CHAIN_X6 -d $t6 -p tcp -j REJECT --reject-with tcp-reset"
                  echo "-A $CHAIN_X6 -d $t6 -p udp -j REJECT --reject-with icmp6-port-unreachable"
              done
              echo "COMMIT"; } > "$fx6"
            if restore ip6tables-restore "$fx6"; then
                ip6tables -w -C OUTPUT -j "$CHAIN_X6" 2>/dev/null || ip6tables -w -I OUTPUT 1 -j "$CHAIN_X6"
            fi
        else
            drop_chain ip6tables filter "$CHAIN_X6"
        fi
    fi

    rm -f "$f4" "$ff" "$fx6"
    mkdir -p "$STATE_DIR"; date +%s > "$STATE_DIR/refresh"
    return 0
}

rules_off_extra() {
    drop_chain iptables  nat    "$CHAIN"    -p tcp
    drop_chain iptables  nat    "$CHAIN"
    drop_chain iptables  filter "$CHAIN_F"  -p udp --dport 443
    drop_chain ip6tables filter "$CHAIN_X6"
    drop_chain ip6tables filter "$CHAIN_6"
    rm -f "$STATE_DIR/refresh" "$STATE_DIR/extra-ips.cache" "$STATE_DIR/extra-ips.sig"
    return 0
}

gemini_rules_on() {
    command -v iptables-restore >/dev/null 2>&1 || return 1
    local f4 ff targets eps n t
    targets=$(collect_google_v4)
    if [ -z "$targets" ]; then
        say "${RED}无法获取 Google IPv4 地址段${NC}"; return 1
    fi
    f4=$(mktemp); ff=$(mktemp)
    eps=$(warp_endpoints | sort -u)

    { echo "*nat"; echo ":$CHAIN_G - [0:0]"
      echo "-A $CHAIN_G -m mark --mark $DIRECT_MARK -j RETURN"
      for n in $EXCLUDES_GEMINI $eps; do echo "-A $CHAIN_G -d $n -j RETURN"; done
      for t in $targets; do
          echo "-A $CHAIN_G -p tcp --dport 443 -d $t -j REDIRECT --to-ports $SNI_PORT"
          echo "-A $CHAIN_G -p tcp --dport 80 -d $t -j REDIRECT --to-ports $SNI_PORT"
      done
      echo "COMMIT"; } > "$f4"

    { echo "*filter"; echo ":$CHAIN_GF - [0:0]"
      echo "-A $CHAIN_GF -m mark --mark $DIRECT_MARK -j RETURN"
      for n in $EXCLUDES_GEMINI $eps; do echo "-A $CHAIN_GF -d $n -j RETURN"; done
      for t in $targets; do echo "-A $CHAIN_GF -p udp --dport 443 -d $t -j REJECT --reject-with icmp-port-unreachable"; done
      echo "COMMIT"; } > "$ff"

    # 看门狗每分钟调用一次: 内容没变且规则完好就不重写
    local sig ok=1 sigf="$STATE_DIR/gemini-rules.sig"
    sig=$(cat "$f4" "$ff" | sha256sum)
    if [ "$sig" = "$(cat "$sigf" 2>/dev/null)" ] && gemini_rules_intact "$f4"; then
        rm -f "$f4" "$ff"
        google_v6_on
        return 0
    fi

    if ! restore iptables-restore "$f4"; then
        rm -f "$f4" "$ff"
        say "${RED}写入 WARP_GEMINI nat 规则失败(需要 xt_mark 与 nat 模块)${NC}"; return 1
    fi
    restore iptables-restore "$ff" || { ok=0; say "${YELLOW}! WARP_GEMINI QUIC 拦截规则写入失败${NC}"; }
    iptables -w -t nat -C OUTPUT -p tcp -j "$CHAIN_G" 2>/dev/null || iptables -w -t nat -I OUTPUT 1 -p tcp -j "$CHAIN_G"
    iptables -w -C OUTPUT -p udp --dport 443 -j "$CHAIN_GF" 2>/dev/null || iptables -w -I OUTPUT 1 -p udp --dport 443 -j "$CHAIN_GF" 2>/dev/null
    if [ "$ok" = 1 ]; then mkdir -p "$STATE_DIR"; echo "$sig" > "$sigf"; else rm -f "$sigf"; fi
    rm -f "$f4" "$ff"
    google_v6_on
    return 0
}

gemini_rules_intact() {
    local f4=$1
    gemini_rules_present || return 1
    [ "$(iptables -w -t nat -S "$CHAIN_G" 2>/dev/null | grep -c REDIRECT)" = "$(grep -c REDIRECT "$f4")" ] || return 1
    iptables -w -C OUTPUT -p udp --dport 443 -j "$CHAIN_GF" 2>/dev/null
}

# Google 固定走 IPv4: 直连与 WARP 模式都生效, 不随模式切换摘除
google_v6_on() {
    [ "$BLOCK_IPV6" = 1 ] && has_v6 && has_v4_default || { google_v6_off; return 0; }
    local f6 targets6 t6 sig sigf="$STATE_DIR/google6.sig" rc=0
    targets6=$(collect_google_v6)
    [ -n "$targets6" ] || return 0
    f6=$(mktemp)
    { echo "*filter"; echo ":$CHAIN_G6 - [0:0]"
      echo "-A $CHAIN_G6 -m mark --mark $DIRECT_MARK -j RETURN"
      for t6 in $targets6; do
          echo "-A $CHAIN_G6 -d $t6 -p tcp -m multiport --dports 80,443 -j REJECT --reject-with tcp-reset"
          echo "-A $CHAIN_G6 -d $t6 -p udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable"
      done
      echo "COMMIT"; } > "$f6"
    mkdir -p "$STATE_DIR"
    sig=$(sha256sum < "$f6")
    if [ "$sig" != "$(cat "$sigf" 2>/dev/null)" ] \
        || ! ip6tables -w -C OUTPUT -j "$CHAIN_G6" 2>/dev/null \
        || [ "$(ip6tables -w -S "$CHAIN_G6" 2>/dev/null | grep -c REJECT)" != "$(grep -c REJECT "$f6")" ]; then
        if restore ip6tables-restore "$f6"; then
            ip6tables -w -C OUTPUT -j "$CHAIN_G6" 2>/dev/null || ip6tables -w -I OUTPUT 1 -j "$CHAIN_G6"
            echo "$sig" > "$sigf"
        else
            rm -f "$sigf"; rc=1
            say "${YELLOW}! Google IPv6 屏蔽规则写入失败${NC}"
        fi
    fi
    rm -f "$f6"
    return $rc
}

google_v6_off() {
    drop_chain ip6tables filter "$CHAIN_G6"
    rm -f "$STATE_DIR/google6.sig"
    return 0
}

gemini_rules_off() {
    drop_chain iptables  nat    "$CHAIN_G"  -p tcp
    drop_chain iptables  filter "$CHAIN_GF" -p udp --dport 443
    rm -f "$STATE_DIR/gemini-ips.cache" "$STATE_DIR/gemini-rules.sig"
    return 0
}

rules_off() {
    gemini_rules_off
    google_v6_off
    rules_off_extra
}

cmd_boot() {
    google_v6_on      # 不依赖 WARP 是否可用
    systemctl start warp-svc >/dev/null 2>&1
    if wait_daemon 60; then
        if ensure_proxy_mode; then
            is_connected || wcli connect >/dev/null 2>&1
        else
            log "无法确认代理模式，拒绝连接 WARP(保护 SSH)"
        fi
    fi
    systemctl start warp-redsocks >/dev/null 2>&1
    systemctl start warp-google-watchdog.timer >/dev/null 2>&1
    if wait_proxy 30 && redsocks_ok; then
        rules_on && say "${GREEN}✓ 全局 WARP 与 extra.list 规则已启用${NC}" || say "${YELLOW}! extra.list 规则未启用，看门狗将重试${NC}"
    else
        say "${YELLOW}! WARP 暂不可用，extra.list 规则暂未挂载${NC}"
    fi
    return 0
}

cmd_check() {
    mkdir -p "$STATE_DIR"
    # 若 Gemini 管理器正在执行检测/切换/Endpoint 轮换，跳过本轮看门狗以免与 wcli disconnect/connect 发生竞态
    exec 8>"$STATE_DIR/gemini-check.lock"
    if ! flock -n 8; then
        return 0
    fi

    google_v6_on >/dev/null 2>&1
    local n last now
    if proxy_ok && redsocks_ok; then
        rm -f "$STATE_DIR/fail"
        if ! rules_present; then
            rules_on && log "WARP 恢复，extra.list 分流规则已重新启用"
        else
            last=$(cat "$STATE_DIR/refresh" 2>/dev/null || echo 0); now=$(date +%s)
            [ $((now - last)) -ge 300 ] && rules_on
        fi
        exec 9>"$STATE_DIR/gemini-state.lock"
        if flock -n 9; then
            if gemini_rules_present; then
                # warp-svc 异常退出会因 BindsTo 连带停掉 warp-sni, 此时规则仍在会导致 Google 全部连不上
                if systemctl is-active --quiet warp-sni \
                    || { systemctl start warp-sni >/dev/null 2>&1; sleep 1; systemctl is-active --quiet warp-sni; }; then
                    gemini_rules_on >/dev/null 2>&1 || true
                else
                    gemini_rules_off
                    log "warp-sni 无法启动，已临时摘除 Google WARP 规则故障放行"
                fi
            fi
            flock -u 9
        fi
    else
        n=$(( $(cat "$STATE_DIR/fail" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$STATE_DIR/fail"
        redsocks_ok || systemctl restart warp-redsocks >/dev/null 2>&1
        if ! is_connected; then
            ensure_proxy_mode && wcli connect >/dev/null 2>&1
        fi
        if [ "$n" -ge 2 ]; then
            rules_present && { rules_off_extra; log "WARP/redsocks 不可用，已摘除 extra.list 规则故障放行"; }
            exec 9>"$STATE_DIR/gemini-state.lock"
            if flock -n 9; then
                gemini_rules_present && { gemini_rules_off; systemctl stop warp-sni >/dev/null 2>&1; log "WARP 不可用，已临时摘除 Gemini WARP 规则故障放行"; }
                flock -u 9
            fi
        fi
    fi
    flock -u 8
    return 0
}

cmd_start()   { systemctl restart warp-google; systemctl restart warp-gemini; }
cmd_stop()    {
    systemctl stop warp-gemini >/dev/null 2>&1
    systemctl stop warp-google-watchdog.timer >/dev/null 2>&1
    systemctl stop warp-google >/dev/null 2>&1
    rules_off
    systemctl stop warp-sni >/dev/null 2>&1
    systemctl stop warp-redsocks >/dev/null 2>&1
    wcli disconnect >/dev/null 2>&1
    say "${GREEN}✓ 已停止并移除全部规则${NC}"
}
cmd_restart() { cmd_stop; sleep 2; cmd_start; }

# 重启 WARP 相关服务(含 warp-svc 本体): Endpoint 自动切换成功后由检测守护通过 systemd-run 调用
cmd_restart_warp() {
    log "重启 WARP 相关服务 (warp-svc / redsocks / sni / 检测守护)..."
    cmd_stop
    systemctl restart warp-svc >/dev/null 2>&1
    sleep 3
    cmd_start
    log "WARP 相关服务已重启"
}

geo() {
    local j; j=$(curl -s -m 5 "http://ip-api.com/json/$1?lang=zh-CN" 2>/dev/null)
    echo "$(echo "$j" | sed -n 's/.*"country":"\([^"]*\)".*/\1/p') - $(echo "$j" | sed -n 's/.*"city":"\([^"]*\)".*/\1/p')"
}
get_ip() {
    local u ip
    for u in https://api.ip.sb/ip https://ifconfig.me/ip https://api.ipify.org; do
        ip=$(curl -4 -s -m 6 "$@" "$u" 2>/dev/null | tr -d '[:space:]')
        [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && { echo "$ip"; return 0; }
    done
    return 1
}

cmd_ip() {
    local d w
    say "${YELLOW}直连 IP:${NC}"
    d=$(get_ip) && say "  $d  ($(geo "$d"))" || say "  ${RED}获取失败${NC}"
    say "${YELLOW}WARP IP:${NC}"
    w=$(get_ip --socks5-hostname "127.0.0.1:${PROXY_PORT}") && say "  $w  ($(geo "$w"))" || say "  ${RED}获取失败 (WARP 未运行?)${NC}"
}

first_extra_domain() {
    [ -f "$CONF_DIR/extra.list" ] || return 0
    sed -e 's/#.*//' -e 's/[[:space:]]//g' "$CONF_DIR/extra.list" | grep -E '^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$' | head -n1
}

cmd_test() {
    local code hits_extra hits_gemini test_extra
    say "${CYAN}── 连通性及 Google 分流测试 ──${NC}"
    code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' https://www.google.com/generate_204)
    [ "$code" = 204 ] && say "${GREEN}✓ www.google.com (generate_204): $code (WARP 模式下经 WARP 出口, 直连模式下为本机出口)${NC}" || say "${RED}✗ www.google.com: ${code:-无响应}${NC}"
    code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' https://accounts.google.com/)
    say "  accounts.google.com 状态码: ${code:-无响应} (WARP 模式下经 WARP 出口, 直连模式下为本机出口)"
    code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' https://gemini.google.com/)
    say "  gemini.google.com 状态码: ${code:-无响应}"
    code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' https://aistudio.google.com/)
    say "  aistudio.google.com 状态码: ${code:-无响应}"
    code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' https://generativelanguage.googleapis.com/v1beta/models)
    say "  generativelanguage.googleapis.com 状态码: ${code:-无响应}"
    proxy_ok && say "${GREEN}✓ 全局 WARP 代理: warp=on${NC}" || say "${RED}✗ 全局 WARP 代理不可用${NC}"
    redsocks_ok && say "${GREEN}✓ redsocks 服务: 运行中 (127.0.0.1:${REDIR_PORT})${NC}" || say "${RED}✗ redsocks 未运行${NC}"
    if rules_present; then
        test_extra=$(first_extra_domain)
        [ -n "$test_extra" ] && curl -s -m 8 -o /dev/null "https://$test_extra/" >/dev/null 2>&1 || true
        hits_extra=$(iptables -w -t nat -L "$CHAIN" -nv 2>/dev/null | awk '/REDIRECT/ && $1+0>0 {c++} END{print c+0}')
        say "  extra.list nat 规则(WARP_GOOGLE): ${GREEN}已挂载${NC} (共 $(iptables -w -t nat -S "$CHAIN" 2>/dev/null | grep -c REDIRECT) 条, 已命中规则数: $hits_extra)"
    else
        say "${RED}  extra.list nat 规则(WARP_GOOGLE): 未启用${NC}"
    fi
    if gemini_rules_present; then
        hits_gemini=$(iptables -w -t nat -L "$CHAIN_G" -nv 2>/dev/null | awk '/REDIRECT/ && $1+0>0 {c++} END{print c+0}')
        say "  Google 全系 nat 规则(WARP_GEMINI): 已启用(WARP 模式), 已命中规则数: $hits_gemini"
        [ -f "$STATE_DIR/sni-stats.json" ] && say "  SNI 分发统计: $(cat "$STATE_DIR/sni-stats.json")"
    else
        say "  Google 全系 nat 规则(WARP_GEMINI): 未启用 (当前 Google 走 DIRECT 直连)"
    fi
}

cmd_status() {
    say "${CYAN}══════════ WARP & Gemini 状态 ══════════${NC}"
    say "${YELLOW}【WARP 客户端】${NC}"
    command -v warp-cli >/dev/null 2>&1 || { say "${RED}未安装${NC}"; return 1; }
    wcli status 2>&1 | head -3
    wcli settings 2>/dev/null | grep -iE 'mode|endpoint' | head -3
    say "${YELLOW}【服务】${NC}"
    local s
    for s in warp-svc warp-redsocks warp-google warp-google-watchdog.timer warp-sni warp-gemini; do
        printf '  %-28s %s\n' "$s" "$(systemctl is-active "$s" 2>/dev/null)"
    done
    say "${YELLOW}【WARP 代理】${NC}"
    proxy_ok && say "  ${GREEN}正常 (warp=on)${NC}" || say "  ${RED}不可用${NC}"
    say "${YELLOW}【非 Google 分流规则 (extra.list -> WARP_GOOGLE)】${NC}"
    if rules_present; then
        say "  ${GREEN}已启用${NC}: $(iptables -w -t nat -S "$CHAIN" 2>/dev/null | grep -c REDIRECT) 条 IPv4 重定向规则 (IPv6回落链: $(ip6tables -w -C OUTPUT -j "$CHAIN_X6" 2>/dev/null && echo '已启用' || echo '未启用/无AAAA'))"
    else
        say "  ${RED}未启用${NC}"
    fi
    say "${YELLOW}【Google 系动态分流 (WARP_GEMINI -> 全部走 WARP)】${NC}"
    if gemini_rules_present; then
        say "  ${GREEN}WARP 模式已启用${NC}: $(iptables -w -t nat -S "$CHAIN_G" 2>/dev/null | grep -c REDIRECT) 条重定向规则"
    else
        say "  ${CYAN}DIRECT 直连模式${NC} (未挂载 Google 重定向规则)"
    fi
    say "  Google 固定 IPv4 (屏蔽 Google IPv6 80/443): $(ip6tables -w -C OUTPUT -j "$CHAIN_G6" 2>/dev/null && echo '已启用' || echo '未启用')"
    say "${YELLOW}【Endpoint 切换后动作 / 防循环保护】${NC}"
    python3 "$LIB_DIR/gemini_mgr.py" restart-status 2>/dev/null | sed 's/^/  /'
    say "${YELLOW}【Google 动态分流状态机详情】${NC}"
    python3 "$LIB_DIR/gemini_mgr.py" status 2>/dev/null || say "  尚无状态记录"
}

AUTOSTART_UNITS="warp-svc.service warp-redsocks.service warp-google.service warp-google-watchdog.timer warp-gemini.service"

cmd_autostart() {
    local act="${1:-status}" u
    case "$act" in
        on)
            systemctl daemon-reload >/dev/null 2>&1
            for u in $AUTOSTART_UNITS; do
                systemctl enable "$u" >/dev/null 2>&1 || say "${YELLOW}! 无法设置开机自启: $u${NC}"
            done
            systemctl disable warp-sni.service >/dev/null 2>&1 || true   # warp-sni 仅在 WARP 分流模式下按需启动
            ;;
        off)
            for u in $AUTOSTART_UNITS; do systemctl disable "$u" >/dev/null 2>&1; done
            ;;
        status) ;;
        *) say "用法: warp autostart [on|off|status]"; return 1 ;;
    esac
    say "${YELLOW}【开机自启动状态】${NC}"
    for u in $AUTOSTART_UNITS; do
        printf '  %-32s 开机自启=%-10s 当前=%s\n' "$u" "$(systemctl is-enabled "$u" 2>/dev/null || echo unknown)" "$(systemctl is-active "$u" 2>/dev/null)"
    done
    printf '  %-32s %-18s 当前=%s\n' "warp-sni.service" "(按需启动,不随开机)" "$(systemctl is-active warp-sni.service 2>/dev/null)"
    return 0
}

cmd_update() {
    say "${YELLOW}! v2.6 中 Google 系由动态状态机统一管理(WARP 模式下全部走 WARP)，google.list/google6.list 不再用于路由。${NC}"
    return 0
}

cleanup_legacy() {
    # 升级时先停检测守护, 避免它在安装过程中改规则或重连 WARP
    systemctl stop warp-gemini >/dev/null 2>&1
    systemctl stop warp-google-watchdog.timer warp-redsocks warp-sni >/dev/null 2>&1
    rules_off
    while iptables -w -t nat -D OUTPUT -j WARP_GOOGLE 2>/dev/null; do :; done
    ip -6 route del blackhole 2607:f8b0::/32 >/dev/null 2>&1
    [ -f /etc/gai.conf ] && sed -i '/^precedence ::ffff:0:0\/96  100$/d' /etc/gai.conf
    systemctl disable --now redsocks >/dev/null 2>&1
    pkill -x redsocks >/dev/null 2>&1
    return 0
}

cmd_rescue() {
    systemctl stop warp-gemini >/dev/null 2>&1
    systemctl stop warp-google-watchdog.timer >/dev/null 2>&1
    rules_off
    cleanup_legacy
    systemctl stop warp-sni >/dev/null 2>&1
    systemctl stop warp-redsocks >/dev/null 2>&1
    if command -v warp-cli >/dev/null 2>&1; then
        wcli disconnect >/dev/null 2>&1
        wcli mode proxy >/dev/null 2>&1 || wcli set-mode proxy >/dev/null 2>&1
    fi
    if ip link show CloudflareWARP >/dev/null 2>&1; then
        systemctl stop warp-svc >/dev/null 2>&1
    fi
    say "${GREEN}✓ 已恢复: 规则已全部移除，WARP 已断开${NC}"
}

cmd_rollback() {
    local bdir
    bdir=$(readlink -f "$BACKUP_BASE/latest" 2>/dev/null)
    [ -d "$bdir" ] || { say "${RED}未找到可用备份: $BACKUP_BASE/latest${NC}"; return 1; }
    say "${YELLOW}正在从备份恢复: $bdir${NC}"
    cmd_stop >/dev/null 2>&1
    [ -d "$bdir/conf" ] && cp -a "$bdir/conf/." "$CONF_DIR/"
    [ -d "$bdir/lib" ] && mkdir -p "$LIB_DIR" && cp -a "$bdir/lib/." "$LIB_DIR/"
    # 本脚本就是 $ENGINE, 必须用 mv 原子替换, 不能原地覆盖
    [ -f "$bdir/warp-google.bin" ] && cp -a "$bdir/warp-google.bin" "$ENGINE.new" \
        && chmod 755 "$ENGINE.new" && mv -f "$ENGINE.new" "$ENGINE"
    if ls "$bdir/systemd/"warp-* >/dev/null 2>&1; then
        rm -f /etc/systemd/system/warp-sni.service /etc/systemd/system/warp-gemini.service
        cp -a "$bdir/systemd/"warp-* /etc/systemd/system/
        systemctl daemon-reload
    fi
    say "${GREEN}✓ 配置与服务文件已回滚至 $bdir，请执行 warp start 重新启动${NC}"
}

cmd_uninstall() {
    say "${YELLOW}正在卸载...${NC}"
    cmd_rescue >/dev/null 2>&1
    command -v warp-cli >/dev/null 2>&1 && wcli registration delete >/dev/null 2>&1
    systemctl disable --now warp-gemini.service warp-sni.service warp-google.service warp-google-watchdog.timer warp-redsocks.service >/dev/null 2>&1
    systemctl disable --now warp-svc >/dev/null 2>&1
    rm -f /etc/systemd/system/warp-google.service /etc/systemd/system/warp-redsocks.service \
          /etc/systemd/system/warp-sni.service /etc/systemd/system/warp-gemini.service \
          /etc/systemd/system/warp-google-watchdog.service /etc/systemd/system/warp-google-watchdog.timer \
          /etc/logrotate.d/warp-google
    systemctl daemon-reload >/dev/null 2>&1
    if command -v apt-get >/dev/null 2>&1; then
        apt-get remove -y --purge cloudflare-warp >/dev/null 2>&1
        [ "$REDSOCKS_SRC" = pkg ] && apt-get remove -y --purge redsocks >/dev/null 2>&1
        rm -f /etc/apt/sources.list.d/cloudflare-client.list /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg
    else
        local pm=yum; command -v dnf >/dev/null 2>&1 && pm=dnf
        $pm remove -y cloudflare-warp >/dev/null 2>&1
        [ "$REDSOCKS_SRC" = pkg ] && $pm remove -y redsocks >/dev/null 2>&1
        rm -f /etc/yum.repos.d/cloudflare-warp.repo
    fi
    [ "$REDSOCKS_SRC" = source ] && rm -f /usr/local/sbin/redsocks
    rm -rf "$CONF_DIR" "$LIB_DIR" "$LOG_DIR" "$STATE_DIR" /etc/redsocks.conf.warp-bak
    [ "$(readlink -f /usr/local/bin/warp 2>/dev/null)" = "$(readlink -f "$0")" ] && rm -f /usr/local/bin/warp
    say "${GREEN}✓ WARP 已完全卸载 (备份保留于 $BACKUP_BASE)${NC}"
    rm -f /usr/local/bin/warp-google
    exit 0
}

usage() {
    cat << EOF
WARP 管理工具 v2.8

用法: warp <命令>

  status         查看全局 WARP、extra.list 与 Gemini 动态分流状态
  start          启动全部服务与 Gemini 随机检测守护
  stop           停止全部服务并移除规则
  restart        重启服务 (修改 extra.list / endpoints.list 后执行)
  test           测试非 Google/非 WARP 域名、extra.list 与 Gemini 连通性
  ip             对比直连 IP 与 WARP IP
  gemini-status  查看 Gemini 状态机 JSON 详情
  gemini-check   立即执行一轮带锁的 Gemini 健康检测
  gemini-debug   诊断: 分别经"直连"和"WARP"检测 Gemini(网页版标记/出口国家/aistudio 跳转), 并保存原始页面
  google-on      手动切换为 WARP 模式: Google 系全部走 WARP (锁定, 不再被自动检测改回)   [别名 gemini-on]
  google-off     手动切换为 直连模式 (锁定, 不再被自动检测改成 WARP)                    [别名 gemini-off]
  google-auto    取消手动锁定, 恢复自动检测切换                                         [别名 gemini-auto]
  google-mode    显示当前模式(及是否手动锁定)                                           [别名 gemini-mode]
  google-ranges  显示/刷新 Google 官方 IP 段(goog.json 缓存 7 天)
  endpoints      列出候选 Endpoint (来自 endpoints.list) 并标出当前使用的
  endpoint-set   手动切换 Endpoint: warp endpoint-set <IP:Port|default>
  endpoint-test  逐个自动测试全部候选 Endpoint(连通性/出口 IP/国家/Gemini 是否受限), 结果显示在菜单第 11 项
  restart-warp   重启 WARP 相关服务 (warp-svc / redsocks / sni / 检测守护)
  restart-status 查看 Endpoint 自动切换后的动作及防循环保护状态
  gemini-logs    实时查看 Gemini 检测日志 (保留 7 天)
  autostart      开机自启动: on | off | status
  rescue         紧急恢复: 移除全部规则并断开 WARP
  rollback       从最近备份回滚脚本与配置
  uninstall      完全卸载

配置目录: $CONF_DIR (extra.list, endpoints.list, gemini-state.json)
EOF
}

case "${1:-}" in
    boot)              cmd_boot ;;
    check)             cmd_check ;;
    start)             cmd_start ;;
    stop)              cmd_stop ;;
    restart)           cmd_restart ;;
    status)            cmd_status ;;
    test)              cmd_test ;;
    ip)                cmd_ip ;;
    update)            cmd_update ;;
    rescue)            cmd_rescue ;;
    rollback)          cmd_rollback ;;
    uninstall)         cmd_uninstall ;;
    rules-on)          rules_on ;;
    rules-off)         rules_off ;;
    gemini-rules-on)   gemini_rules_on ;;
    google-ranges)     google_ranges ;;
    gemini-rules-off)  gemini_rules_off ;;
    gemini-status)     python3 "$LIB_DIR/gemini_mgr.py" status ;;
    gemini-check)      python3 "$LIB_DIR/gemini_mgr.py" once ;;
    gemini-debug)      python3 "$LIB_DIR/gemini_mgr.py" debug ;;
    gemini-on|google-on)       python3 "$LIB_DIR/gemini_mgr.py" force-warp ;;
    gemini-off|google-off)     python3 "$LIB_DIR/gemini_mgr.py" force-direct ;;
    autostart)         cmd_autostart "${2:-status}" ;;
    gemini-auto|google-auto)   python3 "$LIB_DIR/gemini_mgr.py" force-auto ;;
    gemini-mode|google-mode)   python3 "$LIB_DIR/gemini_mgr.py" mode-label ;;
    endpoints)         python3 "$LIB_DIR/gemini_mgr.py" endpoints ;;
    endpoint-set)      python3 "$LIB_DIR/gemini_mgr.py" set-endpoint "${2:-}" ;;
    endpoint-test)     python3 "$LIB_DIR/gemini_mgr.py" test-endpoints ;;
    restart-warp)      cmd_restart_warp ;;
    restart-status)    python3 "$LIB_DIR/gemini_mgr.py" restart-status ;;
    gemini-logs)       tail -n 100 -f "$LOG_DIR/gemini.log" ;;
    ensure-proxy-mode) ensure_proxy_mode ;;
    setup-warp)        cmd_setup_warp ;;
    cleanup-legacy)    cleanup_legacy ;;
    *)                 usage ;;
esac
ENGINE_EOF
    chmod 755 "$ENGINE.new" && mv -f "$ENGINE.new" "$ENGINE" || die "写入引擎脚本失败: $ENGINE"
}

conf_keep() {
    local v
    v=$(sed -n "s/^$1=//p" "$CONF_DIR/warp-google.conf" 2>/dev/null | tail -n1)
    echo "${v:-$2}"
}

write_config() {
    mkdir -p "$CONF_DIR" "$LOG_DIR"
    # 升级安装时保留用户已修改过的可调参数
    local c_min c_max c_tries c_sleep c_retry c_qr c_bw c_act c_rmin c_rmax c_v6 c_unsup
    c_min=$(conf_keep MIN_INTERVAL 1800);            c_max=$(conf_keep MAX_INTERVAL 3600)
    c_tries=$(conf_keep MAX_ENDPOINT_TRIES 5);       c_sleep=$(conf_keep ENDPOINT_RETRY_SLEEP 5)
    c_retry=$(conf_keep RETRY_INTERVAL 120)
    c_qr=$(conf_keep MAX_QUICK_RETRIES 5);           c_bw=$(conf_keep BOOT_WAIT_PROXY 120)
    c_act=$(conf_keep ENDPOINT_SWITCH_ACTION restart)
    [ "$c_act" = restart ] || [ "$c_act" = none ] || c_act=restart    # 旧版的 reboot 一律迁移为 restart
    c_rmin=$(conf_keep RESTART_MIN_INTERVAL 900);    c_rmax=$(conf_keep RESTART_MAX_PER_DAY 6)
    c_v6=$(conf_keep BLOCK_IPV6 1)
    c_unsup=$(conf_keep GEMINI_UNSUPPORTED_COUNTRIES CHN,RUS,BLR,IRN,PRK,CUB,SYR,HKG,MAC,MMR)
    # 移除可能与 Python TimedRotatingFileHandler 冲突的外部 logrotate 规则
    rm -f /etc/logrotate.d/warp-google

    cat > "$CONF_DIR/warp-google.conf" << EOF
PROXY_PORT=$PROXY_PORT
REDIR_PORT=$REDIR_PORT
SNI_PORT=$SNI_PORT
DIRECT_MARK=$DIRECT_MARK
BLOCK_IPV6=$c_v6
REDSOCKS_BIN=$REDSOCKS_BIN
REDSOCKS_SRC=$REDSOCKS_SRC
# --- Gemini 检测节奏 ---
MIN_INTERVAL=$c_min
MAX_INTERVAL=$c_max
# 需要切换但 WARP 代理未就绪/规则挂载失败时的快速重试间隔(秒)与最大次数
RETRY_INTERVAL=$c_retry
MAX_QUICK_RETRIES=$c_qr
# 开机后等待 WARP 代理就绪的最长秒数
BOOT_WAIT_PROXY=$c_bw
# --- Gemini 地区判定 ---
# 页面中 Google 识别的出口国家(ISO3)落在此名单即判定受限(逗号分隔)。
# 网页版不支持: CHN RUS BLR IRN PRK CUB SYR; AI Studio/API 另不支持 HKG MAC MMR (你同时使用两者, 故合并)。
GEMINI_UNSUPPORTED_COUNTRIES=$c_unsup
# --- Endpoint 轮换 ---
MAX_ENDPOINT_TRIES=$c_tries
ENDPOINT_RETRY_SLEEP=$c_sleep
# Endpoint 自动轮换成功后的动作: restart(仅重启 WARP 相关服务, 不重启系统) | none
ENDPOINT_SWITCH_ACTION=$c_act
# 两次自动重启服务的最小间隔(秒) / 每 24 小时最多次数 (防止反复轮换导致循环重启)
RESTART_MIN_INTERVAL=$c_rmin
RESTART_MAX_PER_DAY=$c_rmax
EOF

    cat > "$CONF_DIR/redsocks.conf" << EOF
base {
    log_debug = off;
    log_info = off;
    log = "stderr";
    daemon = off;
    redirector = iptables;
}
redsocks {
    local_ip = 127.0.0.1;
    local_port = $REDIR_PORT;
    ip = 127.0.0.1;
    port = $PROXY_PORT;
    type = socks5;
}
EOF
    chmod 644 "$CONF_DIR"/*.conf

    [ -f "$CONF_DIR/endpoints.list" ] || cat > "$CONF_DIR/endpoints.list" << 'EOF'
# Cloudflare WARP 候选 Endpoint 列表（每行一个 IP:Port 或 default）
162.159.192.1:2408
162.159.193.10:2408
162.159.195.1:500
188.114.96.1:2408
188.114.97.10:1701
188.114.98.1:4500
188.114.99.10:2408
default
EOF

    [ -f "$CONF_DIR/extra.list" ] || cat > "$CONF_DIR/extra.list" << 'EOF'
# 其它需要走 WARP 的站点: 每行一个 域名 或 IPv4/CIDR。域名会在启动时解析并每 5 分钟刷新。
# 不需要的整行删掉或在行首加 # ；修改后执行 `warp restart` 生效。

# --- PornHub 系 ---
pornhub.com
www.pornhub.com
31.192.112.0/22
31.192.116.0/22
66.254.110.0/24
66.254.114.0/24
185.83.208.0/22

# --- Meta 系 (Facebook / Instagram / WhatsApp / Threads) ---
facebook.com
www.facebook.com
instagram.com
www.instagram.com
whatsapp.com
threads.com
31.13.24.0/21
31.13.64.0/18
45.64.40.0/22
66.220.144.0/20
69.63.176.0/20
69.171.224.0/19
74.119.76.0/22
103.4.96.0/22
129.134.0.0/16
157.240.0.0/16
163.70.128.0/17
163.77.128.0/17
163.114.128.0/17
173.252.64.0/18
179.60.192.0/22
185.89.216.0/22
204.15.20.0/22

# --- 其它 ---
reddit.com
www.reddit.com
old.reddit.com
xdaforums.com
xda-developers.com
hostloc.com
www.hostloc.com
gamer.com.tw
www.gamer.com.tw
virustotal.com
www.virustotal.com
54.172.97.0/22
23.255.155.0/24
# 52.5.0.0/16
# 37.19.0.0/16
EOF
}

preflight() {
    [ -n "$(ip -4 route show default 2>/dev/null)" ] || die "本机没有 IPv4 默认路由，纯 IPv6 VPS 不适用本脚本"
    ensure_tools
}

ensure_tools() {
    local need=()
    command -v curl     >/dev/null 2>&1 || need+=(curl)
    command -v iptables >/dev/null 2>&1 || need+=(iptables)
    command -v python3  >/dev/null 2>&1 || need+=(python3)
    command -v gpg      >/dev/null 2>&1 || { [ "$PKG" = apt ] && need+=(gnupg); }
    if [ ${#need[@]} -gt 0 ]; then
        info "安装依赖: ${need[*]}"
        [ "$PKG" = apt ] && apt-get update -y >/dev/null 2>&1
        pkg_install "${need[@]}" >/dev/null 2>&1 || die "依赖安装失败: ${need[*]}"
    fi
    iptables -w -t nat -L -n >/dev/null 2>&1 || die "iptables nat 表不可用，无法使用透明代理"
    iptables -w -t nat -N WARP_MARK_TEST 2>/dev/null || true
    if ! iptables -w -t nat -A WARP_MARK_TEST -m mark --mark "$DIRECT_MARK" -j RETURN >/dev/null 2>&1; then
        iptables -w -t nat -X WARP_MARK_TEST 2>/dev/null || true
        die "内核缺少 xt_mark (-m mark) 模块，无法保证安全旁路与精确 SNI 分流"
    fi
    iptables -w -t nat -F WARP_MARK_TEST 2>/dev/null || true
    iptables -w -t nat -X WARP_MARK_TEST 2>/dev/null || true
}

pick_codename() {
    local c="${CODENAME:-$(lsb_release -cs 2>/dev/null)}" fallback try
    if [ "$OS" = ubuntu ] || [[ " $OS_LIKE " == *" ubuntu "* ]]; then
        if [ "${OS_VER%%.*}" -ge 24 ] 2>/dev/null; then fallback=noble; else fallback=jammy; fi
    else
        fallback=bookworm
    fi
    for try in "$c" "$fallback"; do
        [ -n "$try" ] || continue
        if curl -fs -m 15 -o /dev/null "https://pkg.cloudflareclient.com/dists/$try/InRelease"; then
            [ "$try" != "$c" ] && warn "Cloudflare 仓库暂无 '$c'，回退使用 '$try'"
            echo "$try"; return 0
        fi
    done
    return 1
}

install_warp_pkg() {
    info "\n[1/4] 安装 Cloudflare WARP 官方客户端..."
    if command -v warp-cli >/dev/null 2>&1; then ok "WARP 客户端已存在，跳过安装"; return 0; fi

    if [ "$PKG" = apt ]; then
        local cn
        apt-get update -y >/dev/null 2>&1
        pkg_install ca-certificates lsb-release gnupg >/dev/null 2>&1
        cn=$(pick_codename) || die "Cloudflare 仓库不支持当前系统，也无可用回退版本"
        curl -fsSL https://pkg.cloudflareclient.com/pubkey.gpg | gpg --yes --dearmor --output /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg \
            || die "下载 Cloudflare GPG 密钥失败"
        echo "deb [arch=$ARCH signed-by=/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg] https://pkg.cloudflareclient.com/ $cn main" \
            > /etc/apt/sources.list.d/cloudflare-client.list
        apt-get update -y 2>&1 | tail -n 3
        pkg_install cloudflare-warp || die "cloudflare-warp 安装失败"
    else
        curl -fsSL https://pkg.cloudflareclient.com/cloudflare-warp-ascii.repo -o /etc/yum.repos.d/cloudflare-warp.repo \
            || die "下载 Cloudflare yum 仓库文件失败"
        rpm --import https://pkg.cloudflareclient.com/pubkey.gpg >/dev/null 2>&1
        pkg_install cloudflare-warp || die "cloudflare-warp 安装失败"
    fi
    command -v warp-cli >/dev/null 2>&1 || die "WARP 安装失败"
    ok "WARP 客户端已安装"
}

configure_warp() {
    info "\n[2/4] 配置 WARP(代理模式，确认后才连接)..."
    "$ENGINE" setup-warp || die "WARP 配置失败。可用 '$ENGINE rescue' 清理。"
    ok "WARP 已连接 (SOCKS5 127.0.0.1:$PROXY_PORT)，SSH/默认路由不受影响"
}

build_redsocks() {
    info "从源码编译 redsocks ..."
    local tmp; tmp=$(mktemp -d)
    if [ "$PKG" = apt ]; then pkg_install git build-essential libevent-dev >/dev/null 2>&1
    else pkg_install git gcc make libevent-devel >/dev/null 2>&1; fi
    git clone --depth 1 https://github.com/darkk/redsocks "$tmp/redsocks" >/dev/null 2>&1 \
        && make -C "$tmp/redsocks" >/dev/null 2>&1 \
        && install -m 755 "$tmp/redsocks/redsocks" /usr/local/sbin/redsocks
    local rc=$?
    rm -rf "$tmp"
    return $rc
}

install_redsocks() {
    info "\n[3/4] 安装透明代理组件 redsocks..."
    REDSOCKS_SRC=$(conf_keep REDSOCKS_SRC existing)   # 升级时保留原安装来源
    if ! command -v redsocks >/dev/null 2>&1; then
        REDSOCKS_SRC=pkg
        [ "$PKG" != apt ] && [ "$OS" != fedora ] && pkg_install epel-release >/dev/null 2>&1
        if ! pkg_install redsocks >/dev/null 2>&1 || ! command -v redsocks >/dev/null 2>&1; then
            REDSOCKS_SRC=source
            build_redsocks || die "redsocks 安装失败"
        fi
    fi
    REDSOCKS_BIN=$(command -v redsocks)
    systemctl disable --now redsocks >/dev/null 2>&1
    ok "redsocks: $REDSOCKS_BIN"
}

pick_ports() {
    local p
    for p in 12345 12346 12347 12348 12349; do
        if ! ss -ltn "sport = :$p" 2>/dev/null | grep -q LISTEN; then REDIR_PORT=$p; break; fi
    done
    for p in 12350 12351 12352 12353 12354; do
        if ! ss -ltn "sport = :$p" 2>/dev/null | grep -q LISTEN; then SNI_PORT=$p; return 0; fi
    done
    die "12345-12354 端口被占用"
}

write_units() {
    cat > /etc/systemd/system/warp-redsocks.service << EOF
[Unit]
Description=redsocks transparent proxy (WARP extra.list)
After=network-online.target warp-svc.service
Wants=warp-svc.service

[Service]
Type=simple
User=nobody
ExecStart=$REDSOCKS_BIN -c $CONF_DIR/redsocks.conf
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

    cat > /etc/systemd/system/warp-sni.service << EOF
[Unit]
Description=WARP Google transparent forwarder (SNI/Host aware)
After=network-online.target warp-svc.service
BindsTo=warp-svc.service

[Service]
Type=simple
ExecStart=/usr/bin/env python3 $LIB_DIR/sni_proxy.py
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

    cat > /etc/systemd/system/warp-google.service << EOF
[Unit]
Description=WARP global proxy & extra.list routing rules
After=network-online.target warp-svc.service warp-redsocks.service
Wants=network-online.target warp-svc.service warp-redsocks.service

[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=180
ExecStart=$ENGINE boot
ExecStop=$ENGINE rules-off

[Install]
WantedBy=multi-user.target
EOF

    cat > /etc/systemd/system/warp-google-watchdog.service << EOF
[Unit]
Description=WARP extra.list watchdog

[Service]
Type=oneshot
ExecStart=$ENGINE check
EOF

    cat > /etc/systemd/system/warp-google-watchdog.timer << EOF
[Unit]
Description=WARP extra.list watchdog timer

[Timer]
OnBootSec=2min
OnUnitActiveSec=60s
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF

    cat > /etc/systemd/system/warp-gemini.service << EOF
[Unit]
Description=WARP Google Direct-First Dynamic Router & Random Scheduler (30-60m)
After=network-online.target warp-svc.service warp-google.service
Wants=network-online.target warp-google.service
StartLimitIntervalSec=0

[Service]
Type=simple
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/bin/env python3 $LIB_DIR/gemini_mgr.py daemon
Restart=always
RestartSec=10
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable warp-svc warp-redsocks warp-google warp-google-watchdog.timer warp-gemini >/dev/null 2>&1
    systemctl disable warp-sni >/dev/null 2>&1 || true
}

setup_proxy_rules() {
    info "\n[4/4] 配置非 Google 分流规则与 Gemini 默认直连动态调度..."
    write_config
    write_units
    systemctl restart warp-redsocks
    sleep 1
    systemctl is-active --quiet warp-redsocks || { journalctl -u warp-redsocks -n 15 --no-pager; die "redsocks 启动失败"; }
    systemctl restart warp-google
    if ! iptables -w -t nat -C OUTPUT -p tcp -j WARP_GOOGLE 2>/dev/null; then
        warn "首次启动未自动挂载 WARP_GOOGLE，尝试显式应用并输出日志..."
        "$ENGINE" rules-on || { journalctl -u warp-google -n 20 --no-pager; die "extra.list 规则挂载失败"; }
    fi
    systemctl start warp-google-watchdog.timer
    systemctl restart warp-gemini

    if [ -e "$SHORTCUT" ] && ! grep -q 'WARP-GOOGLE-ENGINE' "$SHORTCUT" 2>/dev/null && [ ! -L "$SHORTCUT" ]; then
        warn "$SHORTCUT 已被其它程序占用，请使用 warp-google"
    else
        ln -sf "$ENGINE" "$SHORTCUT"
    fi
}

do_install() {
    detect_env
    preflight
    info "\n备份现有脚本与配置..."
    backup_existing
    info "清理旧版全局 Google 劫持链..."
    write_engine
    "$ENGINE" cleanup-legacy
    pick_ports
    install_warp_pkg
    configure_warp
    install_redsocks
    setup_proxy_rules

    sleep 3
    echo
    "$ENGINE" test
    echo
    ok "安装/更新完成！extra.list 走 WARP 已校验，Google 系默认 DIRECT 直连(检测到 Gemini 受限会自动整体切到 WARP)。"
    "$ENGINE" google-ranges > /dev/null 2>&1 || true     # 预取 Google 官方 IP 段缓存(失败则使用内置兜底)
    "$ENGINE" autostart status
    echo
    echo -e "日志: ${CYAN}warp gemini-logs${NC} | 状态: ${CYAN}warp status${NC} | 诊断: ${CYAN}warp gemini-debug${NC} | 手动切换: ${CYAN}warp google-on / google-off${NC}"
    echo -e "Endpoint 自动切换后动作: ${CYAN}$(conf_keep ENDPOINT_SWITCH_ACTION restart)${NC} (重启 WARP 相关服务; 修改: $CONF_DIR/warp-google.conf 中 ENDPOINT_SWITCH_ACTION=restart|none ，改后执行 warp restart)"
    echo -e "回滚: ${CYAN}warp rollback${NC}"
}

do_uninstall() {
    [ "$(id -u)" -eq 0 ] || die "请使用 root 运行！"
    [ -x "$ENGINE" ] || write_engine
    [ -f "$CONF_DIR/warp-google.conf" ] || { mkdir -p "$CONF_DIR"; echo "REDSOCKS_SRC=existing" > "$CONF_DIR/warp-google.conf"; }
    "$ENGINE" uninstall
}

do_rescue() {
    [ "$(id -u)" -eq 0 ] || die "请使用 root 运行！"
    [ -x "$ENGINE" ] || write_engine
    "$ENGINE" rescue
}

do_status() {
    [ -x "$ENGINE" ] || die "尚未安装"
    "$ENGINE" status; echo; "$ENGINE" ip; echo; "$ENGINE" test
}

menu_gemini() {
    [ -x "$ENGINE" ] || { err "尚未安装"; return; }
    local c
    while true; do
        echo -e "${YELLOW}Google 当前模式: $("$ENGINE" google-mode)${NC}"
        echo -e "  ${GREEN}1.${NC} 切换为 WARP 模式 (Google 系全部走 WARP, 手动锁定)"
        echo -e "  ${GREEN}2.${NC} 切换为 直连模式 (Google 系全部直连, 手动锁定)"
        echo -e "  ${GREEN}3.${NC} 取消手动锁定, 恢复自动检测切换"
        echo -e "  ${GREEN}0.${NC} 返回\n"
        read -r -p "请选择 [0-3]: " c < /dev/tty || return
        echo
        case $c in
            1) "$ENGINE" google-on ;;
            2) "$ENGINE" google-off ;;
            3) "$ENGINE" google-auto ;;
            0) return ;;
            *) err "无效选项" ;;
        esac
        echo
    done
}

menu_endpoint() {
    [ -x "$ENGINE" ] || { err "尚未安装"; return; }
    local c i idx ep isc st ip cc mark cur tested line label
    local -a lines eps
    while true; do
        mapfile -t lines < <("$ENGINE" endpoints 2>/dev/null)
        cur="${lines[0]#CURRENT|}"
        tested=""
        eps=()
        echo -e "${YELLOW}当前 Endpoint: ${cur:-?}${NC}  (候选清单: $CONF_DIR/endpoints.list)"
        for ((i = 1; i < ${#lines[@]}; i++)); do
            line="${lines[$i]}"
            if [[ "$line" == TESTED\|* ]]; then tested="${line#TESTED|}"; continue; fi
            IFS='|' read -r idx ep isc st ip cc <<< "$line"
            eps+=("$ep")
            mark=""; [ "$isc" = 1 ] && mark="  ${GREEN}← 当前${NC}"
            case "$st" in
                ok)      label="  ${GREEN}✓ 可用${NC} (出口 ${ip:-?} / ${cc:-?})" ;;
                unknown) label="  ${YELLOW}? 已连通, Gemini 无法确认${NC} (出口 ${ip:-?} / ${cc:-?})" ;;
                blocked) label="  ${RED}✗ Gemini 受限${NC} (出口 ${ip:-?} / ${cc:-?})" ;;
                fail)    label="  ${RED}✗ 连不上${NC}" ;;
                *)       label="" ;;
            esac
            if [ "$ep" = default ]; then
                echo -e "  ${GREEN}${idx}.${NC} default (Cloudflare 默认 Endpoint)${mark}${label}"
            else
                echo -e "  ${GREEN}${idx}.${NC} ${ep}${mark}${label}"
            fi
        done
        echo -e "  ${GREEN}t.${NC} 逐个自动测试全部候选并标出可用的 (较慢, 期间 WARP 会短暂中断)"
        [ -n "$tested" ] && echo -e "     上次测试时间: ${tested}"
        echo -e "  ${GREEN}0.${NC} 返回\n"
        read -r -p "请选择要切换到的 Endpoint [0-${#eps[@]} / t]: " c < /dev/tty || return
        echo
        if [ "$c" = 0 ]; then return; fi
        if [ "$c" = t ] || [ "$c" = T ]; then
            "$ENGINE" endpoint-test
        elif [[ "$c" =~ ^[0-9]+$ ]] && [ "$c" -ge 1 ] && [ "$c" -le "${#eps[@]}" ]; then
            "$ENGINE" endpoint-set "${eps[$((c - 1))]}"
        else
            err "无效选项"
        fi
        echo
    done
}

run_engine() {
    [ -x "$ENGINE" ] || { err "尚未安装"; return; }
    "$ENGINE" "$@" || warn "命令执行失败 (退出码 $?)"
}

show_menu() {
    local choice
    while true; do
        echo -e "${YELLOW}请选择操作:${NC}\n"
        echo -e "  ${GREEN}1.${NC} 安装 / 增量升级 WARP (v2.8 稳定版)"
        echo -e "  ${GREEN}2.${NC} 卸载 WARP"
        echo -e "  ${GREEN}3.${NC} 查看状态 / 测试"
        echo -e "  ${GREEN}4.${NC} 重启服务"
        echo -e "  ${GREEN}5.${NC} 立即执行一轮 Gemini 检测"
        echo -e "  ${GREEN}6.${NC} 紧急恢复 (移除规则并断开 WARP)"
        echo -e "  ${GREEN}7.${NC} 回滚至上一次备份"
        echo -e "  ${GREEN}8.${NC} 开机自启动: 开启并查看状态"
        echo -e "  ${GREEN}9.${NC} Gemini 诊断 (直连 vs WARP 判定依据)"
        echo -e "  ${GREEN}10.${NC} Google 全系手动切换: 走 WARP / 直连 / 恢复自动"
        echo -e "  ${GREEN}11.${NC} 手动选择 WARP Endpoint (每个候选一个选项)"
        echo -e "  ${GREEN}0.${NC} 退出\n"
        read -r -p "请输入选项 [0-11]: " choice < /dev/tty || exit 0
        echo
        case $choice in
            1) do_install ;;
            2) do_uninstall ;;
            3) do_status ;;
            4) run_engine restart ;;
            5) run_engine gemini-check ;;
            6) do_rescue ;;
            7) run_engine rollback ;;
            8) run_engine autostart on ;;
            9) run_engine gemini-debug ;;
            10) menu_gemini ;;
            11) menu_endpoint ;;
            0) echo -e "${GREEN}再见！${NC}"; exit 0 ;;
            *) err "无效选项" ;;
        esac
        echo
    done
}

main() {
    [ "$(id -u)" -eq 0 ] || die "请使用 root 运行！"
    case "${1:-}" in
        install)   show_banner; do_install ;;
        uninstall) do_uninstall ;;
        status)    do_status ;;
        rescue)    do_rescue ;;
        "")        show_banner; show_menu ;;
        *)         echo "用法: $0 [install|uninstall|status|rescue]"; exit 1 ;;
    esac
}

main "$@"
