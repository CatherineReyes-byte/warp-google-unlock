#!/usr/bin/env bash
# =============================================================================
#  WARP 一鍵腳本 v2.9.1 —— Cloudflare 官方用戶端 + Google 系動態全走 WARP
#
#  v2.9.1 修復:
#    - warp add / del 卡住: 不再逐一重新解析整份清單; 解析改為並行且有超時, 每個網域獨立快取
#
#  v2.9 變更:
#    - 新增 extra.list 手動管理: warp add / list / del, 主選單第 12 項; 寫入後立即套用, 不重啟服務
#
#  v2.8 變更:
#    - 修復 Python 3.6 在非 UTF-8 語系下檢測程式崩潰
#    - 介面、訊息、日誌與註解改為正體中文 (ip-api 地理資訊改以英文顯示)
#    - Google 系固定走 IPv4: 分發器按原始 IPv4 目標連線(不再交給 WARP 解析域名), 檢測同樣走 IPv4;
#      直連與 WARP 模式下都拒絕 Google IPv6 80/443 使其回落 IPv4 (BLOCK_IPV6=0 可關閉)
#    - Endpoint 輪換按最近結果排序: 可用優先, 受限/連不上排最後; 輪換結果同步到選單標記
#
#  v2.7 變更(穩定性修復, 分流與判定策略不變):
#    - 相容 Python 3.6 (EL8 預設版本)
#    - 修復 warp-sni 在 Python 3.12+ 下有活動連線時無法停止
#    - 看門狗發現 WARP 模式下 warp-sni 未執行時將其啟動, 啟動失敗則移除規則放行
#    - 手動切換/測試 Endpoint 期間看門狗讓路; endpoint-test 中斷後也恢復原 Endpoint
#    - 引擎腳本原子替換; rollback 同時恢復 Python 模組; 升級時先停檢測常駐程式
#    - 升級安裝保留 redsocks 安裝來源, 解除安裝可正確移除
#    - Google 規則無變化時不再每分鐘重寫(命中計數不再被清零)
#
#  v2.6 變更:
#    - 重做 Gemini 地區限制識別(此前"永遠判可用"): 不再依賴單一的 aistudio 跳轉, 改為多訊號:
#        1) gemini.google.com 首頁標記 45631641,null,true(可用) / false(受限)
#        2) 首頁內 Google 識別的出口國家碼 ,2,1,200,"XXX" 命中不支援名單(GEMINI_UNSUPPORTED_COUNTRIES)
#           (取不到時依次用 jules/opal/flow.google.com 取國家碼)
#        3) aistudio.google.com 被跳轉到 /docs/available-regions
#        4) 直連無決定性證據時, 與 WARP 出口同一頁面差分對照(WARP 可用而直連無正向標記 => 直連受限)
#      回切 DIRECT 需要"正向證據"(標記為 true), 不再把"沒發現問題"當作可用。
#    - warp gemini-debug 印出全部判定依據並儲存原始頁面; 日誌每輪輸出各訊號取值
#    - 新增 warp endpoint-test: 逐個自動測試全部候選 Endpoint 並在選單第 11 項標出可用/受限/連不上
#
#  v2.5 變更(沿用):
#    - 取消"僅 Gemini 三域名"分流: WARP 模式下 Google 系(Google 官方公佈的 IP 段, 80/443 TCP)全部走 WARP。
#      IP 段來源: https://www.gstatic.com/ipranges/goog.json (快取 7 天), 下載失敗時使用內建主要網段備援;
#      QUIC(UDP 443) 拒絕以回落 TCP, Google IPv6(80/443) 拒絕以回落 IPv4。
#
#  v2.4 變更(沿用):
#    - WARP 代理未就緒時 2 分鐘快速重試(不再空等 30~60 分鐘)
#    - 修復 IP 快取被 tee 截斷的競態
#    - 開機自動啟動(warp autostart on|off|status)
#    - Endpoint 自動輪換成功後重啟 WARP 相關服務(不重啟系統; ENDPOINT_SWITCH_ACTION=restart|none, 含防迴圈保護)
#    - warp google-on / google-off / google-auto (別名 gemini-*) / endpoints / endpoint-set / restart-warp / gemini-debug
#    - 選單: Google 直連/WARP 手動切換(10)、手動選擇 Endpoint(11, 每個候選一個選項)
#
#  設計原則:
#    1. 非 Google 系 (extra.list): 完整保留原版解析機制 + WARP_GOOGLE(redsocks) +
#       WARP_GOOGLE_X6(IPv6回落)，全域 WARP 服務始終保持執行。
#    2. Google 系動態分流:
#       - 預設 DIRECT；多訊號判定 Gemini 受限(或與 WARP 出口差分對照直連不可用)時, 整個 Google 系切到 WARP
#       - 30~60 分鐘獨立隨機檢測；連續兩輪獨立直連確認恢復後回歸 DIRECT
#       - WARP 出口仍受限自動輪換 Endpoint（游標輪詢 + 備份回滾 + 全敗暫留 WARP）, 成功後重啟 WARP 相關服務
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
    echo "║   WARP 一鍵腳本 v2.9.1 - Google 直連優先 & 動態全走 WARP ║"
    echo "║   extra.list 穩定保留 · 防競態鎖 · 游標輪換 · 隨機檢測 ║"
    echo "╚══════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

detect_env() {
    [ "$(id -u)" -eq 0 ] || die "請使用 root 執行！"
    [ -f /etc/os-release ] || die "無法檢測系統"
    # shellcheck disable=SC1091
    . /etc/os-release
    OS=${ID:-unknown}; OS_LIKE=${ID_LIKE:-}; OS_VER=${VERSION_ID:-}; CODENAME=${VERSION_CODENAME:-}

    case " $OS $OS_LIKE " in
        *" ubuntu "*|*" debian "*) PKG=apt ;;
        *" rhel "*|*" centos "*|*" fedora "*|*" rocky "*|*" almalinux "*|*" ol "*)
            if command -v dnf >/dev/null 2>&1; then PKG=dnf; else PKG=yum; fi ;;
        *) die "不支援的系統: $OS (支援 Debian/Ubuntu/RHEL 系)" ;;
    esac

    case "$(uname -m)" in
        x86_64|amd64)  ARCH=amd64 ;;
        aarch64|arm64) ARCH=arm64 ;;
        *) die "不支援的 CPU 架構: $(uname -m) (WARP 官方僅提供 amd64/arm64)" ;;
    esac

    [ -d /run/systemd/system ] || die "未檢測到 systemd，無法安裝(容器/精簡環境不支援)"
    echo -e "${GREEN}系統: $OS $OS_VER ${CODENAME:+($CODENAME) }$ARCH${NC}"

    case "$(systemd-detect-virt 2>/dev/null)" in
        openvz|lxc|lxc-libvirt) warn "檢測到 $(systemd-detect-virt) 容器虛擬化，可能缺少 iptables nat/mark 模組，若失敗請換 KVM 機型" ;;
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

    # 僅保留最近 5 份帶時間戳的備份目錄（不刪除 manual-*）
    ls -1dt "$BACKUP_BASE"/20* 2>/dev/null | tail -n +6 | xargs -r rm -rf --
    ok "已自動備份原有腳本與設定至: $bdir"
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
MAX_STAT_HOSTS = 200  # 限制統計條目, 避免長期執行記憶體與統計檔案無限增長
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
    """固定按原始目標 IPv4 連線(ATYP=1): 交給 WARP 解析域名時可能走 IPv6 出口。"""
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
        dst.close()  # 一端異常時關閉對端, 讓反向 pipe 也能結束, 避免連線殘留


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
        # 不等待 wait_closed(): Python 3.12.1+ 會等到所有連線結束, 導致 systemctl stop 卡住
        server.close()
        flush_stats(force=True)


def run():
    # 不用 asyncio.run(), 以相容 Python 3.6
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
import codecs
import datetime
import fcntl
import gzip
import http.client
import json
import locale
import logging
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
from logging.handlers import TimedRotatingFileHandler

# Python 3.6 在非 UTF-8 語系下輸出/寫入中文會拋 UnicodeEncodeError, 改用 C.UTF-8 重新執行自身
if (__name__ == "__main__" and codecs.lookup(locale.getpreferredencoding(False)).name != "utf-8"
        and not os.environ.get("_WARP_UTF8")):
    os.environ.update(LC_ALL="C.UTF-8", _WARP_UTF8="1")
    os.execv(sys.executable, [sys.executable] + sys.argv)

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

# Gemini 地區限制判定(多訊號, v2.6):
#   1) gemini.google.com 首頁: 標記 45631641,null,true=可用 / 45631641,null,false=受限
#   2) 首頁內 Google 識別的出口國家碼 ,2,1,200,"XXX" (取不到時依次嘗試 jules/opal/flow.google.com) 命中不支援名單=受限
#   3) aistudio.google.com 被跳轉到 /docs/available-regions = 受限
#   4) 以上都無決定性證據(UNKNOWN)時, 與 WARP 出口的同一頁面做差分對照(WARP 有正向標記而直連沒有 => 直連受限)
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
    # 直連與經 WARP 都先在本機解析 IPv4, 與實際分流流量走同一條路徑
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
    """讀取回應內容(最多 MAX_BODY)。中途斷開時保留已收到的部分,而不是整體丟棄。"""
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
    """gzip 解壓。內容被截斷(只收到前半部分)時,仍儘量解出已有內容,避免頁面標記丟失。"""
    try:
        return gzip.decompress(raw)
    except Exception:
        pass
    try:
        return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw)
    except Exception:
        return raw


def is_region_block_url(url: str) -> bool:
    """是否為 https://aistudio.google.com/docs/available-regions (Gemini 地區受限的唯一判據)。"""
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
                # 已拿到決定性的跳轉目標, 不必再請求下一跳(避免後續網路問題掩蓋結果)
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
    """記錄"本機確實觀測到過正向標記": 之後才允許把'頁面正常但沒有正向標記'當作受限。"""
    if st is not None and ev["gemini"].get("flag_true") and not st.get("flag_marker_ok"):
        st["flag_marker_ok"] = True
        LOG.info("已觀測到 Gemini 網頁版正向標記(45631641,null,true)，標記檢測已校準")


def judge_gemini(st, ev: dict):
    """回傳 (verdict, detail): GEO_BLOCKED(受限) / AVAILABLE(可用) / UNKNOWN(無決定性證據)"""
    g, a = ev["gemini"], ev["aistudio"]
    country = g.get("country", "")
    reasons = []
    if a.get("region_block"):
        reasons.append("aistudio 被跳轉到 available-regions")
    if g.get("flag_false"):
        reasons.append("網頁版標記=false")
    if country and country in CFG["GEMINI_UNSUPPORTED_COUNTRIES"]:
        reasons.append(f"Google 識別的出口國家={country}(在不支援名單)")
    if g.get("shell") and not g.get("flag_true") and not g.get("flag_false") and (st or {}).get("flag_marker_ok"):
        reasons.append("網頁版正常載入但無正向標記(標記已校準)")
    if reasons:
        return "GEO_BLOCKED", "; ".join(reasons)
    if g.get("flag_true"):
        return "AVAILABLE", "網頁版標記=true" + (f", 出口國家={country}" if country else "")
    return "UNKNOWN", "無決定性證據"


def fmt_probe(p: dict):
    ev = p.get("evidence")
    if not ev:
        return ""
    g, a = ev.get("gemini", {}), ev.get("aistudio", {})
    flag = "true" if g.get("flag_true") else ("false" if g.get("flag_false") else "無")
    gerr = "" if g.get("ok", True) else f" 錯誤={g.get('error', '')}"
    aerr = "" if a.get("ok", True) else f" 錯誤={a.get('error', '')}"
    return (f"gemini[http={g.get('status', 0)} 標記={flag} 國家={g.get('country') or '?'} "
            f"頁面殼={'是' if g.get('shell') else '否'} 不支援文字={'是' if g.get('phrase') else '否'}{gerr}] "
            f"aistudio[http={a.get('status', 0)} 跳轉受限頁={'是' if a.get('region_block') else '否'}{aerr}]")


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
    """把輪換中的實測結果寫回測試記錄, 下次排序和選單標記都用最新值。寫失敗不影響輪換。"""
    try:
        results, tested_at = load_endpoint_tests()
        results[ep] = {"status": status, "detail": detail, "ip": ip, "country": country, "at": now_iso()}
        with open(ENDPOINT_TEST_FILE + ".tmp", "w", encoding="utf-8") as f:
            json.dump({"tested_at": tested_at, "results": results}, f, ensure_ascii=False, indent=2)
        os.replace(ENDPOINT_TEST_FILE + ".tmp", ENDPOINT_TEST_FILE)
    except Exception as exc:
        LOG.warning("記錄 Endpoint 結果失敗: %s", exc)


def rotate_endpoint(st: dict):
    old_ep = read_current_endpoint()
    old_ip = get_egress_ip(socks_port=CFG["PROXY_PORT"])
    with open(ENDPOINT_BAK + ".tmp", "w", encoding="utf-8") as f:
        json.dump({"endpoint": old_ep, "warp_ip": old_ip, "saved_at": now_iso()}, f, indent=2)
    os.replace(ENDPOINT_BAK + ".tmp", ENDPOINT_BAK)

    all_cands = load_candidate_endpoints()
    if not all_cands:
        LOG.warning("無可用候選 Endpoint，跳過輪換")
        return False

    cursor = int(st.get("endpoint_cursor", 0)) % len(all_cands)
    ordered = all_cands[cursor:] + all_cands[:cursor]
    tests = load_endpoint_tests()[0]
    # 穩定排序: 同一檔內仍按游標順序輪換; 受限/連不上的排最後(不刪除, 仍可能恢復)
    cands = sorted((c for c in ordered if c != old_ep),
                   key=lambda c: ENDPOINT_RANK.get(tests.get(c, {}).get("status", ""), 1))
    max_tries = min(CFG["MAX_ENDPOINT_TRIES"], len(cands))
    if max_tries == 0:
        LOG.warning("無其他候選 Endpoint，跳過輪換")
        return False

    LOG.info("開始 Endpoint 輪換: 目前=%s, 目前WARP_IP=%s, 最大嘗試=%d", old_ep, old_ip or "未知", max_tries)
    for idx, cand in enumerate(cands[:max_tries], 1):
        st["endpoint_cursor"] = (all_cands.index(cand) + 1) % len(all_cands)
        LOG.info("Endpoint 嘗試 [%d/%d]: %s -> %s", idx, max_tries, old_ep, cand)
        if not set_warp_endpoint(cand):
            LOG.warning("設定 Endpoint 失敗: %s", cand)
            record_endpoint_result(cand, "fail", "設定失敗")
            continue
        if not reconnect_warp():
            LOG.warning("Endpoint %s 重連 WARP 失敗", cand)
            record_endpoint_result(cand, "fail", "重連失敗")
            time.sleep(CFG["ENDPOINT_RETRY_SLEEP"])
            continue
        new_ip = get_egress_ip(socks_port=CFG["PROXY_PORT"])
        ip_changed = bool(new_ip and new_ip != old_ip)
        probe = probe_path("WARP_CANDIDATE", socks_port=CFG["PROXY_PORT"], st=st)
        st["last_warp_ip"] = new_ip
        st["last_warp_result"] = probe
        LOG.info(
            "Endpoint=%s | 舊IP=%s -> 新IP=%s (變化=%s) | Gemini判定=%s(%s)",
            cand, old_ip or "?", new_ip or "?", ip_changed, probe["verdict"], probe["core_detail"],
        )
        # 新 Endpoint 必須 WARP 代理真正連通, 且 Gemini 判定不再是受限(AVAILABLE 或 UNKNOWN)才算成功
        if not check_warp_trace():
            LOG.warning("Endpoint %s 下 WARP SOCKS5 代理未真正連通，不視為成功", cand)
            record_endpoint_result(cand, "fail", "WARP 代理未連通")
            time.sleep(CFG["ENDPOINT_RETRY_SLEEP"])
            continue
        record_endpoint_result(
            cand, {"AVAILABLE": "ok", "UNKNOWN": "unknown", "GEO_BLOCKED": "blocked"}[probe["verdict"]],
            probe["core_detail"], new_ip, probe["evidence"]["gemini"].get("country", ""))
        if probe["verdict"] != "GEO_BLOCKED":
            st["current_endpoint"] = cand
            st["verified_endpoint"] = cand
            st["endpoint_switched"] = {"from": old_ep, "to": cand, "at": now_iso()}
            LOG.info("Endpoint %s 驗證通過: %s | %s", cand, probe["core_detail"], fmt_probe(probe))
            return True
        time.sleep(CFG["ENDPOINT_RETRY_SLEEP"])

    LOG.error("已嘗試 %d 個候選 Endpoint 均未解除限制，回滾至原 Endpoint 並暫留 WARP 狀態: %s", max_tries, old_ep)
    set_warp_endpoint(old_ep)
    if reconnect_warp():
        st["current_endpoint"] = old_ep
        st["last_warp_ip"] = get_egress_ip(socks_port=CFG["PROXY_PORT"])
        LOG.info("已回滾至原 Endpoint=%s (IP=%s)，WARP 服務保持連線", old_ep, st["last_warp_ip"] or "?")
    else:
        set_warp_endpoint("default")
        reconnect_warp()
        st["current_endpoint"] = read_current_endpoint()
        LOG.warning("原 Endpoint 回滾重連失敗，已回退 default 以確保 WARP 不斷連")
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
        return False, f"warp-sni 啟動失敗: {err1}"
    if not wait_sni_ready(5.0):
        run_cmd(["systemctl", "stop", "warp-sni"])
        return False, f"warp-sni 監聽埠 {CFG['SNI_PORT']} 未就緒"
    rc2, out2, err2 = run_cmd([ENGINE, "gemini-rules-on"], timeout=90)
    if rc2 != 0:
        run_cmd(["systemctl", "stop", "warp-sni"])
        return False, f"WARP_GEMINI 規則掛載失敗: {out2} {err2}"
    return True, ""


def disable_gemini_warp():
    run_cmd([ENGINE, "gemini-rules-off"])
    run_cmd(["systemctl", "stop", "warp-sni"])
    return True


def verify_unmarked_connectivity():
    """不帶標記的請求(與普通應用相同路徑): WARP 模式下應經 WARP, 直連模式下為本機出口。"""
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
    """防迴圈: 距上次自動重啟不足 RESTART_MIN_INTERVAL, 或 24 小時內已達 RESTART_MAX_PER_DAY 次, 則不再重啟。"""
    now = time.time()
    hist = load_restart_history()
    if hist and now - max(hist) < CFG["RESTART_MIN_INTERVAL"]:
        return False, f"距上次自動重啟僅 {int(now - max(hist))} 秒(<{CFG['RESTART_MIN_INTERVAL']})"
    recent = [t for t in hist if now - t < 86400]
    if len(recent) >= CFG["RESTART_MAX_PER_DAY"]:
        return False, f"24 小時內已自動重啟 {len(recent)} 次(上限 {CFG['RESTART_MAX_PER_DAY']})"
    return True, ""


def post_endpoint_switch_action(st: dict):
    """Endpoint 輪換成功(新 Endpoint 已驗證)後執行的動作: restart(重啟 WARP 相關服務) | none"""
    action = CFG["ENDPOINT_SWITCH_ACTION"]
    sw = st.get("endpoint_switched") or {}
    st["mode"] = "WARP"
    st["last_valid_mode"] = "WARP"
    try:
        save_state(st, backup_first=False)
    except Exception as exc:
        LOG.warning("儲存狀態失敗(繼續執行後續動作): %s", exc)

    if action == "none":
        LOG.info("Endpoint 已切換 %s -> %s，ENDPOINT_SWITCH_ACTION=none，不重啟服務", sw.get("from"), sw.get("to"))
        return
    ok, why = restart_allowed()
    if not ok:
        LOG.warning("Endpoint 已切換 %s -> %s，但觸發防迴圈保護，本次不重啟 WARP 服務: %s", sw.get("from"), sw.get("to"), why)
        return
    hist = load_restart_history()
    hist.append(int(time.time()))
    save_restart_history(hist)
    run_cmd(["systemctl", "reset-failed", "warp-google-post-switch.service", "warp-google-post-switch.timer"])
    # 用獨立的 systemd 臨時單元執行: 重啟過程會停止本常駐程式自身, 不能由本行程直接執行
    rc, _, err = run_cmd(["systemd-run", "--on-active=15s", "--unit=warp-google-post-switch", ENGINE, "restart-warp"])
    if rc == 0:
        LOG.warning("Endpoint 已切換 %s -> %s，15 秒後自動重啟 WARP 相關服務 (warp-svc/redsocks/sni/檢測常駐程式)", sw.get("from"), sw.get("to"))
    else:
        save_restart_history(hist[:-1])
        LOG.error("計劃重啟 WARP 服務失敗: %s", err)


def cmd_restart_status():
    hist = load_restart_history()
    ok, why = restart_allowed()
    print(f"ENDPOINT_SWITCH_ACTION = {CFG['ENDPOINT_SWITCH_ACTION']}  (restart=重啟 WARP 相關服務, none=不處理)")
    print(f"最小間隔={CFG['RESTART_MIN_INTERVAL']}s  每日上限={CFG['RESTART_MAX_PER_DAY']}")
    print("歷史自動重啟: " + (", ".join(now_iso(t) for t in hist[-5:]) if hist else "無"))
    print("目前是否允許自動重啟: " + ("是" if ok else f"否 ({why})"))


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
                    LOG.info("重啟/啟動恢復狀態: WARP (Google 全系走 WARP)")
                else:
                    disable_gemini_warp()
                    st["mode"] = "ERROR"
                    st["last_error"] = err
                    LOG.error("恢復 WARP 規則失敗，已故障放行: %s", err)
            else:
                disable_gemini_warp()
                LOG.warning("啟動時 WARP 代理尚未就緒，暫保持直連放行等待首輪檢測")
        else:
            disable_gemini_warp()
            st["mode"] = "DIRECT"
            LOG.info("啟動預設/恢復狀態: DIRECT (Google 全系直連，全域 WARP 與 extra.list 規則不受影響)")
        save_state(st, backup_first=False)


def compute_wait(st: dict, quick: bool):
    """quick=True 表示本輪因 WARP 代理未就緒/規則掛載失敗而未完成, 縮短間隔重試(最多 MAX_QUICK_RETRIES 次)。"""
    if quick and int(st.get("quick_retries", 0)) < CFG["MAX_QUICK_RETRIES"]:
        st["quick_retries"] = int(st.get("quick_retries", 0)) + 1
        return max(30, CFG["RETRY_INTERVAL"]), True
    if not quick:
        st["quick_retries"] = 0
    return CFG["MIN_INTERVAL"] + secrets.randbelow(CFG["MAX_INTERVAL"] - CFG["MIN_INTERVAL"] + 1), False


def switch_to_warp(st: dict, why: str):
    """DIRECT -> WARP。回傳 quick(是否需要快速重試)。"""
    st["mode"] = "SWITCHING"
    save_state(st, backup_first=True)
    LOG.warning("準備將 Google 全系切換為走 WARP (依據: %s)...", why)
    if not check_warp_trace():
        st["mode"] = "ERROR"
        st["last_error"] = "WARP SOCKS5 代理不可用，保留 DIRECT 防斷網"
        LOG.error(st["last_error"])
        return True
    ok, err = enable_gemini_warp()
    if not ok:
        disable_gemini_warp()
        st["mode"] = "ERROR"
        st["last_error"] = err
        LOG.error("啟用 WARP 分流失敗並已回滾: %s", err)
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
        "已切換至 WARP | WARP_IP=%s | WARP出口判定=%s(%s) | %s | 端到端=%s | Google抽檢(經WARP)=%s",
        w_probe["egress_ip"] or "?", w_probe["verdict"], w_probe["core_detail"], fmt_probe(w_probe),
        {k: v["category"] for k, v in e2e.items()}, non_warp,
    )
    if w_probe["verdict"] == "GEO_BLOCKED":
        LOG.warning("目前 WARP 出口同樣受 Gemini 地區限制，啟動 Endpoint 自動輪換...")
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
            LOG.warning("已有檢測任務正在執行，跳過本次並行觸發(60 秒後重試)")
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
                LOG.info("Google 全系已手動鎖定為 DIRECT，跳過自動檢測 (恢復自動: warp google-auto)")
                return ROUND_WAIT
            cur_mode = "WARP" if manual == "WARP" else st.get("last_valid_mode", "DIRECT")
            cur_ep = read_current_endpoint()
            st["current_endpoint"] = cur_ep
            quick = False

            LOG.info("======== 第 %d 輪 Gemini 健康檢測開始 | 目前模式=%s | Endpoint=%s ========", rid, cur_mode, cur_ep)

            if cur_mode == "DIRECT":
                disable_gemini_warp()
                d_probe = probe_path("DIRECT", mark=CFG["DIRECT_MARK"], st=st)
                st["last_direct_ip"] = d_probe["egress_ip"]
                st["last_direct_result"] = d_probe
                verdict = d_probe["verdict"]
                LOG.info("DIRECT 檢測結果: IP=%s | 判定=%s(%s) | %s", d_probe["egress_ip"] or "?", verdict,
                         d_probe["core_detail"], fmt_probe(d_probe))

                switch = verdict == "GEO_BLOCKED"
                why = d_probe["core_detail"]
                if not switch and verdict == "UNKNOWN":
                    # 差分對照: 直連沒有決定性證據時, 看 WARP 出口的同一頁面
                    if check_warp_trace():
                        wd = probe_path("WARP_DIFF", socks_port=CFG["PROXY_PORT"], st=st)
                        dg = d_probe["evidence"]["gemini"]
                        wg = wd["evidence"]["gemini"]
                        LOG.info("差分對照: 直連=%s | WARP出口=%s(%s) WARP_IP=%s | %s", verdict, wd["verdict"],
                                 wd["core_detail"], wd["egress_ip"] or "?", fmt_probe(wd))
                        if wd["verdict"] == "AVAILABLE":
                            switch, why = True, "差分對照: 直連無正向證據而 WARP 出口 Gemini 可用"
                        elif wd["verdict"] != "GEO_BLOCKED" and dg.get("phrase") and not wg.get("phrase"):
                            switch, why = True, "差分對照: 直連頁面出現\"不支援\"文字而 WARP 出口沒有"
                    else:
                        LOG.warning("直連無決定性證據，差分對照需要 WARP 代理但暫不可用，稍後快速重試")
                        quick = True

                if switch:
                    if switch_to_warp(st, why):
                        quick = True
                else:
                    st["mode"] = "DIRECT"
                    st["last_valid_mode"] = "DIRECT"
                    st["last_error"] = "" if verdict == "AVAILABLE" else f"direct_probe:{verdict}"
                    if verdict == "UNKNOWN":
                        LOG.warning("直連無法確認 Gemini 是否受限(無決定性證據)，保持 DIRECT。可用 warp gemini-debug 檢視詳情")

            else:
                if check_warp_trace():
                    ok, err = enable_gemini_warp()
                    if not ok:
                        disable_gemini_warp()
                        st["last_error"] = err
                        quick = True
                        LOG.error("WARP_GEMINI 規則異常，已臨時放行: %s", err)
                else:
                    disable_gemini_warp()
                    st["last_error"] = "WARP 代理暫不可用，Google 全系臨時放行直連"
                    quick = True
                    LOG.warning(st["last_error"])

                w_probe = probe_path("WARP", socks_port=CFG["PROXY_PORT"], st=st)
                st["last_warp_ip"] = w_probe["egress_ip"]
                st["last_warp_result"] = w_probe
                LOG.info("WARP 出口檢測: IP=%s | 判定=%s(%s) | %s", w_probe["egress_ip"] or "?", w_probe["verdict"],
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
                LOG.info("獨立直連旁路檢測(SO_MARK): IP=%s | 判定=%s(%s) | %s", d_probe["egress_ip"] or "?",
                         d_verdict, d_probe["core_detail"], fmt_probe(d_probe))

                if manual:
                    LOG.info("Google 全系已手動鎖定為 WARP，跳過直連恢復判定 (恢復自動: warp google-auto)")
                elif d_verdict == "AVAILABLE":
                    if st.get("last_direct_ok_round", 0) != rid:
                        st["direct_recover_streak"] = int(st.get("direct_recover_streak", 0)) + 1
                        st["last_direct_ok_round"] = rid
                    streak = st["direct_recover_streak"]
                    LOG.info("直連恢復檢測正常: 連續成功次數 = %d/2", streak)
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
                            "直連連續兩次獨立確認恢復(有正向證據)，已關閉 Google 全系 WARP 分流回歸 DIRECT (全域 WARP 與 extra.list 保持執行) | 驗證=%s | Google抽檢(直連)=%s",
                            {k: v["category"] for k, v in e2e.items()}, non_warp,
                        )
                else:
                    if st.get("direct_recover_streak", 0) != 0:
                        LOG.info("直連未出現正向證據(%s)，連續成功計數歸零，保持 WARP", d_verdict)
                    st["direct_recover_streak"] = 0

            wait_sec, was_quick = compute_wait(st, quick)
            end_ts = time.time()
            st["last_check_end"] = now_iso(end_ts)
            st["last_wait_seconds"] = wait_sec
            st["next_check_at"] = now_iso(end_ts + wait_sec)
            save_state(st, backup_first=False)
            LOG.info(
                "======== 第 %d 輪檢測結束 | 目前狀態=%s | 連續直連正常=%d | 下輪等待=%d 秒(約 %.1f 分鐘)%s | 預計下輪=%s ========",
                rid, st["mode"], st["direct_recover_streak"], wait_sec, wait_sec / 60.0,
                " [快速重試]" if was_quick else "", st["next_check_at"],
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
        LOG.info("等待 WARP SOCKS5 代理就緒(最多 %d 秒)...", CFG["BOOT_WAIT_PROXY"])
        if wait_warp_proxy(CFG["BOOT_WAIT_PROXY"]):
            LOG.info("WARP 代理已就緒")
        else:
            LOG.warning("等待超時，WARP 代理仍未就緒，仍將繼續(後續輪次會快速重試)")
    try:
        restore_boot_state()
    except Exception as exc:
        LOG.exception("啟動狀態恢復異常(繼續進入檢測迴圈): %s", exc)
    while not STOP_REQUESTED:
        wait_sec = 0
        try:
            wait_sec = int(run_check_round() or 0)
        except Exception as exc:
            LOG.exception("檢測輪次發生未捕獲異常: %s", exc)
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
    """手動操作用鎖(呼叫方負責 close)。順序與 run_check_round 一致(先 check 後 state), 避免死鎖。
    持有 check 鎖可讓看門狗讓路, 不會在斷開/重連 WARP 時互相干擾。"""
    os.makedirs(STATE_DIR, exist_ok=True)
    files = [open(CHECK_LOCK_FILE, "w"), open(STATE_LOCK_FILE, "w")]
    for i in range(36):
        try:
            for f in files:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)  # 本行程重複加鎖無副作用
            return _Locks(files)
        except BlockingIOError:
            if i == 0:
                print("檢測任務正在執行，等待其結束(最多 180 秒)...")
            time.sleep(5)
    _Locks(files).close()
    print("等待超時，請稍後重試")
    return None


def cmd_force(target: str):
    """target: WARP | DIRECT 手動鎖定; AUTO 恢復自動檢測。"""
    lf = acquire_state_lock()
    if lf is None:
        return 1
    try:
        st = load_state()
        if target == "AUTO":
            st["manual"] = ""
            save_state(st, backup_first=True)
            print("已恢復 Gemini 自動檢測切換(下一輪檢測起生效; 立即檢測: warp gemini-check)。")
            return 0
        if target == "WARP":
            if not check_warp_trace():
                print("WARP 代理不可用，無法切換")
                return 1
            ok, err = enable_gemini_warp()
            if not ok:
                disable_gemini_warp()
                print(f"啟用失敗: {err}")
                return 1
            st.update(mode="WARP", last_valid_mode="WARP", direct_recover_streak=0, last_error="", manual="WARP")
            print("Google 全系已手動鎖定為 WARP 模式(全部走 WARP)。自動檢測不會再把它切回直連。")
        else:
            disable_gemini_warp()
            st.update(mode="DIRECT", last_valid_mode="DIRECT", direct_recover_streak=0, last_error="", manual="DIRECT")
            print("Google 全系已手動鎖定為 直連(DIRECT)。自動檢測不會再把它切到 WARP。")
        save_state(st, backup_first=True)
        return 0
    finally:
        lf.close()


def cmd_mode_label():
    st = load_state()
    base = "WARP 模式(Google 全系走 WARP)" if st.get("last_valid_mode") == "WARP" else "直連模式(DIRECT)"
    print(f"{base} [{'手動鎖定' if st.get('manual') else '自動檢測'}]")


# ================= 手動選擇 Endpoint =================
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
        print(f"'{ep}' 不在候選清單(endpoints.list)中。可選: {', '.join(cands)}")
        return 1
    lf = acquire_state_lock()
    if lf is None:
        return 1
    try:
        st = load_state()
        old = read_current_endpoint()
        old_ip = get_egress_ip(socks_port=CFG["PROXY_PORT"])
        print(f"切換 Endpoint: {old} -> {ep}  (會短暫斷開並重連 WARP, 約 10~30 秒)...")
        if not (set_warp_endpoint(ep) and reconnect_warp()):
            print("✗ 設定或重連失敗，回滾到原 Endpoint...")
            set_warp_endpoint(old)
            if not reconnect_warp():
                set_warp_endpoint("default")
                reconnect_warp()
            st["current_endpoint"] = read_current_endpoint()
            save_state(st, backup_first=False)
            print(f"已回滾，目前 Endpoint = {st['current_endpoint']}")
            return 1
        new_ip = get_egress_ip(socks_port=CFG["PROXY_PORT"])
        probe = probe_path("WARP_MANUAL", socks_port=CFG["PROXY_PORT"], st=st)
        st["current_endpoint"] = ep
        st["last_warp_ip"] = new_ip
        st["last_warp_result"] = probe
        if probe["verdict"] == "AVAILABLE":
            st["verified_endpoint"] = ep
        save_state(st, backup_first=False)
        LOG.info("手動切換 Endpoint: %s -> %s | WARP_IP %s -> %s | Gemini判定=%s(%s)", old, ep, old_ip or "?", new_ip or "?",
                 probe["verdict"], probe["core_detail"])
        print(f"✓ 已切換並連通: Endpoint={ep}  WARP 出口 IP={new_ip or '?'}")
        if probe["verdict"] == "GEO_BLOCKED":
            print(f"! 該 Endpoint 下 Gemini 仍受限: {probe['core_detail']}")
            print("  若 Google 處於 WARP 模式, 下一輪自動檢測會據此輪換到其他 Endpoint。")
        elif probe["verdict"] == "AVAILABLE":
            print(f"  Gemini 判定可用: {probe['core_detail']}")
        else:
            print("  Gemini 無法確認(無決定性證據), 可用 warp gemini-debug 檢視詳情。")
        return 0
    finally:
        lf.close()


def _test_one_endpoint(ep: str, st: dict):
    if not (set_warp_endpoint(ep) and reconnect_warp()):
        return {"status": "fail", "detail": "設定或重連失敗", "ip": "", "country": "", "at": now_iso()}
    if not check_warp_trace():
        return {"status": "fail", "detail": "WARP 代理未連通", "ip": "", "country": "", "at": now_iso()}
    ip = get_egress_ip(socks_port=CFG["PROXY_PORT"])
    p = probe_path("WARP_TEST", socks_port=CFG["PROXY_PORT"], st=st)
    status = {"AVAILABLE": "ok", "UNKNOWN": "unknown", "GEO_BLOCKED": "blocked"}[p["verdict"]]
    return {"status": status, "detail": p["core_detail"], "ip": ip,
            "country": p["evidence"]["gemini"].get("country", ""), "at": now_iso()}


STATUS_TEXT = {"ok": "✓ 可用", "unknown": "? 已連通,Gemini 無法確認", "blocked": "✗ Gemini 受限", "fail": "✗ 連不上"}


def cmd_test_endpoints():
    cands = load_candidate_endpoints()
    if not cands:
        print("候選清單為空")
        return 1
    lf = acquire_state_lock()
    if lf is None:
        return 1
    try:
        st = load_state()
        orig = read_current_endpoint()
        print(f"將逐個測試 {len(cands)} 個候選 Endpoint (目前: {orig})。")
        print("測試期間 WARP 會反覆斷開重連, Google 流量可能短暫中斷; 測完自動恢復原 Endpoint。\n")
        results = {}
        try:
            for i, ep in enumerate(cands, 1):
                print(f"[{i}/{len(cands)}] {ep} ...", flush=True)
                r = _test_one_endpoint(ep, st)
                results[ep] = r
                extra = f"  出口IP={r['ip'] or '?'} 國家={r['country'] or '?'}" if r["status"] != "fail" else ""
                print(f"      => {STATUS_TEXT[r['status']]}  ({r['detail']}){extra}", flush=True)
        finally:
            # 即使 Ctrl+C 或異常中斷, 也恢復原 Endpoint
            print(f"\n恢復原 Endpoint: {orig} ...")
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
        print(f"\n測試完成: 可用 {len(good)} 個" + (f" ({', '.join(good)})" if good else "") +
              (f"; 已連通但無法確認 {len(maybe)} 個" if maybe else ""))
        print("可在 warp 選單第 11 項中檢視標記並選擇切換。")
        LOG.info("Endpoint 逐個測試完成: %s", {ep: r["status"] for ep, r in results.items()})
        return 0
    finally:
        lf.close()


def _dbg_path(label: str, **kw):
    ip = get_egress_ip(**kw) or "?"
    print(f"\n[{label}] 出口 IP: {ip}")
    ev = probe_gemini(**kw)
    g, a = ev["gemini"], ev["aistudio"]
    print(f"  gemini.google.com: ok={g.get('ok')} http={g['status']} 最終URL={g['final_url'][:90]} 內容={g['size']} 位元組"
          + (f" 錯誤={g['error']}" if not g.get("ok") else ""))
    print(f"      正向標記(45631641,null,true)={g['flag_true']}  負向標記(...false)={g['flag_false']}  頁面殼={g['shell']}")
    print(f"      Google 識別出口國家={g.get('country') or '?'}" + (f" (取自 {g['country_src']})" if g.get("country_src") else "")
          + f"  命中不支援名單={g.get('country', '') in CFG['GEMINI_UNSUPPORTED_COUNTRIES']}")
    print(f"      頁面含\"不支援\"文字={g['phrase']}  登入跳轉={g['login']}  同意頁={g['consent']}")
    print(f"  aistudio.google.com: ok={a.get('ok')} http={a['status']} 最終URL={a['final_url'][:90]}  跳轉到 available-regions={a['region_block']}"
          + (f" 錯誤={a['error']}" if not a.get("ok") else ""))
    verdict, detail = judge_gemini(load_state(), ev)
    print(f"  => 判定: {verdict}  ({detail})")
    # 儲存原始頁面, 便於人工核對(用 grep 搜尋標記/文字)
    try:
        res = http_fetch(GEMINI_URL, timeout=15, need_body=True, **kw)
        os.makedirs(DEBUG_DIR, exist_ok=True)
        fn = os.path.join(DEBUG_DIR, f"debug-gemini-{label.split()[0].lower()}.html")
        with open(fn, "w", encoding="utf-8") as f:
            f.write(res["body"])
        print(f"  原始頁面已儲存: {fn}  (可用 grep -o '45631641,null,[a-z]*' 或 grep -io 'supported in your' 核對)")
    except Exception as exc:
        print(f"  儲存原始頁面失敗: {exc}")
    return verdict


def cmd_debug():
    print("== Gemini 地區限制診斷 (多訊號: 網頁版標記 / Google 識別的出口國家 / aistudio 跳轉 / 直連-WARP 差分) ==")
    st = load_state()
    print(f"目前狀態: mode={st.get('mode')} last_valid_mode={st.get('last_valid_mode')} manual={st.get('manual') or '無'} "
          f"endpoint={st.get('current_endpoint')} 標記已校準={st.get('flag_marker_ok')}")
    print(f"不支援國家名單: {','.join(CFG['GEMINI_UNSUPPORTED_COUNTRIES'])}")
    dv = _dbg_path("DIRECT (SO_MARK 旁路)", mark=CFG["DIRECT_MARK"])
    print(f"\nWARP SOCKS5 127.0.0.1:{CFG['PROXY_PORT']} 代理可用: {check_warp_trace()}")
    wv = _dbg_path("WARP (SOCKS5)", socks_port=CFG["PROXY_PORT"])
    print(f"\n彙整: 直連={dv}  WARP={wv}")
    if dv == "UNKNOWN" and wv == "AVAILABLE":
        print("=> 直連無證據而 WARP 可用: 常駐程式下一輪會按\"差分對照\"切到 WARP; 也可立即手動切換: warp google-on")
    elif dv == "GEO_BLOCKED":
        print("=> 直連受限: 常駐程式下一輪會自動切到 WARP; 也可立即手動切換: warp google-on")
    elif dv == "AVAILABLE":
        print("=> 直連可用。")
    else:
        print("=> 直連無法判定且 WARP 也無正向證據: 請把本輸出連同 debug-gemini-*.html 裡的關鍵字發給我進一步分析。")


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
    # 先寫臨時檔案再 mv: 引擎可能正在被看門狗等執行, 原地覆蓋會讓 bash 讀到錯位內容
    cat > "$ENGINE.new" << 'ENGINE_EOF'
#!/usr/bin/env bash
# WARP-GOOGLE-ENGINE v2.9.1
# extra.list 非 Google 分流走 WARP_GOOGLE + redsocks(12345) + WARP_GOOGLE_X6(IPv6回落)
# Google 系(WARP 模式下全部走 WARP)由 gemini_mgr.py + sni_proxy.py 動態管理; Google IPv6 始終回落 IPv4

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

CHAIN=WARP_GOOGLE         # nat/OUTPUT : extra.list TCP 重新導向至 redsocks
CHAIN_F=WARP_GOOGLE_F     # filter/OUTPUT : extra.list 拒絕 UDP 443
CHAIN_X6=WARP_GOOGLE_X6   # ip6tables filter/OUTPUT : 僅對 extra.list 域名阻斷 IPv6，強制回落 IPv4
CHAIN_6=WARP_GOOGLE6      # v2.0 遺留 Google IPv6 封鎖鏈(v2.4 清理)
CHAIN_G=WARP_GEMINI       # nat/OUTPUT : Google IP 段 80/443 重新導向至分發器(WARP 模式; 鏈名沿用舊版以便升級清理)
CHAIN_GF=WARP_GEMINI_F    # filter/OUTPUT : Google IP 段拒絕 UDP 443(QUIC 回落 TCP)
CHAIN_G6=WARP_GEMINI6     # ip6tables filter/OUTPUT : Google IPv6 段 80/443 拒絕(回落 IPv4, 直連與 WARP 模式均掛載)

STATE_DIR=/run/warp-google
GEMINI_HOSTS="gemini.google.com aistudio.google.com generativelanguage.googleapis.com"   # 額外解析, 與 Google IP 段取並集
# Google 官方 IP 段離線備援(下載 goog.json 失敗且無快取時使用)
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
    wait_daemon 40 || { say "${RED}✗ warp-svc 未能啟動 (檢視: journalctl -u warp-svc -n 50)${NC}"; return 1; }
    wcli disconnect >/dev/null 2>&1
    ensure_registered || { say "${RED}✗ WARP 裝置註冊失敗${NC}"; return 1; }
    ensure_proxy_mode || { say "${RED}✗ 無法切換到代理模式，已中止且不會連線 WARP${NC}"; return 1; }
    say "${GREEN}✓ 已確認代理模式 (SOCKS5 127.0.0.1:${PROXY_PORT})，開始連線...${NC}"
    connect_wait || { say "${RED}✗ WARP 連線超時${NC}"; return 1; }
    guard_no_fulltunnel || { say "${RED}✗ 檢測到全域通道網卡，已緊急斷開${NC}"; return 1; }
    wait_proxy 15 || { say "${RED}✗ WARP 已連線但代理不通${NC}"; return 1; }
    return 0
}

# 解析單一網域; getent / dig 都有硬性超時, DNS 無回應時不會一直等
resolve_v4() {
    timeout 4 getent ahostsv4 "$1" 2>/dev/null | awk '{print $1}'
    command -v dig >/dev/null 2>&1 && timeout 4 dig +short +time=2 +tries=1 A "$1" 2>/dev/null
}

# 並行解析(每批 16 個), 結果累積到各網域自己的快取檔
resolve_into_cache() {
    local dir="$STATE_DIR/extra-ips.d" d n=0
    mkdir -p "$dir"
    for d in "$@"; do
        ( tmp="$dir/.d_$d.$BASHPID"   # 必須先存成變數: 管線內的 $BASHPID 是另一個值
          { cat "$dir/d_$d" 2>/dev/null; resolve_v4 "$d"; } \
              | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$' | sort -u > "$tmp"
          mv -f "$tmp" "$dir/d_$d" ) </dev/null >/dev/null 2>&1 &
        n=$((n + 1)); [ $((n % 16)) -eq 0 ] && wait
    done
    wait
}

# 輸出清單目前的全部 IPv4 目標。參數 cached: 只解析還沒有快取的網域 (warp add / del 用)
collect_targets() {
    local f="$CONF_DIR/extra.list" mode=${1:-} dir="$STATE_DIR/extra-ips.d" line d file
    local ips=() names=() todo=()
    [ -f "$f" ] || return 0
    mkdir -p "$dir"
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%%#*}"; line="${line//[[:space:]]/}"
        [ -z "$line" ] && continue
        if [[ "$line" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$ ]]; then
            ips+=("$line")
        elif [[ "$line" =~ ^[A-Za-z0-9._-]+$ ]] && [ "${#line}" -le 250 ]; then
            names+=("$line")
        fi
    done < "$f"

    # 已從清單移除的網域, 連同它的快取一起丟掉
    for file in "$dir"/d_*; do
        [ -e "$file" ] || continue
        [[ " ${names[*]} " == *" ${file##*/d_} "* ]] || rm -f "$file"
    done
    for d in "${names[@]}"; do
        [ "$mode" = cached ] && [ -f "$dir/d_$d" ] && continue
        todo+=("$d")
    done
    resolve_into_cache "${todo[@]}"

    { [ ${#ips[@]} -gt 0 ] && printf '%s\n' "${ips[@]}"
      for d in "${names[@]}"; do cat "$dir/d_$d" 2>/dev/null; done
    } | sort -u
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
    # Google 對同一域名按查詢輪換返回不同 IP; 解析次數太少會漏掉部分 IP(漏掉的 IP 不會被重新導向 => 直連 => 仍被地區限制)。
    # v2.4: 多輪解析 + 可選 dig 補充 + 快取累積(先寫臨時檔案再 mv, 避免舊版 tee 截斷快取)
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

# 輸出 Google 官方公佈的 IP 段(IPv4+IPv6, 每行一個)。優先 goog.json(快取 7 天), 失敗用內建備援。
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
    for d in $WARP_DOMAINS; do timeout 3 getent ahostsv4 "$d" 2>/dev/null | awk '{print $1}' & done; wait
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
    targets=$(collect_targets "${1:-}")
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
        say "${RED}寫入 WARP_GOOGLE nat 規則失敗${NC}"; return 1
    fi
    restore iptables-restore "$ff" || say "${YELLOW}! extra.list QUIC 攔截規則寫入失敗${NC}"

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
    mkdir -p "$STATE_DIR"
    [ "${1:-}" = cached ] || date +%s > "$STATE_DIR/refresh"   # 不因手動操作延後定期刷新
    return 0
}

rules_off_extra() {
    drop_chain iptables  nat    "$CHAIN"    -p tcp
    drop_chain iptables  nat    "$CHAIN"
    drop_chain iptables  filter "$CHAIN_F"  -p udp --dport 443
    drop_chain ip6tables filter "$CHAIN_X6"
    drop_chain ip6tables filter "$CHAIN_6"
    rm -rf "$STATE_DIR/refresh" "$STATE_DIR/extra-ips.d" "$STATE_DIR/extra-ips.cache" "$STATE_DIR/extra-ips.sig"
    return 0
}

gemini_rules_on() {
    command -v iptables-restore >/dev/null 2>&1 || return 1
    local f4 ff targets eps n t
    targets=$(collect_google_v4)
    if [ -z "$targets" ]; then
        say "${RED}無法取得 Google IPv4 地址段${NC}"; return 1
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

    # 看門狗每分鐘呼叫一次: 內容沒變且規則完好就不重寫
    local sig ok=1 sigf="$STATE_DIR/gemini-rules.sig"
    sig=$(cat "$f4" "$ff" | sha256sum)
    if [ "$sig" = "$(cat "$sigf" 2>/dev/null)" ] && gemini_rules_intact "$f4"; then
        rm -f "$f4" "$ff"
        google_v6_on
        return 0
    fi

    if ! restore iptables-restore "$f4"; then
        rm -f "$f4" "$ff"
        say "${RED}寫入 WARP_GEMINI nat 規則失敗(需要 xt_mark 與 nat 模組)${NC}"; return 1
    fi
    restore iptables-restore "$ff" || { ok=0; say "${YELLOW}! WARP_GEMINI QUIC 攔截規則寫入失敗${NC}"; }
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

# Google 固定走 IPv4: 直連與 WARP 模式都生效, 不隨模式切換移除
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
            say "${YELLOW}! Google IPv6 封鎖規則寫入失敗${NC}"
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
    google_v6_on      # 不依賴 WARP 是否可用
    systemctl start warp-svc >/dev/null 2>&1
    if wait_daemon 60; then
        if ensure_proxy_mode; then
            is_connected || wcli connect >/dev/null 2>&1
        else
            log "無法確認代理模式，拒絕連線 WARP(保護 SSH)"
        fi
    fi
    systemctl start warp-redsocks >/dev/null 2>&1
    systemctl start warp-google-watchdog.timer >/dev/null 2>&1
    if wait_proxy 30 && redsocks_ok; then
        rules_on && say "${GREEN}✓ 全域 WARP 與 extra.list 規則已啟用${NC}" || say "${YELLOW}! extra.list 規則未啟用，看門狗將重試${NC}"
    else
        say "${YELLOW}! WARP 暫不可用，extra.list 規則暫未掛載${NC}"
    fi
    return 0
}

cmd_check() {
    mkdir -p "$STATE_DIR"
    # 若 Gemini 管理器正在執行檢測/切換/Endpoint 輪換，跳過本輪看門狗以免與 wcli disconnect/connect 發生競態
    exec 8>"$STATE_DIR/gemini-check.lock"
    if ! flock -n 8; then
        return 0
    fi

    google_v6_on >/dev/null 2>&1
    local n last now
    if proxy_ok && redsocks_ok; then
        rm -f "$STATE_DIR/fail"
        if ! rules_present; then
            rules_on && log "WARP 恢復，extra.list 分流規則已重新啟用"
        else
            last=$(cat "$STATE_DIR/refresh" 2>/dev/null || echo 0); now=$(date +%s)
            [ $((now - last)) -ge 300 ] && rules_on
        fi
        exec 9>"$STATE_DIR/gemini-state.lock"
        if flock -n 9; then
            if gemini_rules_present; then
                # warp-svc 異常退出會因 BindsTo 連帶停掉 warp-sni, 此時規則仍在會導致 Google 全部連不上
                if systemctl is-active --quiet warp-sni \
                    || { systemctl start warp-sni >/dev/null 2>&1; sleep 1; systemctl is-active --quiet warp-sni; }; then
                    gemini_rules_on >/dev/null 2>&1 || true
                else
                    gemini_rules_off
                    log "warp-sni 無法啟動，已臨時移除 Google WARP 規則故障放行"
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
            rules_present && { rules_off_extra; log "WARP/redsocks 不可用，已移除 extra.list 規則故障放行"; }
            exec 9>"$STATE_DIR/gemini-state.lock"
            if flock -n 9; then
                gemini_rules_present && { gemini_rules_off; systemctl stop warp-sni >/dev/null 2>&1; log "WARP 不可用，已臨時移除 Gemini WARP 規則故障放行"; }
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
    say "${GREEN}✓ 已停止並移除全部規則${NC}"
}
cmd_restart() { cmd_stop; sleep 2; cmd_start; }

# 重啟 WARP 相關服務(含 warp-svc 本體): Endpoint 自動切換成功後由檢測常駐程式透過 systemd-run 呼叫
cmd_restart_warp() {
    log "重啟 WARP 相關服務 (warp-svc / redsocks / sni / 檢測常駐程式)..."
    cmd_stop
    systemctl restart warp-svc >/dev/null 2>&1
    sleep 3
    cmd_start
    log "WARP 相關服務已重啟"
}

geo() {
    local j; j=$(curl -s -m 5 "http://ip-api.com/json/$1?lang=en" 2>/dev/null)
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
    say "${YELLOW}直連 IP:${NC}"
    d=$(get_ip) && say "  $d  ($(geo "$d"))" || say "  ${RED}取得失敗${NC}"
    say "${YELLOW}WARP IP:${NC}"
    w=$(get_ip --socks5-hostname "127.0.0.1:${PROXY_PORT}") && say "  $w  ($(geo "$w"))" || say "  ${RED}取得失敗 (WARP 未執行?)${NC}"
}

first_extra_domain() {
    [ -f "$CONF_DIR/extra.list" ] || return 0
    sed -e 's/#.*//' -e 's/[[:space:]]//g' "$CONF_DIR/extra.list" | grep -E '^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$' | head -n1
}

cmd_test() {
    local code hits_extra hits_gemini test_extra
    say "${CYAN}── 連通性及 Google 分流測試 ──${NC}"
    code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' https://www.google.com/generate_204)
    [ "$code" = 204 ] && say "${GREEN}✓ www.google.com (generate_204): $code (WARP 模式下經 WARP 出口, 直連模式下為本機出口)${NC}" || say "${RED}✗ www.google.com: ${code:-無回應}${NC}"
    code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' https://accounts.google.com/)
    say "  accounts.google.com 狀態碼: ${code:-無回應} (WARP 模式下經 WARP 出口, 直連模式下為本機出口)"
    code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' https://gemini.google.com/)
    say "  gemini.google.com 狀態碼: ${code:-無回應}"
    code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' https://aistudio.google.com/)
    say "  aistudio.google.com 狀態碼: ${code:-無回應}"
    code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' https://generativelanguage.googleapis.com/v1beta/models)
    say "  generativelanguage.googleapis.com 狀態碼: ${code:-無回應}"
    proxy_ok && say "${GREEN}✓ 全域 WARP 代理: warp=on${NC}" || say "${RED}✗ 全域 WARP 代理不可用${NC}"
    redsocks_ok && say "${GREEN}✓ redsocks 服務: 執行中 (127.0.0.1:${REDIR_PORT})${NC}" || say "${RED}✗ redsocks 未執行${NC}"
    if rules_present; then
        test_extra=$(first_extra_domain)
        [ -n "$test_extra" ] && curl -s -m 8 -o /dev/null "https://$test_extra/" >/dev/null 2>&1 || true
        hits_extra=$(iptables -w -t nat -L "$CHAIN" -nv 2>/dev/null | awk '/REDIRECT/ && $1+0>0 {c++} END{print c+0}')
        say "  extra.list nat 規則(WARP_GOOGLE): ${GREEN}已掛載${NC} (共 $(iptables -w -t nat -S "$CHAIN" 2>/dev/null | grep -c REDIRECT) 條, 已命中規則數: $hits_extra)"
    else
        say "${RED}  extra.list nat 規則(WARP_GOOGLE): 未啟用${NC}"
    fi
    if gemini_rules_present; then
        hits_gemini=$(iptables -w -t nat -L "$CHAIN_G" -nv 2>/dev/null | awk '/REDIRECT/ && $1+0>0 {c++} END{print c+0}')
        say "  Google 全系 nat 規則(WARP_GEMINI): 已啟用(WARP 模式), 已命中規則數: $hits_gemini"
        [ -f "$STATE_DIR/sni-stats.json" ] && say "  SNI 分發統計: $(cat "$STATE_DIR/sni-stats.json")"
    else
        say "  Google 全系 nat 規則(WARP_GEMINI): 未啟用 (目前 Google 走 DIRECT 直連)"
    fi
}

cmd_status() {
    say "${CYAN}══════════ WARP & Gemini 狀態 ══════════${NC}"
    say "${YELLOW}【WARP 用戶端】${NC}"
    command -v warp-cli >/dev/null 2>&1 || { say "${RED}未安裝${NC}"; return 1; }
    wcli status 2>&1 | head -3
    wcli settings 2>/dev/null | grep -iE 'mode|endpoint' | head -3
    say "${YELLOW}【服務】${NC}"
    local s
    for s in warp-svc warp-redsocks warp-google warp-google-watchdog.timer warp-sni warp-gemini; do
        printf '  %-28s %s\n' "$s" "$(systemctl is-active "$s" 2>/dev/null)"
    done
    say "${YELLOW}【WARP 代理】${NC}"
    proxy_ok && say "  ${GREEN}正常 (warp=on)${NC}" || say "  ${RED}不可用${NC}"
    say "${YELLOW}【非 Google 分流規則 (extra.list -> WARP_GOOGLE)】${NC}"
    if rules_present; then
        say "  ${GREEN}已啟用${NC}: $(iptables -w -t nat -S "$CHAIN" 2>/dev/null | grep -c REDIRECT) 條 IPv4 重新導向規則 (IPv6回落鏈: $(ip6tables -w -C OUTPUT -j "$CHAIN_X6" 2>/dev/null && echo '已啟用' || echo '未啟用/無AAAA'))"
    else
        say "  ${RED}未啟用${NC}"
    fi
    say "${YELLOW}【Google 系動態分流 (WARP_GEMINI -> 全部走 WARP)】${NC}"
    if gemini_rules_present; then
        say "  ${GREEN}WARP 模式已啟用${NC}: $(iptables -w -t nat -S "$CHAIN_G" 2>/dev/null | grep -c REDIRECT) 條重新導向規則"
    else
        say "  ${CYAN}DIRECT 直連模式${NC} (未掛載 Google 重新導向規則)"
    fi
    say "  Google 固定 IPv4 (封鎖 Google IPv6 80/443): $(ip6tables -w -C OUTPUT -j "$CHAIN_G6" 2>/dev/null && echo '已啟用' || echo '未啟用')"
    say "${YELLOW}【Endpoint 切換後動作 / 防迴圈保護】${NC}"
    python3 "$LIB_DIR/gemini_mgr.py" restart-status 2>/dev/null | sed 's/^/  /'
    say "${YELLOW}【Google 動態分流狀態機詳情】${NC}"
    python3 "$LIB_DIR/gemini_mgr.py" status 2>/dev/null || say "  尚無狀態記錄"
}

AUTOSTART_UNITS="warp-svc.service warp-redsocks.service warp-google.service warp-google-watchdog.timer warp-gemini.service"

cmd_autostart() {
    local act="${1:-status}" u
    case "$act" in
        on)
            systemctl daemon-reload >/dev/null 2>&1
            for u in $AUTOSTART_UNITS; do
                systemctl enable "$u" >/dev/null 2>&1 || say "${YELLOW}! 無法設定開機自動啟動: $u${NC}"
            done
            systemctl disable warp-sni.service >/dev/null 2>&1 || true   # warp-sni 僅在 WARP 分流模式下按需啟動
            ;;
        off)
            for u in $AUTOSTART_UNITS; do systemctl disable "$u" >/dev/null 2>&1; done
            ;;
        status) ;;
        *) say "用法: warp autostart [on|off|status]"; return 1 ;;
    esac
    say "${YELLOW}【開機自動啟動狀態】${NC}"
    for u in $AUTOSTART_UNITS; do
        printf '  %-32s 開機自動啟動=%-10s 目前=%s\n' "$u" "$(systemctl is-enabled "$u" 2>/dev/null || echo unknown)" "$(systemctl is-active "$u" 2>/dev/null)"
    done
    printf '  %-32s %-18s 目前=%s\n' "warp-sni.service" "(按需啟動,不隨開機)" "$(systemctl is-active warp-sni.service 2>/dev/null)"
    return 0
}

cmd_update() {
    say "${YELLOW}! v2.6 中 Google 系由動態狀態機統一管理(WARP 模式下全部走 WARP)，google.list/google6.list 不再用於路由。${NC}"
    return 0
}

cleanup_legacy() {
    # 升級時先停檢測常駐程式, 避免它在安裝過程中改規則或重連 WARP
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
    say "${GREEN}✓ 已恢復: 規則已全部移除，WARP 已斷開${NC}"
}

cmd_rollback() {
    local bdir
    bdir=$(readlink -f "$BACKUP_BASE/latest" 2>/dev/null)
    [ -d "$bdir" ] || { say "${RED}未找到可用備份: $BACKUP_BASE/latest${NC}"; return 1; }
    say "${YELLOW}正在從備份恢復: $bdir${NC}"
    cmd_stop >/dev/null 2>&1
    [ -d "$bdir/conf" ] && cp -a "$bdir/conf/." "$CONF_DIR/"
    [ -d "$bdir/lib" ] && mkdir -p "$LIB_DIR" && cp -a "$bdir/lib/." "$LIB_DIR/"
    # 本腳本就是 $ENGINE, 必須用 mv 原子替換, 不能原地覆蓋
    [ -f "$bdir/warp-google.bin" ] && cp -a "$bdir/warp-google.bin" "$ENGINE.new" \
        && chmod 755 "$ENGINE.new" && mv -f "$ENGINE.new" "$ENGINE"
    if ls "$bdir/systemd/"warp-* >/dev/null 2>&1; then
        rm -f /etc/systemd/system/warp-sni.service /etc/systemd/system/warp-gemini.service
        cp -a "$bdir/systemd/"warp-* /etc/systemd/system/
        systemctl daemon-reload
    fi
    say "${GREEN}✓ 設定與服務檔案已回滾至 $bdir，請執行 warp start 重新啟動${NC}"
}

cmd_uninstall() {
    say "${YELLOW}正在解除安裝...${NC}"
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
    say "${GREEN}✓ WARP 已完全解除安裝 (備份保留於 $BACKUP_BASE)${NC}"
    rm -f /usr/local/bin/warp-google
    exit 0
}

# ---------------- extra.list 手動管理 (warp add / list / del) ----------------
extra_is_ipv4() {   # a.b.c.d 或 a.b.c.d/m
    local o='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
    [[ "$1" =~ ^($o\.){3}$o(/(3[0-2]|[12]?[0-9]))?$ ]]
}

# 把使用者輸入(網域/網址/IPv4/CIDR)整理成清單條目; 成功輸出條目, 失敗輸出原因並回傳 1
extra_normalize() {
    local LC_ALL=C s label='[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?'
    s=$(printf '%s' "$1" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
    [ -n "$s" ] || { echo "空白輸入"; return 1; }
    if ! extra_is_ipv4 "$s"; then
        [[ "$s" =~ ^[0-9.]+/[0-9]+$ ]] && { echo "CIDR 格式錯誤"; return 1; }
        s=${s#*://}; s=${s%%[/?#]*}; s=${s##*@}             # 去掉協定、路徑、帳號
        [[ "$s" =~ ^([^:]*):[0-9]+$ ]] && s=${BASH_REMATCH[1]}   # 去掉埠號
        s=${s%.}
    fi
    if extra_is_ipv4 "$s"; then
        [ "${s%/*}" != 0.0.0.0 ] || { echo "不可使用 0.0.0.0"; return 1; }
        case $s in */[0-7]) echo "網段範圍過大 (遮罩須為 /8 至 /32)"; return 1 ;; esac
        echo "$s"; return 0
    fi
    case $s in
        *'*'*) echo "不支援萬用字元, 請逐一輸入子網域"; return 1 ;;
        *:*)   echo "不支援 IPv6"; return 1 ;;
    esac
    [[ "$s" =~ ^[0-9.]+$ ]] && { echo "IPv4 格式錯誤"; return 1; }
    [[ "$s" =~ ^($label\.)+([a-z]{2,63}|xn--[a-z0-9-]{2,59})$ ]] && [ "${#s}" -le 253 ] \
        || { echo "不是有效的網域 (中文網域請改用 xn-- 格式)"; return 1; }
    echo "$s"
}

extra_entries() {   # 有效條目(去掉註解與空白), 順序同檔案
    [ -f "$CONF_DIR/extra.list" ] || return 0
    sed -e 's/#.*//' -e 's/[[:space:]]//g' -e '/^$/d' "$CONF_DIR/extra.list"
}
extra_has() { extra_entries | tr '[:upper:]' '[:lower:]' | grep -Fxq -- "$1"; }
extra_apply() {
    # watchdog.timer 未執行代表使用者做過 stop / rescue, 此時不可自行掛載規則
    if ! systemctl is-active --quiet warp-google-watchdog.timer; then
        say "${YELLOW}! 服務未啟動, 僅寫入檔案; 執行 warp start 後生效${NC}"; return 0
    fi
    if ! { proxy_ok && redsocks_ok; }; then
        say "${YELLOW}! WARP 或 redsocks 暫時不可用, 僅寫入檔案; 恢復後由看門狗套用${NC}"; return 0
    fi
    mkdir -p "$STATE_DIR"
    exec 8>"$STATE_DIR/gemini-check.lock"      # 與看門狗互斥, 避免同時改規則
    if ! flock -w 20 8; then
        exec 8>&-
        say "${YELLOW}! 檢測工作忙碌中, 僅寫入檔案; 約 5 分鐘內自動生效${NC}"; return 0
    fi
    say "正在套用規則..."
    if rules_on cached; then
        say "${GREEN}✓ 已生效, 目前 $(iptables -w -t nat -S "$CHAIN" 2>/dev/null | grep -c REDIRECT) 條 IPv4 重新導向規則${NC}"
    else
        say "${RED}✗ 規則套用失敗, 請執行 warp status 檢查${NC}"
    fi
    exec 8>&-
}

cmd_extra_add() {
    [ $# -gt 0 ] || { say "用法: warp add <網域|網址|IPv4|CIDR> [...]"; return 1; }
    local raw e alt rc=0 new=() cands=() cache="$STATE_DIR/extra-ips.d"
    for raw in "$@"; do          # 先把要查詢的網域收齊, 一次並行解析
        e=$(extra_normalize "$raw") || continue
        extra_is_ipv4 "$e" && continue
        case $e in www.*) alt=${e#www.} ;; *) alt="www.$e" ;; esac
        cands+=("$e"); [[ "$alt" == *.* ]] && cands+=("$alt")
    done
    if [ ${#cands[@]} -gt 0 ]; then
        say "正在查詢 DNS, 請稍候..."
        resolve_into_cache "${cands[@]}"
    fi
    for raw in "$@"; do
        if ! e=$(extra_normalize "$raw"); then say "${RED}✗ $raw : $e${NC}"; rc=1; continue; fi
        if extra_has "$e" || [[ " ${new[*]} " == *" $e "* ]]; then
            say "${YELLOW}- $e 已在清單中, 略過${NC}"
        else
            new+=("$e"); say "${GREEN}+ $e${NC}"
            extra_is_ipv4 "$e" || [ -s "$cache/d_$e" ] || say "${YELLOW}  ! 目前查無 IPv4, 請確認拼字 (仍會寫入)${NC}"
            case ".$e" in
                *.google.com|*.googleapis.com|*.gstatic.com|*.googleusercontent.com|*.youtube.com|*.googlevideo.com|*.ytimg.com)
                    say "${YELLOW}  ! 這是 Google 網域, 原本由 Gemini 動態分流管理; 加入後會固定走 WARP${NC}" ;;
            esac
        fi
        extra_is_ipv4 "$e" && continue
        case $e in www.*) alt=${e#www.} ;; *) alt="www.$e" ;; esac
        [[ "$alt" == *.* ]] || continue
        extra_has "$alt" && continue
        [[ " ${new[*]} " == *" $alt "* ]] && continue
        # 配對的 www / 非 www 版本查得到 IPv4 才加入, 避免寫入不存在的網域
        if [ -s "$cache/d_$alt" ]; then new+=("$alt"); say "${GREEN}+ $alt${NC}"
        else say "  ($alt 查無 IPv4, 未加入)"; fi
    done
    [ ${#new[@]} -gt 0 ] || { say "沒有新增任何項目"; return $rc; }

    local f="$CONF_DIR/extra.list" tmp
    mkdir -p "$CONF_DIR"
    tmp=$(mktemp "$f.XXXXXX") || { say "${RED}無法寫入 $f${NC}"; return 1; }
    if [ -f "$f" ]; then cp -p "$f" "$f.bak"; cp -p "$f" "$tmp"; else chmod 644 "$tmp"; fi
    [ -n "$(tail -c1 "$tmp")" ] && echo >> "$tmp"
    grep -Fxq '# --- 手動新增 ---' "$tmp" || printf '\n# --- 手動新增 ---\n' >> "$tmp"
    printf '%s\n' "${new[@]}" >> "$tmp" && mv -f "$tmp" "$f" || { rm -f "$tmp"; say "${RED}寫入失敗: $f${NC}"; return 1; }
    say "已寫入 $f"
    extra_apply
    return $rc
}

cmd_extra_list() {
    local n=0 e
    while IFS= read -r e; do n=$((n+1)); printf '  %3d. %s\n' "$n" "$e"; done < <(extra_entries)
    say "共 $n 條 ($CONF_DIR/extra.list)"
}

cmd_extra_del() {
    [ $# -gt 0 ] || { say "用法: warp del <編號|網域|IPv4|CIDR> [...]"; return 1; }
    local f="$CONF_DIR/extra.list" raw e n line key alt tmp rc=0 entries=() del=()
    [ -f "$f" ] || { say "${RED}找不到 $f${NC}"; return 1; }
    mapfile -t entries < <(extra_entries)          # 先取快照, 多個編號才不會錯位
    for raw in "$@"; do
        if [[ "$raw" =~ ^[0-9]{1,6}$ ]]; then
            n=$((10#$raw))
            if [ "$n" -ge 1 ] && [ "$n" -le ${#entries[@]} ]; then e=${entries[n-1],,}
            else say "${RED}✗ 沒有編號 $raw${NC}"; rc=1; continue; fi
        else
            e=$(printf '%s' "$raw" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
            # 先比對原字串(可刪手寫的特殊條目), 再比對整理後的網域
            extra_has "$e" || e=$(extra_normalize "$raw") || e=""
            if [ -z "$e" ] || ! extra_has "$e"; then say "${RED}✗ 清單中沒有: $raw${NC}"; rc=1; continue; fi
        fi
        [[ " ${del[*]} " == *" $e "* ]] || del+=("$e")
    done
    [ ${#del[@]} -gt 0 ] || { say "沒有刪除任何項目"; return $rc; }

    tmp=$(mktemp "$f.XXXXXX") || { say "${RED}無法寫入 $f${NC}"; return 1; }
    cp -p "$f" "$f.bak"; cp -p "$f" "$tmp"
    while IFS= read -r line || [ -n "$line" ]; do
        key=${line%%#*}; key=${key//[[:space:]]/}; key=${key,,}
        [ -n "$key" ] && [[ " ${del[*]} " == *" $key "* ]] && continue
        printf '%s\n' "$line"
    done < "$f" > "$tmp"
    mv -f "$tmp" "$f" || { rm -f "$tmp"; say "${RED}寫入失敗: $f${NC}"; return 1; }
    for e in "${del[@]}"; do
        say "${GREEN}- 已刪除 $e${NC}"
        case $e in www.*) alt=${e#www.} ;; *) alt="www.$e" ;; esac
        extra_has "$alt" && say "  提示: $alt 仍在清單中"
    done
    say "原檔備份: $f.bak"
    extra_apply
    return $rc
}

usage() {
    cat << EOF
WARP 管理工具 v2.9.1

用法: warp <命令>

  status         檢視全域 WARP、extra.list 與 Gemini 動態分流狀態
  start          啟動全部服務與 Gemini 隨機檢測常駐程式
  stop           停止全部服務並移除規則
  restart        重啟服務 (修改 extra.list / endpoints.list 後執行)
  add            新增到 extra.list 並立即套用: warp add <網域|網址|IPv4|CIDR> [...]
  list           檢視 extra.list 清單 (附編號)
  del            從 extra.list 刪除並立即套用: warp del <編號|網域|IPv4|CIDR> [...]
  test           測試非 Google/非 WARP 域名、extra.list 與 Gemini 連通性
  ip             對比直連 IP 與 WARP IP
  gemini-status  檢視 Gemini 狀態機 JSON 詳情
  gemini-check   立即執行一輪帶鎖的 Gemini 健康檢測
  gemini-debug   診斷: 分別經"直連"和"WARP"檢測 Gemini(網頁版標記/出口國家/aistudio 跳轉), 並儲存原始頁面
  google-on      手動切換為 WARP 模式: Google 系全部走 WARP (鎖定, 不再被自動檢測改回)   [別名 gemini-on]
  google-off     手動切換為 直連模式 (鎖定, 不再被自動檢測改成 WARP)                    [別名 gemini-off]
  google-auto    取消手動鎖定, 恢復自動檢測切換                                         [別名 gemini-auto]
  google-mode    顯示目前模式(及是否手動鎖定)                                           [別名 gemini-mode]
  google-ranges  顯示/重新整理 Google 官方 IP 段(goog.json 快取 7 天)
  endpoints      列出候選 Endpoint (來自 endpoints.list) 並標出目前使用的
  endpoint-set   手動切換 Endpoint: warp endpoint-set <IP:Port|default>
  endpoint-test  逐個自動測試全部候選 Endpoint(連通性/出口 IP/國家/Gemini 是否受限), 結果顯示在選單第 11 項
  restart-warp   重啟 WARP 相關服務 (warp-svc / redsocks / sni / 檢測常駐程式)
  restart-status 檢視 Endpoint 自動切換後的動作及防迴圈保護狀態
  gemini-logs    實時檢視 Gemini 檢測日誌 (保留 7 天)
  autostart      開機自動啟動: on | off | status
  rescue         緊急恢復: 移除全部規則並斷開 WARP
  rollback       從最近備份回滾腳本與設定
  uninstall      完全解除安裝

設定目錄: $CONF_DIR (extra.list, endpoints.list, gemini-state.json)
EOF
}

case "${1:-}" in
    boot)              cmd_boot ;;
    check)             cmd_check ;;
    start)             cmd_start ;;
    stop)              cmd_stop ;;
    restart)           cmd_restart ;;
    add)               shift; cmd_extra_add "$@" ;;
    list)              cmd_extra_list ;;
    del)               shift; cmd_extra_del "$@" ;;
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
    chmod 755 "$ENGINE.new" && mv -f "$ENGINE.new" "$ENGINE" || die "寫入引擎腳本失敗: $ENGINE"
}

conf_keep() {
    local v
    v=$(sed -n "s/^$1=//p" "$CONF_DIR/warp-google.conf" 2>/dev/null | tail -n1)
    echo "${v:-$2}"
}

write_config() {
    mkdir -p "$CONF_DIR" "$LOG_DIR"
    # 升級安裝時保留使用者已修改過的可調參數
    local c_min c_max c_tries c_sleep c_retry c_qr c_bw c_act c_rmin c_rmax c_v6 c_unsup
    c_min=$(conf_keep MIN_INTERVAL 1800);            c_max=$(conf_keep MAX_INTERVAL 3600)
    c_tries=$(conf_keep MAX_ENDPOINT_TRIES 5);       c_sleep=$(conf_keep ENDPOINT_RETRY_SLEEP 5)
    c_retry=$(conf_keep RETRY_INTERVAL 120)
    c_qr=$(conf_keep MAX_QUICK_RETRIES 5);           c_bw=$(conf_keep BOOT_WAIT_PROXY 120)
    c_act=$(conf_keep ENDPOINT_SWITCH_ACTION restart)
    [ "$c_act" = restart ] || [ "$c_act" = none ] || c_act=restart    # 舊版的 reboot 一律遷移為 restart
    c_rmin=$(conf_keep RESTART_MIN_INTERVAL 900);    c_rmax=$(conf_keep RESTART_MAX_PER_DAY 6)
    c_v6=$(conf_keep BLOCK_IPV6 1)
    c_unsup=$(conf_keep GEMINI_UNSUPPORTED_COUNTRIES CHN,RUS,BLR,IRN,PRK,CUB,SYR,HKG,MAC,MMR)
    # 移除可能與 Python TimedRotatingFileHandler 衝突的外部 logrotate 規則
    rm -f /etc/logrotate.d/warp-google

    cat > "$CONF_DIR/warp-google.conf" << EOF
PROXY_PORT=$PROXY_PORT
REDIR_PORT=$REDIR_PORT
SNI_PORT=$SNI_PORT
DIRECT_MARK=$DIRECT_MARK
BLOCK_IPV6=$c_v6
REDSOCKS_BIN=$REDSOCKS_BIN
REDSOCKS_SRC=$REDSOCKS_SRC
# --- Gemini 檢測節奏 ---
MIN_INTERVAL=$c_min
MAX_INTERVAL=$c_max
# 需要切換但 WARP 代理未就緒/規則掛載失敗時的快速重試間隔(秒)與最大次數
RETRY_INTERVAL=$c_retry
MAX_QUICK_RETRIES=$c_qr
# 開機後等待 WARP 代理就緒的最長秒數
BOOT_WAIT_PROXY=$c_bw
# --- Gemini 地區判定 ---
# 頁面中 Google 識別的出口國家(ISO3)落在此名單即判定受限(逗號分隔)。
# 網頁版不支援: CHN RUS BLR IRN PRK CUB SYR; AI Studio/API 另不支援 HKG MAC MMR (你同時使用兩者, 故合併)。
GEMINI_UNSUPPORTED_COUNTRIES=$c_unsup
# --- Endpoint 輪換 ---
MAX_ENDPOINT_TRIES=$c_tries
ENDPOINT_RETRY_SLEEP=$c_sleep
# Endpoint 自動輪換成功後的動作: restart(僅重啟 WARP 相關服務, 不重啟系統) | none
ENDPOINT_SWITCH_ACTION=$c_act
# 兩次自動重啟服務的最小間隔(秒) / 每 24 小時最多次數 (防止反覆輪換導致迴圈重啟)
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
# Cloudflare WARP 候選 Endpoint 列表（每行一個 IP:Port 或 default）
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
# 其他需要走 WARP 的站點: 每行一個 域名 或 IPv4/CIDR。域名會在啟動時解析並每 5 分鐘重新整理。
# 不需要的整行刪掉或在行首加 # ；修改後執行 `warp restart` 生效。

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

# --- 其他 ---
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
    [ -n "$(ip -4 route show default 2>/dev/null)" ] || die "本機沒有 IPv4 預設路由，純 IPv6 VPS 不適用本腳本"
    ensure_tools
}

ensure_tools() {
    local need=()
    command -v curl     >/dev/null 2>&1 || need+=(curl)
    command -v iptables >/dev/null 2>&1 || need+=(iptables)
    command -v python3  >/dev/null 2>&1 || need+=(python3)
    command -v gpg      >/dev/null 2>&1 || { [ "$PKG" = apt ] && need+=(gnupg); }
    if [ ${#need[@]} -gt 0 ]; then
        info "安裝依賴: ${need[*]}"
        [ "$PKG" = apt ] && apt-get update -y >/dev/null 2>&1
        pkg_install "${need[@]}" >/dev/null 2>&1 || die "依賴安裝失敗: ${need[*]}"
    fi
    iptables -w -t nat -L -n >/dev/null 2>&1 || die "iptables nat 表不可用，無法使用透明代理"
    iptables -w -t nat -N WARP_MARK_TEST 2>/dev/null || true
    if ! iptables -w -t nat -A WARP_MARK_TEST -m mark --mark "$DIRECT_MARK" -j RETURN >/dev/null 2>&1; then
        iptables -w -t nat -X WARP_MARK_TEST 2>/dev/null || true
        die "核心缺少 xt_mark (-m mark) 模組，無法保證安全旁路與精確 SNI 分流"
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
            [ "$try" != "$c" ] && warn "Cloudflare 套件庫暫無 '$c'，回退使用 '$try'"
            echo "$try"; return 0
        fi
    done
    return 1
}

install_warp_pkg() {
    info "\n[1/4] 安裝 Cloudflare WARP 官方用戶端..."
    if command -v warp-cli >/dev/null 2>&1; then ok "WARP 用戶端已存在，跳過安裝"; return 0; fi

    if [ "$PKG" = apt ]; then
        local cn
        apt-get update -y >/dev/null 2>&1
        pkg_install ca-certificates lsb-release gnupg >/dev/null 2>&1
        cn=$(pick_codename) || die "Cloudflare 套件庫不支援目前系統，也無可用回退版本"
        curl -fsSL https://pkg.cloudflareclient.com/pubkey.gpg | gpg --yes --dearmor --output /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg \
            || die "下載 Cloudflare GPG 金鑰失敗"
        echo "deb [arch=$ARCH signed-by=/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg] https://pkg.cloudflareclient.com/ $cn main" \
            > /etc/apt/sources.list.d/cloudflare-client.list
        apt-get update -y 2>&1 | tail -n 3
        pkg_install cloudflare-warp || die "cloudflare-warp 安裝失敗"
    else
        curl -fsSL https://pkg.cloudflareclient.com/cloudflare-warp-ascii.repo -o /etc/yum.repos.d/cloudflare-warp.repo \
            || die "下載 Cloudflare yum 套件庫檔案失敗"
        rpm --import https://pkg.cloudflareclient.com/pubkey.gpg >/dev/null 2>&1
        pkg_install cloudflare-warp || die "cloudflare-warp 安裝失敗"
    fi
    command -v warp-cli >/dev/null 2>&1 || die "WARP 安裝失敗"
    ok "WARP 用戶端已安裝"
}

configure_warp() {
    info "\n[2/4] 設定 WARP(代理模式，確認後才連線)..."
    "$ENGINE" setup-warp || die "WARP 設定失敗。可用 '$ENGINE rescue' 清理。"
    ok "WARP 已連線 (SOCKS5 127.0.0.1:$PROXY_PORT)，SSH/預設路由不受影響"
}

build_redsocks() {
    info "從原始碼編譯 redsocks ..."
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
    info "\n[3/4] 安裝透明代理元件 redsocks..."
    REDSOCKS_SRC=$(conf_keep REDSOCKS_SRC existing)   # 升級時保留原安裝來源
    if ! command -v redsocks >/dev/null 2>&1; then
        REDSOCKS_SRC=pkg
        [ "$PKG" != apt ] && [ "$OS" != fedora ] && pkg_install epel-release >/dev/null 2>&1
        if ! pkg_install redsocks >/dev/null 2>&1 || ! command -v redsocks >/dev/null 2>&1; then
            REDSOCKS_SRC=source
            build_redsocks || die "redsocks 安裝失敗"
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
    die "12345-12354 埠被佔用"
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
    info "\n[4/4] 設定非 Google 分流規則與 Gemini 預設直連動態排程..."
    write_config
    write_units
    systemctl restart warp-redsocks
    sleep 1
    systemctl is-active --quiet warp-redsocks || { journalctl -u warp-redsocks -n 15 --no-pager; die "redsocks 啟動失敗"; }
    systemctl restart warp-google
    if ! iptables -w -t nat -C OUTPUT -p tcp -j WARP_GOOGLE 2>/dev/null; then
        warn "首次啟動未自動掛載 WARP_GOOGLE，嘗試顯式應用並輸出日誌..."
        "$ENGINE" rules-on || { journalctl -u warp-google -n 20 --no-pager; die "extra.list 規則掛載失敗"; }
    fi
    systemctl start warp-google-watchdog.timer
    systemctl restart warp-gemini

    if [ -e "$SHORTCUT" ] && ! grep -q 'WARP-GOOGLE-ENGINE' "$SHORTCUT" 2>/dev/null && [ ! -L "$SHORTCUT" ]; then
        warn "$SHORTCUT 已被其他程式佔用，請使用 warp-google"
    else
        ln -sf "$ENGINE" "$SHORTCUT"
    fi
}

do_install() {
    detect_env
    preflight
    info "\n備份現有腳本與設定..."
    backup_existing
    info "清理舊版全域 Google 劫持鏈..."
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
    ok "安裝/更新完成！extra.list 走 WARP 已校驗，Google 系預設 DIRECT 直連(檢測到 Gemini 受限會自動整體切到 WARP)。"
    "$ENGINE" google-ranges > /dev/null 2>&1 || true     # 預取 Google 官方 IP 段快取(失敗則使用內建備援)
    "$ENGINE" autostart status
    echo
    echo -e "日誌: ${CYAN}warp gemini-logs${NC} | 狀態: ${CYAN}warp status${NC} | 診斷: ${CYAN}warp gemini-debug${NC} | 手動切換: ${CYAN}warp google-on / google-off${NC}"
    echo -e "Endpoint 自動切換後動作: ${CYAN}$(conf_keep ENDPOINT_SWITCH_ACTION restart)${NC} (重啟 WARP 相關服務; 修改: $CONF_DIR/warp-google.conf 中 ENDPOINT_SWITCH_ACTION=restart|none ，改後執行 warp restart)"
    echo -e "回滾: ${CYAN}warp rollback${NC}"
}

do_uninstall() {
    [ "$(id -u)" -eq 0 ] || die "請使用 root 執行！"
    [ -x "$ENGINE" ] || write_engine
    [ -f "$CONF_DIR/warp-google.conf" ] || { mkdir -p "$CONF_DIR"; echo "REDSOCKS_SRC=existing" > "$CONF_DIR/warp-google.conf"; }
    "$ENGINE" uninstall
}

do_rescue() {
    [ "$(id -u)" -eq 0 ] || die "請使用 root 執行！"
    [ -x "$ENGINE" ] || write_engine
    "$ENGINE" rescue
}

do_status() {
    [ -x "$ENGINE" ] || die "尚未安裝"
    "$ENGINE" status; echo; "$ENGINE" ip; echo; "$ENGINE" test
}

menu_gemini() {
    [ -x "$ENGINE" ] || { err "尚未安裝"; return; }
    local c
    while true; do
        echo -e "${YELLOW}Google 目前模式: $("$ENGINE" google-mode)${NC}"
        echo -e "  ${GREEN}1.${NC} 切換為 WARP 模式 (Google 系全部走 WARP, 手動鎖定)"
        echo -e "  ${GREEN}2.${NC} 切換為 直連模式 (Google 系全部直連, 手動鎖定)"
        echo -e "  ${GREEN}3.${NC} 取消手動鎖定, 恢復自動檢測切換"
        echo -e "  ${GREEN}0.${NC} 返回\n"
        read -r -p "請選擇 [0-3]: " c < /dev/tty || return
        echo
        case $c in
            1) "$ENGINE" google-on ;;
            2) "$ENGINE" google-off ;;
            3) "$ENGINE" google-auto ;;
            0) return ;;
            *) err "無效選項" ;;
        esac
        echo
    done
}

menu_endpoint() {
    [ -x "$ENGINE" ] || { err "尚未安裝"; return; }
    local c i idx ep isc st ip cc mark cur tested line label
    local -a lines eps
    while true; do
        mapfile -t lines < <("$ENGINE" endpoints 2>/dev/null)
        cur="${lines[0]#CURRENT|}"
        tested=""
        eps=()
        echo -e "${YELLOW}目前 Endpoint: ${cur:-?}${NC}  (候選清單: $CONF_DIR/endpoints.list)"
        for ((i = 1; i < ${#lines[@]}; i++)); do
            line="${lines[$i]}"
            if [[ "$line" == TESTED\|* ]]; then tested="${line#TESTED|}"; continue; fi
            IFS='|' read -r idx ep isc st ip cc <<< "$line"
            eps+=("$ep")
            mark=""; [ "$isc" = 1 ] && mark="  ${GREEN}← 目前${NC}"
            case "$st" in
                ok)      label="  ${GREEN}✓ 可用${NC} (出口 ${ip:-?} / ${cc:-?})" ;;
                unknown) label="  ${YELLOW}? 已連通, Gemini 無法確認${NC} (出口 ${ip:-?} / ${cc:-?})" ;;
                blocked) label="  ${RED}✗ Gemini 受限${NC} (出口 ${ip:-?} / ${cc:-?})" ;;
                fail)    label="  ${RED}✗ 連不上${NC}" ;;
                *)       label="" ;;
            esac
            if [ "$ep" = default ]; then
                echo -e "  ${GREEN}${idx}.${NC} default (Cloudflare 預設 Endpoint)${mark}${label}"
            else
                echo -e "  ${GREEN}${idx}.${NC} ${ep}${mark}${label}"
            fi
        done
        echo -e "  ${GREEN}t.${NC} 逐個自動測試全部候選並標出可用的 (較慢, 期間 WARP 會短暫中斷)"
        [ -n "$tested" ] && echo -e "     上次測試時間: ${tested}"
        echo -e "  ${GREEN}0.${NC} 返回\n"
        read -r -p "請選擇要切換到的 Endpoint [0-${#eps[@]} / t]: " c < /dev/tty || return
        echo
        if [ "$c" = 0 ]; then return; fi
        if [ "$c" = t ] || [ "$c" = T ]; then
            "$ENGINE" endpoint-test
        elif [[ "$c" =~ ^[0-9]+$ ]] && [ "$c" -ge 1 ] && [ "$c" -le "${#eps[@]}" ]; then
            "$ENGINE" endpoint-set "${eps[$((c - 1))]}"
        else
            err "無效選項"
        fi
        echo
    done
}

run_engine() {
    [ -x "$ENGINE" ] || { err "尚未安裝"; return; }
    "$ENGINE" "$@" || warn "命令執行失敗 (退出碼 $?)"
}

menu_extra() {
    [ -x "$ENGINE" ] || { err "尚未安裝"; return; }
    grep -q '^cmd_extra_add()' "$ENGINE" || { err "目前安裝的版本沒有此功能, 請先選 1 升級"; return; }
    local c input items
    while true; do
        echo -e "\n${YELLOW}extra.list 管理 (走 WARP 的自訂清單):${NC}"
        echo -e "  ${GREEN}1.${NC} 新增網域 / IP"
        echo -e "  ${GREEN}2.${NC} 檢視清單"
        echo -e "  ${GREEN}3.${NC} 刪除"
        echo -e "  ${GREEN}0.${NC} 返回\n"
        read -r -p "請輸入選項 [0-3]: " c < /dev/tty || return
        case $c in
            1) read -r -p "輸入網域 / 網址 / IPv4 / CIDR (多個以空格或逗號分隔, 直接按 Enter 取消): " input < /dev/tty || return
               input=${input//,/ }; input=${input//，/ }
               read -r -a items <<< "$input"
               [ ${#items[@]} -gt 0 ] && run_engine add "${items[@]}" ;;
            2) run_engine list ;;
            3) run_engine list
               read -r -p "輸入要刪除的編號或網域 (可多個, 直接按 Enter 取消): " input < /dev/tty || return
               input=${input//,/ }; input=${input//，/ }
               read -r -a items <<< "$input"
               [ ${#items[@]} -gt 0 ] && run_engine del "${items[@]}" ;;
            0) return ;;
            *) err "無效選項" ;;
        esac
    done
}

show_menu() {
    local choice
    while true; do
        echo -e "${YELLOW}請選擇操作:${NC}\n"
        echo -e "  ${GREEN}1.${NC} 安裝 / 增量升級 WARP (v2.9.1 穩定版)"
        echo -e "  ${GREEN}2.${NC} 解除安裝 WARP"
        echo -e "  ${GREEN}3.${NC} 檢視狀態 / 測試"
        echo -e "  ${GREEN}4.${NC} 重啟服務"
        echo -e "  ${GREEN}5.${NC} 立即執行一輪 Gemini 檢測"
        echo -e "  ${GREEN}6.${NC} 緊急恢復 (移除規則並斷開 WARP)"
        echo -e "  ${GREEN}7.${NC} 回滾至上一次備份"
        echo -e "  ${GREEN}8.${NC} 開機自動啟動: 開啟並檢視狀態"
        echo -e "  ${GREEN}9.${NC} Gemini 診斷 (直連 vs WARP 判定依據)"
        echo -e "  ${GREEN}10.${NC} Google 全系手動切換: 走 WARP / 直連 / 恢復自動"
        echo -e "  ${GREEN}11.${NC} 手動選擇 WARP Endpoint (每個候選一個選項)"
        echo -e "  ${GREEN}12.${NC} 管理 extra.list (新增 / 檢視 / 刪除網域)"
        echo -e "  ${GREEN}0.${NC} 退出\n"
        read -r -p "請輸入選項 [0-12]: " choice < /dev/tty || exit 0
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
            12) menu_extra ;;
            0) echo -e "${GREEN}再見！${NC}"; exit 0 ;;
            *) err "無效選項" ;;
        esac
        echo
    done
}

main() {
    [ "$(id -u)" -eq 0 ] || die "請使用 root 執行！"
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
