#!/usr/bin/env python3
"""statweb — Linux 服务器状态面板 (CPU / GPU / 内存 / 磁盘 / 网络 / 温度 / 功耗)

纯 Python 3 标准库实现，无第三方依赖，可在 Docker 中运行。
数据在后台线程里每秒采集一次，HTTP 只读取缓存快照。

采集来源：
- CPU / 内存 / 磁盘 / 网络 / 进程：/proc
- 温度：/sys/class/thermal 与 /sys/class/hwmon
- GPU：nvidia-smi 或 amdgpu sysfs
- 功耗：Intel RAPL 或 nvidia-smi
不可用的项目在页面上显示 “—”，不影响其他指标。
"""

import glob
import hashlib
import hmac
import json
import os
import platform
import re
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time
import zlib
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
APP_HTML_PATH = os.path.join(BASE_DIR, "app.html")
DATA_DIR = os.environ.get("STATWEB_DATA_DIR") or BASE_DIR
USERS_FILE = os.path.join(DATA_DIR, "users.json")
SETUP_WINDOW = int(os.environ.get("STATWEB_SETUP_WINDOW", "900") or 900)
SESSION_TTL = 30 * 24 * 3600
PBKDF2_ITERATIONS = 210000
PBKDF2_ALGO = "pbkdf2_hmac_sha256"
SESSION_COOKIE = "sw_session"
DISK_PATH = os.environ.get("STATWEB_DISK_PATH") or "/"
HISTORY_LEN = 60
SAMPLE_INTERVAL = 1.0
PRESSURE_LABELS = {1: "正常", 2: "警告", 4: "严重"}

# 网络/磁盘设备名过滤
NET_SKIP = re.compile(
    r"^(lo|docker|veth|br-|virbr|tun|tap|ppp|dummy|sit|ip6|kube|flannel|cali|cni|weave|sriov)"
)
DISK_OK = re.compile(r"^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|hd[a-z]+|nvme\d+n\d+|mmcblk\d+)$")


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------

def read_text(path, default=""):
    """读取文本文件；不存在或无权限时返回默认值。"""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def read_number(path, default=0.0):
    try:
        return float(read_text(path).strip())
    except ValueError:
        return default


def sh(cmd, timeout=3):
    """执行命令并返回 stdout 文本；失败则返回空字符串。"""
    try:
        out = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout
        )
        return out.stdout.decode("utf-8", "replace")
    except Exception:
        return ""


def parse_meminfo():
    """解析 /proc/meminfo 为 {字段: kB 数值}。"""
    info = {}
    for line in read_text("/proc/meminfo").splitlines():
        m = re.match(r"([A-Za-z0-9_()]+):\s*(\d+)", line)
        if m:
            info[m.group(1)] = int(m.group(2))
    return info


USER_RE = re.compile(r"^[A-Za-z0-9_.@-]{3,32}$")


def valid_username(name):
    return isinstance(name, str) and bool(USER_RE.match(name))


def valid_password(pwd):
    return isinstance(pwd, str) and 8 <= len(pwd) <= 128


class AccountStore:
    """单账号凭据：users.json（0600），只存 PBKDF2 加盐哈希，不存明文。"""

    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()
        self._data = self._load()

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except OSError:
            return None
        except ValueError as exc:
            print("警告：%s 解析失败（%s），按未初始化处理" % (self.path, exc), file=sys.stderr)
            return None
        if not isinstance(data, dict) or not data.get("username") or not data.get("hash"):
            return None
        return data

    @property
    def initialized(self):
        return self._data is not None

    @property
    def username(self):
        return (self._data or {}).get("username", "")

    def verify(self, username, password):
        data = self._data
        if not data or not isinstance(password, str):
            return False
        if not hmac.compare_digest(str(username), str(data.get("username", ""))):
            return False
        try:
            salt = bytes.fromhex(data.get("salt", ""))
            expect = bytes.fromhex(data.get("hash", ""))
            rounds = int(data.get("iterations") or PBKDF2_ITERATIONS)
        except (TypeError, ValueError):
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
        return hmac.compare_digest(digest, expect)

    def save(self, username, password):
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
        now = int(time.time())
        data = {
            "username": username,
            "algo": PBKDF2_ALGO,
            "iterations": PBKDF2_ITERATIONS,
            "salt": salt.hex(),
            "hash": digest.hex(),
            "created": int((self._data or {}).get("created") or now),
            "updated": now,
        }
        folder = os.path.dirname(self.path)
        if folder:
            os.makedirs(folder, exist_ok=True)
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(tmp, self.path)
        with self._lock:
            self._data = data
        return data


class SessionStore:
    """会话表放在内存里：进程重启后全部失效，需要重新登录。"""

    def __init__(self):
        self._lock = threading.Lock()
        self._items = {}

    def create(self, username):
        token = secrets.token_hex(32)
        now = time.time()
        with self._lock:
            for key, item in list(self._items.items()):
                if item["expires"] <= now:
                    self._items.pop(key, None)
            self._items[token] = {"username": username, "expires": now + SESSION_TTL}
        return token

    def get(self, token):
        if not token:
            return None
        now = time.time()
        with self._lock:
            item = self._items.get(token)
            if not item:
                return None
            if item["expires"] <= now:
                self._items.pop(token, None)
                return None
            return dict(item)

    def drop(self, token):
        with self._lock:
            self._items.pop(token, None)

    def drop_others(self, token):
        with self._lock:
            for key in [k for k in self._items if k != token]:
                self._items.pop(key, None)


class LoginLimiter:
    """按来源 IP 限制密码错误次数；内存计数，重启清零。"""

    MAX_FAILS = 5
    WINDOW = 300

    def __init__(self):
        self._lock = threading.Lock()
        self._fails = {}

    def _recent(self, ip, now):
        return [t for t in self._fails.get(ip, []) if now - t < self.WINDOW]

    def blocked(self, ip):
        now = time.time()
        with self._lock:
            hits = self._recent(ip, now)
            self._fails[ip] = hits
            return len(hits) >= self.MAX_FAILS

    def fail(self, ip):
        now = time.time()
        with self._lock:
            hits = self._recent(ip, now)
            hits.append(now)
            self._fails[ip] = hits

    def reset(self, ip):
        with self._lock:
            self._fails.pop(ip, None)


def default_interface():
    """从 /proc/net/route 找默认路由网卡。"""
    for line in read_text("/proc/net/route").splitlines()[1:]:
        parts = line.split()
        if len(parts) < 8:
            continue
        try:
            flags = int(parts[3], 16)
        except ValueError:
            continue
        if parts[1] == "00000000" and parts[7] == "00000000" and flags & 0x1:
            return parts[0]
    return ""


def interface_ips():
    """网卡 IPv4 地址映射；依赖 iproute2 的 ip 命令。"""
    ips = {}
    for line in sh(["ip", "-4", "-o", "addr", "show"]).splitlines():
        m = re.match(r"\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)", line)
        if m:
            ips[m.group(1)] = m.group(2)
    if not ips:
        for ip in sh(["hostname", "-I"]).split():
            if ip and not ip.startswith("127."):
                ips[""] = ip
                break
    return ips


def lan_ip():
    """取默认路由网卡的 IPv4，用于启动时打印访问地址。"""
    iface = default_interface()
    ips = interface_ips()
    if iface and iface in ips:
        return ips[iface], iface
    for name, ip in ips.items():
        if ip:
            return ip, name
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("192.168.0.1", 80))
        ip = sock.getsockname()[0]
        sock.close()
        return ip, ""
    except OSError:
        return "127.0.0.1", ""


def detect_gpu_name():
    """启动时取一次 GPU 型号：优先 nvidia-smi，其次 lspci。"""
    names = sh(["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"], timeout=2)
    lines = [x.strip() for x in names.splitlines() if x.strip()]
    if lines:
        return lines[0]
    for line in sh(["lspci"], timeout=3).splitlines():
        if "VGA compatible controller" in line or "3D controller" in line:
            return line.split(":", 2)[-1].strip()
    return ""


def read_static():
    """启动时读取一次的静态信息。"""
    info = parse_meminfo()
    mem_total = info.get("MemTotal", 0) * 1024
    ncpu = os.cpu_count() or 1

    cpuinfo = read_text("/proc/cpuinfo")
    chip = ""
    for key in ("model name", "Model", "Hardware", "cpu model"):
        m = re.search(r"^%s\s*:\s*(.+)$" % re.escape(key), cpuinfo, re.M)
        if m:
            chip = m.group(1).strip()
            break
    chip = chip or platform.machine() or "CPU"

    os_name = ""
    for line in read_text("/etc/os-release").splitlines():
        if line.startswith("PRETTY_NAME="):
            os_name = line.split("=", 1)[1].strip().strip('"')
            break

    boot = 0.0
    m = re.search(r"^btime\s+(\d+)", read_text("/proc/stat"), re.M)
    if m:
        boot = float(m.group(1))

    return {
        "host": os.environ.get("STATWEB_HOST") or socket.gethostname(),
        "chip": chip,
        "os": platform.system().lower(),
        "os_name": os_name,
        "kernel": platform.release(),
        "gpu_name": detect_gpu_name(),
        "gpu_cores": 0,
        "ncpu": ncpu,
        "p_cores": 0,
        "e_cores": 0,
        "mem_total": mem_total,
        "boot": boot,
    }


def cpu_ticks():
    """返回 (总 ticks, 分核 ticks)；每项 [user, nice, system, idle, iowait, irq, softirq, steal]。"""
    total = None
    cores = []
    for line in read_text("/proc/stat").splitlines():
        if not line.startswith("cpu"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        vals = []
        for raw in parts[1:9]:
            try:
                vals.append(int(raw))
            except ValueError:
                vals.append(0)
        while len(vals) < 8:
            vals.append(0)
        if parts[0] == "cpu":
            total = vals
        elif parts[0][3:].isdigit():
            cores.append(vals)
    return total, cores


# ---------------------------------------------------------------------------
# 温度：/sys/class/thermal + /sys/class/hwmon
# ---------------------------------------------------------------------------

class TempReader:
    def __init__(self):
        self._items = []
        try:
            self._setup()
        except Exception as exc:
            print("温度传感器初始化失败：%r" % (exc,), file=sys.stderr)

    def _setup(self):
        for zone in sorted(glob.glob("/sys/class/thermal/thermal_zone*")):
            path = os.path.join(zone, "temp")
            if not os.path.exists(path):
                continue
            label = read_text(os.path.join(zone, "type")).strip() or os.path.basename(zone)
            self._items.append((label, path))
        for hw in sorted(glob.glob("/sys/class/hwmon/hwmon*")):
            chip = read_text(os.path.join(hw, "name")).strip()
            for path in sorted(glob.glob(os.path.join(hw, "temp*_input"))):
                label = read_text(path.replace("_input", "_label")).strip()
                if not label:
                    label = "%s %s" % (chip or os.path.basename(hw), os.path.basename(path).replace("temp", "").replace("_input", ""))
                self._items.append((label.strip(), path))

    def read(self):
        out = []
        for name, path in self._items:
            raw = read_text(path).strip()
            try:
                val = float(raw)
            except ValueError:
                continue
            # 绝大多数驱动是毫摄氏度，兼容个别直接给摄氏度的驱动
            temp = val / 1000.0 if abs(val) >= 200 else val
            if 0 < temp < 150:
                out.append((name, round(temp, 1)))
        return out


# ---------------------------------------------------------------------------
# 功耗：Intel RAPL / nvidia-smi，统一返回毫瓦
# ---------------------------------------------------------------------------

class PowerReader:
    def __init__(self):
        self._paths = []
        for path in sorted(glob.glob("/sys/class/powercap/intel-rapl:*")):
            if not re.match(r"^intel-rapl:\d+$", os.path.basename(path)):
                continue
            energy = os.path.join(path, "energy_uj")
            if os.path.exists(energy):
                self._paths.append((energy, os.path.join(path, "max_energy_range_uj")))
        self._prev = {}
        self._gpu_mw = None
        self._gpu_t = 0.0

    def read(self):
        now = time.monotonic()
        cpu_mw = None
        total_mw = 0.0
        for energy, max_path in self._paths:
            raw = read_text(energy).strip()
            try:
                val = float(raw)
            except ValueError:
                continue
            prev = self._prev.get(energy)
            if prev is not None:
                delta = val - prev[0]
                if delta < 0:
                    delta += read_number(max_path, 0.0)
                dt = now - prev[1]
                if dt > 0 and delta >= 0:
                    total_mw += delta / dt / 1000.0
                    cpu_mw = total_mw
            self._prev[energy] = (val, now)

        if now - self._gpu_t >= 2:
            self._gpu_t = now
            self._gpu_mw = None
            vals = []
            for line in sh(
                ["nvidia-smi", "--query-gpu=power.draw", "--format=csv,noheader,nounits"],
                timeout=2,
            ).splitlines():
                try:
                    vals.append(float(line.strip()))
                except ValueError:
                    continue
            if vals:
                self._gpu_mw = sum(vals) * 1000.0

        cpu = round(cpu_mw, 1) if cpu_mw is not None else None
        gpu = round(self._gpu_mw, 1) if self._gpu_mw is not None else None
        if cpu is None and gpu is None:
            return None
        sources = []
        if cpu is not None:
            sources.append("RAPL")
        if gpu is not None:
            sources.append("nvidia-smi")
        return {
            "cpu": cpu,
            "gpu": gpu,
            "ane": None,
            "combined": round((cpu or 0) + (gpu or 0), 1),
            "ts": time.time(),
            "source": " + ".join(sources),
        }


# ---------------------------------------------------------------------------
# 采集器
# ---------------------------------------------------------------------------

class Collector(threading.Thread):
    def __init__(self, static):
        super().__init__(daemon=True, name="sampler")
        self.static = static
        self._lock = threading.Lock()
        self._cache = {}
        self._tick_hz = float(os.sysconf("SC_CLK_TCK"))
        self._page_size = int(os.sysconf("SC_PAGE_SIZE"))
        self._prev_cpu = None
        self._prev_net = {}
        self._prev_net_t = None
        self._prev_disk = None
        self._prev_disk_t = None
        self._prev_proc = {}
        self._prev_proc_t = 0.0
        self._hist = {
            "cpu": deque(maxlen=HISTORY_LEN),
            "gpu": deque(maxlen=HISTORY_LEN),
            "mem": deque(maxlen=HISTORY_LEN),
            "dr": deque(maxlen=HISTORY_LEN),
            "dw": deque(maxlen=HISTORY_LEN),
            "temp": deque(maxlen=HISTORY_LEN),
            "power": deque(maxlen=HISTORY_LEN),
        }
        self._temps = TempReader()
        self._power = PowerReader()
        self._net_hist = {}
        self._iface_ip = {}
        self._iface_seen = {}
        self._ip_t = 0.0
        self._default_iface = ""
        self._default_iface_t = 0.0
        self._active_until = 0.0

    def touch(self):
        """有客户端在看时提高采样频率，无人访问时降到 3 秒一次。"""
        self._active_until = time.monotonic() + 30.0

    # -- 网络 --------------------------------------------------------------

    def _net_sample(self):
        now = time.monotonic()
        counters = {}
        for line in read_text("/proc/net/dev").splitlines()[2:]:
            if ":" not in line:
                continue
            name, rest = line.split(":", 1)
            name = name.strip()
            parts = rest.split()
            if len(parts) < 16:
                continue
            try:
                counters[name] = (int(parts[0]), int(parts[8]))
            except ValueError:
                continue

        if now - self._ip_t > 30:
            self._iface_ip = interface_ips()
            self._ip_t = now
        if now - self._default_iface_t > 5:
            self._default_iface = default_interface() or self._default_iface
            self._default_iface_t = now

        out = []
        prev = self._prev_net
        dt = (now - self._prev_net_t) if self._prev_net_t else 0.0
        for name, (ib, ob) in counters.items():
            if NET_SKIP.match(name):
                continue
            ip = self._iface_ip.get(name, "")
            if not ip and ib == 0 and ob == 0 and name != self._default_iface:
                continue
            pib, pob = prev.get(name, (ib, ob))
            dtr = max(dt, 1e-3) if dt else 1.0
            rx = max(0, ib - pib) / dtr if dt else 0.0
            tx = max(0, ob - pob) / dtr if dt else 0.0
            h = self._net_hist.get(name)
            if h is None:
                h = {"rx": deque(maxlen=HISTORY_LEN), "tx": deque(maxlen=HISTORY_LEN)}
                self._net_hist[name] = h
            h["rx"].append(rx)
            h["tx"].append(tx)
            self._iface_seen[name] = now
            out.append({
                "name": name,
                "ip": self._iface_ip.get(name, ""),
                "rx_bps": rx,
                "tx_bps": tx,
                "rx_total": ib,
                "tx_total": ob,
                "default": name == self._default_iface,
                "rx_hist": list(h["rx"]),
                "tx_hist": list(h["tx"]),
            })
        out.sort(key=lambda i: (not i["default"], i["name"]))
        self._prev_net = counters
        self._prev_net_t = now
        for name, seen in list(self._iface_seen.items()):
            if now - seen > 180:
                self._net_hist.pop(name, None)
                self._iface_seen.pop(name, None)
        iface = self._default_iface
        chosen = next((i for i in out if i["name"] == iface), out[0] if out else None)
        return out, chosen

    # -- 磁盘 --------------------------------------------------------------

    def _disk_sample(self):
        now = time.monotonic()
        rb = wb = 0
        for line in read_text("/proc/diskstats").splitlines():
            parts = line.split()
            if len(parts) < 10 or not DISK_OK.match(parts[2]):
                continue
            try:
                rb += int(parts[5]) * 512
                wb += int(parts[9]) * 512
            except ValueError:
                continue
        prev = self._prev_disk
        dt = (now - self._prev_disk_t) if self._prev_disk_t else 0.0
        if prev and dt > 0:
            r_rate = max(0, rb - prev[0]) / dt
            w_rate = max(0, wb - prev[1]) / dt
        else:
            r_rate = w_rate = 0.0
        self._prev_disk = (rb, wb)
        self._prev_disk_t = now
        try:
            st = os.statvfs(DISK_PATH)
            cap_total = st.f_blocks * st.f_frsize
            cap_free = st.f_bavail * st.f_frsize
        except OSError:
            cap_total = cap_free = 0
        return {
            "read_bps": r_rate,
            "write_bps": w_rate,
            "read_total": rb,
            "write_total": wb,
            "cap_total": cap_total,
            "cap_free": cap_free,
        }

    # -- GPU ---------------------------------------------------------------

    def _gpu_sample(self):
        """NVIDIA 优先，其次 amdgpu sysfs；都没有则标记不可用。"""
        out = {
            "util": 0.0, "renderer": None, "tiler": None,
            "mem_alloc": 0, "mem_total": 0, "name": "", "available": False,
        }
        utils, used, total = [], 0, 0
        names = []
        for line in sh(
            ["nvidia-smi", "--query-gpu=name,utilization.gpu,memory.used,memory.total",
             "--format=csv,noheader,nounits"],
            timeout=2,
        ).splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 4:
                continue
            try:
                u = float(parts[1])
                m_used = float(parts[2])
                m_total = float(parts[3])
            except ValueError:
                continue
            utils.append(u)
            used += int(m_used * 1024 * 1024)
            total += int(m_total * 1024 * 1024)
            names.append(parts[0])
        if utils:
            out.update(
                util=round(max(utils), 1),
                mem_alloc=used,
                mem_total=total,
                name=names[0],
                available=True,
            )
            return out

        cards = sorted(glob.glob("/sys/class/drm/card[0-9]*/device/gpu_busy_percent"))
        vals = []
        for path in cards:
            vals.append(read_number(path, 0.0))
        if cards:
            base = os.path.dirname(cards[0])
            out.update(
                util=round(max(vals), 1),
                mem_alloc=int(read_number(os.path.join(base, "mem_info_vram_used"), 0.0)),
                mem_total=int(read_number(os.path.join(base, "mem_info_vram_total"), 0.0)),
                name=read_text(os.path.join(base, "product_name")).strip() or "AMD GPU",
                available=True,
            )
            return out
        return out

    # -- 内存 --------------------------------------------------------------

    def _mem_sample(self):
        info = parse_meminfo()
        total = info.get("MemTotal", 0) * 1024
        free_raw = info.get("MemFree", 0) * 1024
        avail = info.get("MemAvailable", info.get("MemFree", 0)) * 1024
        cache = (
            info.get("Buffers", 0)
            + info.get("Cached", 0)
            + info.get("SReclaimable", 0)
            - info.get("Shmem", 0)
        ) * 1024
        cache = max(0, cache)
        used = max(0, total - avail)
        app = max(0, total - free_raw - cache)
        swap_total = info.get("SwapTotal", 0) * 1024
        swap_used = (info.get("SwapTotal", 0) - info.get("SwapFree", 0)) * 1024
        return {
            "total": total,
            "used": used,
            "app": app,
            "wired": cache,
            "compressed": 0,
            "free": avail,
            "raw_free": free_raw,
            "swap_total": swap_total,
            "swap_used": swap_used,
        }

    # -- 内存压力 -----------------------------------------------------------

    def _pressure_sample(self, used_pct):
        """优先用 PSI（/proc/pressure/memory），否则按内存使用率分级。"""
        psi = None
        m = re.search(r"some\s+avg10=([\d.]+)", read_text("/proc/pressure/memory"))
        if m:
            try:
                psi = float(m.group(1))
            except ValueError:
                psi = None
        pct = round(max(0.0, min(100.0, used_pct)), 0)
        if psi is not None:
            level = 4 if psi >= 30 else 2 if psi >= 5 else 1
        else:
            level = 4 if pct >= 90 else 2 if pct >= 75 else 1
        return {
            "pct": pct,
            "level": level,
            "label": PRESSURE_LABELS.get(level, "未知"),
            "psi": psi,
        }

    # -- CPU 使用率 ---------------------------------------------------------

    def _cpu_sample(self, ticks):
        total, cores_now = ticks
        load = list(os.getloadavg())
        if not total or not cores_now:
            return {"usage": 0.0, "user": 0.0, "system": 0.0, "idle": 100.0, "cores": [], "load": load}
        prev = self._prev_cpu
        if prev and len(prev[1]) == len(cores_now):
            d = [max(0, a - b) for a, b in zip(total, prev[0])]
            per = [[max(0, a - b) for a, b in zip(c, p)] for c, p in zip(cores_now, prev[1])]
        else:
            d = list(total)
            per = [list(c) for c in cores_now]
        self._prev_cpu = (list(total), [list(c) for c in cores_now])

        cores = []
        for vals in per:
            total_t = sum(vals)
            idle_t = vals[3] + vals[4]
            cores.append(round((total_t - idle_t) * 100.0 / total_t, 1) if total_t else 0.0)

        total_t = sum(d)
        idle_t = d[3] + d[4]
        busy = total_t - idle_t
        user_t = d[0] + d[1]
        system_t = d[2] + d[5] + d[6] + d[7]
        return {
            "usage": round(busy * 100.0 / total_t, 1) if total_t else 0.0,
            "user": round(user_t * 100.0 / total_t, 1) if total_t else 0.0,
            "system": round(system_t * 100.0 / total_t, 1) if total_t else 0.0,
            "idle": round(idle_t * 100.0 / total_t, 1) if total_t else 100.0,
            "cores": cores,
            "load": [round(v, 2) for v in load],
        }

    # -- 进程 ---------------------------------------------------------------

    def _proc_sample(self):
        """直接读 /proc/<pid>/stat：累计 CPU tick 差分得到 CPU 占比，同时给出内存前 8。"""
        now = time.monotonic()
        entries = []
        try:
            pids = os.listdir("/proc")
        except OSError:
            pids = []
        for name in pids:
            if not name.isdigit():
                continue
            pid = int(name)
            if pid <= 0:
                continue
            try:
                with open("/proc/%d/stat" % pid, "rb") as f:
                    data = f.read().decode("utf-8", "replace")
            except OSError:
                continue
            open_paren = data.find("(")
            close_paren = data.rfind(")")
            if open_paren < 0 or close_paren < open_paren:
                continue
            comm = data[open_paren + 1:close_paren]
            rest = data[close_paren + 2:].split()
            if len(rest) < 22 or rest[0] == "Z":
                continue
            try:
                secs = (int(rest[11]) + int(rest[12])) / self._tick_hz
                rss = int(rest[21]) * self._page_size
            except ValueError:
                continue
            display = comm.strip() or "pid %d" % pid
            entries.append((pid, secs, rss, display))

        prev = self._prev_proc or {}
        dt = now - (self._prev_proc_t or now)
        procs = []
        if dt > 0.05:
            for pid, secs, _rss, display in entries:
                old = prev.get(pid)
                if old is None:
                    continue
                cpu = max(0.0, (secs - old) / dt * 100.0)
                if cpu > 0.05:
                    procs.append({"pid": pid, "cpu": round(cpu, 1), "name": display[:42]})
            procs.sort(key=lambda p: p["cpu"], reverse=True)
        mem_top = [
            {"pid": pid, "name": display[:42], "rss": rss}
            for pid, _secs, rss, display in sorted(entries, key=lambda e: e[2], reverse=True)[:8]
        ]
        self._prev_proc = {pid: secs for pid, secs, _rss, _display in entries}
        self._prev_proc_t = now
        return {"count": len(entries), "top": procs[:5], "mem_top": mem_top}

    # -- 主循环 -------------------------------------------------------------

    def run(self):
        while True:
            started = time.monotonic()
            try:
                cpu = self._cpu_sample(cpu_ticks())
                mem = self._mem_sample()
                used_pct = (mem["used"] * 100.0 / mem["total"]) if mem["total"] else 0.0
                mem["pressure"] = self._pressure_sample(used_pct)
                gpu = self._gpu_sample()
                disk = self._disk_sample()
                net_list, net = self._net_sample()
                proc = self._proc_sample()

                temps = self._temps.read()
                soc = [v for n, v in temps if any(
                    k in n.lower() for k in ("pkg", "soc", "core", "cpu", "tctl", "tdie")
                )]
                ssd = [v for n, v in temps if any(
                    k in n.lower() for k in ("nvme", "ssd", "nand", "composite")
                )]
                all_temps = [v for _n, v in temps]
                soc_max = max(soc) if soc else (max(all_temps) if all_temps else None)
                soc_avg = round(sum(soc) / len(soc), 1) if soc else None
                sensor_max = max(all_temps) if all_temps else None
                nand = max(ssd) if ssd else None
                power = self._power.read()

                mem_pct = round(used_pct, 1)
                self._hist["cpu"].append(cpu["usage"])
                self._hist["gpu"].append(gpu["util"] if gpu["available"] else 0)
                self._hist["mem"].append(mem_pct)
                self._hist["dr"].append(disk["read_bps"])
                self._hist["dw"].append(disk["write_bps"])
                self._hist["temp"].append(soc_max if soc_max is not None else 0)
                self._hist["power"].append(
                    round((power["combined"] or 0) / 1000.0, 1) if power else 0
                )

                snapshot = {
                    "ts": int(time.time() * 1000),
                    "uptime": (time.time() - self.static["boot"]) if self.static["boot"] else 0,
                    "host": dict(self.static),
                    "cpu": cpu,
                    "gpu": gpu,
                    "mem": dict(mem, pct=mem_pct),
                    "disk": disk,
                    "net": {"interfaces": net_list, "active": net["name"] if net else ""},
                    "proc": proc,
                    "thermal": {
                        "soc_max": soc_max,
                        "avg": soc_avg,
                        "sensor_max": sensor_max,
                        "nand": nand,
                        "sensor_count": len(temps),
                        "power": power,
                    },
                    "history": {k: list(v) for k, v in self._hist.items()},
                }
                with self._lock:
                    self._cache = snapshot
            except Exception as exc:  # 采集失败不致命，保留上一帧
                print("采集异常：%r" % (exc,), file=sys.stderr)
            elapsed = time.monotonic() - started
            interval = SAMPLE_INTERVAL if time.monotonic() < self._active_until else 3.0
            time.sleep(max(0.0, interval - elapsed))

    def snapshot(self):
        with self._lock:
            return self._cache


# ---------------------------------------------------------------------------
# 图标（纯标准库生成 PNG，供 iOS/Android 添加到主屏幕）
# ---------------------------------------------------------------------------

_ICON_CACHE = {}


def icon_png(size):
    if size in _ICON_CACHE:
        return _ICON_CACHE[size]
    colors = [(91, 155, 255), (176, 124, 255), (62, 213, 152), (255, 166, 61), (76, 201, 240), (255, 107, 129)]
    bg = (10, 10, 12, 255)
    rows = []
    base = int(size * 0.80)
    bar_w = int(size * 0.098)
    gap = int(size * 0.052)
    left = int(size * 0.115)
    heights = [0.40, 0.58, 0.30, 0.68, 0.47, 0.60]
    for y in range(size):
        row = bytearray(bytes(bg) * size)
        # 基线
        if base <= y < base + max(1, size // 180):
            for x in range(left, size - left):
                row[x * 4:x * 4 + 4] = bytes((38, 38, 46, 255))
        for i, h in enumerate(heights):
            x0 = left + i * (bar_w + gap)
            y0 = int(base - size * 0.56 * h)
            if y0 <= y < base and x0 < size:
                color = bytes(colors[i] + (255,))
                for x in range(x0, min(x0 + bar_w, size)):
                    row[x * 4:x * 4 + 4] = color
        rows.append(row)
    raw = b"".join(b"\x00" + bytes(r) for r in rows)

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw, 9))
           + chunk(b"IEND", b""))
    _ICON_CACHE[size] = png
    return png


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

MANIFEST = {
    "name": "stat",
    "short_name": "stat",
    "start_url": "/",
    "display": "standalone",
    "orientation": "portrait",
    "background_color": "#08080a",
    "theme_color": "#08080a",
    "icons": [
        {"src": "/icon-180.png", "sizes": "180x180", "type": "image/png"},
        {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
    ],
}


class Handler(BaseHTTPRequestHandler):
    server_version = "statweb/2.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype, extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    # -- 鉴权辅助 ----------------------------------------------------------

    def _json(self, code, payload, extra=None):
        return self._send(
            200 if code == 200 else code,
            json.dumps(payload, separators=(",", ":")),
            "application/json; charset=utf-8",
            extra,
        )

    def _token(self):
        for part in self.headers.get("Cookie", "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == SESSION_COOKIE:
                    return v
        return ""

    def _session(self):
        return self.server.sessions.get(self._token())

    def _cookie(self, token):
        return (
            "Set-Cookie",
            "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax"
            % (SESSION_COOKIE, token, SESSION_TTL),
        )

    def _clear_cookie(self):
        return ("Set-Cookie", "%s=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax" % SESSION_COOKIE)

    def _same_origin(self):
        """POST 请求若带 Origin，则必须与 Host 一致，挡住跨站提交。"""
        origin = self.headers.get("Origin")
        if not origin:
            return True
        return (urlsplit(origin).netloc or "").lower() == (self.headers.get("Host") or "").lower()

    def _read_json(self):
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            return None
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        if length <= 0 or length > 8192:
            return None
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def _registration_open(self):
        return (not self.server.users.initialized) and time.monotonic() < self.server.setup_deadline

    def _session_payload(self, session=None):
        remaining = max(0, int(self.server.setup_deadline - time.monotonic()))
        return {
            "initialized": self.server.users.initialized,
            "authenticated": session is not None,
            "username": session["username"] if session else "",
            "registrationOpen": self._registration_open(),
            "remaining": remaining,
        }

    # -- 路由 --------------------------------------------------------------

    def do_GET(self):
        path = urlsplit(self.path).path

        if path == "/healthz":
            return self._send(200, "ok", "text/plain; charset=utf-8")

        if path in ("/", "/index.html"):
            try:
                with open(APP_HTML_PATH, "r", encoding="utf-8") as f:
                    html = f.read()
            except OSError:
                return self._send(500, "app.html 缺失", "text/plain; charset=utf-8")
            return self._send(200, html, "text/html; charset=utf-8")

        if path == "/api/session":
            return self._json(200, self._session_payload(self._session()))

        if path == "/api/stats":
            if self._session() is None:
                return self._json(401, {"error": "未登录", "login": True})
            self.server.collector.touch()
            data = self.server.collector.snapshot()
            return self._send(
                200, json.dumps(data, separators=(",", ":")),
                "application/json; charset=utf-8",
            )

        if path == "/manifest.webmanifest":
            return self._send(200, json.dumps(MANIFEST), "application/manifest+json; charset=utf-8")

        if path in ("/icon-180.png", "/icon-512.png"):
            size = 180 if path.startswith("/icon-180") else 512
            return self._send(200, icon_png(size), "image/png")

        if path == "/favicon.ico":
            return self._send(200, icon_png(180), "image/png")

        return self._send(404, "not found", "text/plain; charset=utf-8")

    def do_POST(self):
        path = urlsplit(self.path).path
        if not path.startswith("/api/"):
            return self._json(404, {"error": "not found"})
        if not self._same_origin():
            return self._json(403, {"error": "来源不允许"})
        body = self._read_json()
        if body is None:
            return self._json(400, {"error": "请求体必须是 application/json"})

        if path == "/api/register":
            return self._register(body)
        if path == "/api/login":
            return self._login(body)
        if path == "/api/logout":
            return self._logout()
        if path == "/api/password":
            return self._password(body)
        return self._json(404, {"error": "not found"})

    # -- 接口实现 ----------------------------------------------------------

    def _register(self, body):
        if self.server.users.initialized:
            return self._json(403, {"error": "账号已存在，注册入口已关闭"})
        if not self._registration_open():
            return self._json(403, {"error": "注册窗口已关闭，请删除 users.json 后重启容器"})
        username = (body.get("username") or "").strip()
        password = body.get("password") or ""
        if not valid_username(username):
            return self._json(400, {"error": "用户名需 3-32 位，仅限字母、数字与 _ - . @"})
        if not valid_password(password):
            return self._json(400, {"error": "密码长度需 8-128 位"})
        if password != body.get("confirm", password):
            return self._json(400, {"error": "两次输入的密码不一致"})
        try:
            self.server.users.save(username, password)
        except OSError as exc:
            return self._json(500, {"error": "无法写入 %s：%s" % (USERS_FILE, exc)})
        token = self.server.sessions.create(username)
        self.server.limiter.reset(self.client_address[0])
        print("已创建账号：%s（注册窗口关闭）" % username, flush=True)
        return self._json(201, {"ok": True, "username": username}, [self._cookie(token)])

    def _login(self, body):
        if not self.server.users.initialized:
            return self._json(409, {"error": "尚未创建账号", "register": True})
        ip = self.client_address[0]
        if self.server.limiter.blocked(ip):
            return self._json(429, {"error": "密码错误次数过多，请 5 分钟后再试"})
        username = (body.get("username") or "").strip()
        password = body.get("password") or ""
        if not self.server.users.verify(username, password):
            self.server.limiter.fail(ip)
            return self._json(401, {"error": "用户名或密码错误"})
        self.server.limiter.reset(ip)
        token = self.server.sessions.create(username)
        return self._json(200, {"ok": True, "username": username}, [self._cookie(token)])

    def _logout(self):
        session = self._session()
        if session is None:
            return self._json(401, {"error": "未登录"})
        self.server.sessions.drop(self._token())
        return self._json(200, {"ok": True}, [self._clear_cookie()])

    def _password(self, body):
        session = self._session()
        if session is None:
            return self._json(401, {"error": "未登录", "login": True})
        old = body.get("old") or ""
        new = body.get("new") or ""
        if not self.server.users.verify(session["username"], old):
            return self._json(403, {"error": "原密码不正确"})
        if not valid_password(new):
            return self._json(400, {"error": "新密码长度需 8-128 位"})
        if new == old:
            return self._json(400, {"error": "新密码不能与原密码相同"})
        try:
            self.server.users.save(session["username"], new)
        except OSError as exc:
            return self._json(500, {"error": "无法写入 %s：%s" % (USERS_FILE, exc)})
        self.server.sessions.drop_others(self._token())
        return self._json(200, {"ok": True})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


def main():
    users = AccountStore(USERS_FILE)
    sessions = SessionStore()
    limiter = LoginLimiter()
    static = read_static()
    collector = Collector(static)
    collector.start()

    want = int(os.environ.get("STATWEB_PORT", "8787"))
    bind = os.environ.get("STATWEB_BIND", "0.0.0.0")
    try:
        httpd = Server((bind, want), Handler)
    except OSError as exc:
        print("无法监听 %s:%d：%s" % (bind, want, exc), file=sys.stderr)
        sys.exit(1)

    httpd.users = users
    httpd.sessions = sessions
    httpd.limiter = limiter
    httpd.setup_deadline = time.monotonic() + SETUP_WINDOW
    httpd.collector = collector
    ip, iface = lan_ip()
    print("statweb 已启动  监听 %s:%d%s" % (bind, want, (" (%s)" % iface) if iface else ""), flush=True)
    print("  访问地址：http://%s:%d/" % (ip, want), flush=True)
    print("  主机：%s · %s" % (static["host"], static["chip"]), flush=True)
    if users.initialized:
        print("  账号：%s（凭据文件 %s）" % (users.username, USERS_FILE), flush=True)
    else:
        print(
            "  账号：未创建，注册窗口开放至 %s（%d 秒内打开页面完成注册）"
            % (time.strftime("%H:%M:%S", time.localtime(time.time() + SETUP_WINDOW)), SETUP_WINDOW),
            flush=True,
        )
    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
