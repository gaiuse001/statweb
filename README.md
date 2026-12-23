# statweb

用浏览器查看 Linux 服务器或 NAS 的实时状态：CPU、GPU、内存、磁盘、网络、温度、功耗。单页深色风格，手机可直接访问，也可以添加到主屏当 App 用。

纯 Python 3 标准库实现，无第三方依赖，用 Docker 部署，**用户名密码登录**，首次启动由你在页面上自助创建账号。

## 特性

- 每秒采集一次，前端 1 秒轮询刷新；CPU / GPU / 内存 / 功耗各带 60 点迷你折线
- CPU 显示总分核利用率、用户/系统/空闲占比与进程数，并列出 CPU 占用前 5 的进程
- 内存显示应用 / 缓存 / 可用、内存压力等级（优先用 PSI），以及占用最高的 8 个进程
- GPU 支持 NVIDIA（`nvidia-smi`）与 AMD（`amdgpu` sysfs），没有则显示 `—`
- 磁盘显示读写速率与容量，网络按网卡分别统计收发速率，默认路由网卡置顶
- 温度取 `/sys/class/thermal` 与 `/sys/class/hwmon`，功耗取 Intel RAPL 或 `nvidia-smi`
- 账号体系：PBKDF2-HMAC-SHA256（21 万次迭代、每账号独立 salt），`users.json` 权限 `0600`
- 首次启动开放限时注册窗口，注册成功后入口永久关闭；登录后可修改密码
- 登录失败按 IP 限速（5 次 / 5 分钟）
- 采集项不可用时页面显示 `—`，不影响其他指标
- 生成 Web App Manifest 与 PNG 图标，可添加到 iOS / Android 主屏全屏运行

## 环境要求

- 部署机：Linux（容器内运行，`/proc` 与 `/sys` 是采集来源）
- Docker 与 Docker Compose v2
- 可选：宿主机安装 `nvidia-container-toolkit` 后可显示 NVIDIA GPU 指标

## 快速开始

```bash
git clone https://github.com/gaiuse001/statweb.git
cd statweb
docker compose up -d --build
docker compose logs -f
```

启动日志会打印访问地址与注册窗口截止时间：

```
statweb 已启动  监听 0.0.0.0:8787 (eth0)
  访问地址：http://192.168.1.10:8787/
  主机：my-server · Intel(R) Xeon(R) ...
  账号：未创建，注册窗口开放至 14:32:10（900 秒内打开页面完成注册）
```

浏览器打开 `http://<服务器IP>:8787/`，填写用户名（3–32 位，字母、数字与 `_ - . @`）和密码（至少 8 位），提交后即进入面板，注册入口随即永久关闭。

账号凭据保存在命名卷 `statweb-data` 的 `users.json` 中，容器重建不会丢失。

## 配置

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `STATWEB_PORT` | `8787` | 监听端口 |
| `STATWEB_BIND` | `0.0.0.0` | 监听地址 |
| `STATWEB_DATA_DIR` | 脚本所在目录 | 凭据目录，`users.json` 落在其中；容器内为 `/data` |
| `STATWEB_SETUP_WINDOW` | `900` | 首次启动后开放注册的秒数 |
| `STATWEB_HOST` | 容器 hostname | 页面顶部显示的主机名 |
| `STATWEB_DISK_PATH` | `/` | 磁盘容量统计的路径，挂载宿主机根目录后可指向 `/host` |

会话保存在内存中，有效期 30 天；容器重启后会话失效，需要重新登录，账号不受影响。

## 常用运维

```bash
docker compose ps                  # 查看状态
docker compose logs --tail 50      # 查看日志
docker compose restart             # 重启
docker compose up -d --build       # 更新代码后重建，账号保留
```

忘记密码或要换账号：

```bash
docker compose exec statweb rm /data/users.json
docker compose restart
```

重启后回到未初始化状态，注册窗口重新开放 15 分钟。登录后也可以在页面底部「账号」里修改密码。

## HTTP 接口

| 路径 | 鉴权 | 说明 |
| --- | --- | --- |
| `/` | 页面本身免鉴权 | 单页界面，由前端查询会话状态决定显示注册 / 登录 / 面板 |
| `/api/session` | 免 | 返回 `initialized`、`authenticated`、`registrationOpen`、`remaining` |
| `/api/register` | 免（限时窗口内） | 创建账号，成功返回 201 并下发会话 |
| `/api/login` | 免 | 登录，失败 401，超限 429 |
| `/api/logout` | 需要 | 销毁当前会话 |
| `/api/password` | 需要 | 修改密码，需提供原密码 |
| `/api/stats` | 需要 | 当前快照 JSON |
| `/healthz` | 免 | 返回 `ok`，适合存活探测 |
| `/manifest.webmanifest`、`/icon-180.png`、`/icon-512.png`、`/favicon.ico` | 免 | PWA manifest 与运行时生成的图标 |

鉴权通过 `sw_session` Cookie 完成（`HttpOnly; SameSite=Lax; Max-Age=2592000`）。`POST` 接口只接受 `Content-Type: application/json`，并校验 `Origin` 与 `Host` 一致。

`/api/stats` 主要字段：

```
ts / uptime   采样时间戳与开机时长
host          主机与硬件信息（host、chip、os_name、kernel、ncpu、mem_total、boot、gpu_name）
cpu           usage、user、system、idle、cores[]（分核）、load
gpu           util、mem_alloc、mem_total、name、available
mem           total、used、app、wired、free、swap_total、swap_used、pct、pressure{psi,level,label}
disk          read_bps、write_bps、read_total、write_total、cap_total、cap_free
net           interfaces[]（每块网卡的 rx/tx 速率与累计字节）、active
proc          count、top[]（CPU 前 5）、mem_top[]（内存前 8）
thermal       soc_max、avg、sensor_max、nand、sensor_count、power{cpu,gpu,combined,source}
history       cpu、gpu、mem、dr、dw、temp、power 各 60 点
```

## 数据来源

| 指标 | 来源 |
| --- | --- |
| CPU | `/proc/stat` tick 差分 |
| 进程 | `/proc/<pid>/stat` 累计 tick 差分 |
| 内存 | `/proc/meminfo`，压力取 `/proc/pressure/memory` |
| GPU | `nvidia-smi`，其次 `/sys/class/drm/card*/device/gpu_busy_percent` |
| 磁盘 | `/proc/diskstats` 字节累计差分，容量取 `statvfs` |
| 网络 | `/proc/net/dev` 差分，地址取 `ip -4 -o addr` |
| 温度 | `/sys/class/thermal/thermal_zone*` 与 `/sys/class/hwmon/hwmon*/temp*_input` |
| 功耗 | Intel RAPL（`/sys/class/powercap/intel-rapl:*`）与 `nvidia-smi power.draw` |

部分系统上某些采集项不可用（无 GPU、无温度传感器、容器看不到 RAPL），页面会显示 `—`，属预期行为。

## 目录结构

```
statweb/
├── server.py           采集与 HTTP 服务（单文件，标准库）
├── app.html            前端页面（单文件，无构建、无 CDN）
├── Dockerfile          容器镜像定义
├── docker-compose.yml  推荐部署方式
├── .dockerignore
└── .gitignore          users.json、__pycache__ 等不入库
```

## 安全建议

- 服务默认只适合局域网使用，**不要把端口直接映射到公网**
- 需要外网访问时，用 Tailscale / WireGuard 组网，或在前置 HTTPS 反向代理（Nginx / Caddy）
- 当前为纯 HTTP，Cookie 未加 `Secure`；跨网段使用时务必套 HTTPS
- `users.json` 只存加盐哈希，但仍不要提交到仓库；`.gitignore` 已排除
- 注册窗口内局域网内任何人可抢先注册，部署后请尽快完成初始化
- 为了读 Intel RAPL，容器默认以 root 运行并放宽 `apparmor` 与 `systempaths`，但没有 `privileged`、不挂 `docker.sock`；不需要功耗数据时，可删掉这两项并把 `user: "0:0"` 注释掉，回到非 root 运行
- 记得定期 `docker compose up -d --build` 跟进更新

## 常见问题

- **网络卡片显示容器网卡**：`network_mode: host` 仅在 Linux 生效；改用 `ports: ["8787:8787"]` 后只能看到容器 eth0
- **注册时报无法写入 `/data/users.json`**：用了 bind mount 时宿主目录属主需为 uid `10001`，执行 `sudo chown -R 10001:10001 ./data`，或改用命名卷
- **功耗一直 `—`**：Intel 平台需要满足三条才能读 RAPL，`docker-compose.yml` 里已配置好前三项：`energy_uj` 仅 root 可读（`user: "0:0"`）、Docker 默认用 tmpfs 遮住 `/sys/devices/virtual/powercap`（`systempaths=unconfined`）、`docker-default` 的 AppArmor 会拦截该路径（`apparmor=unconfined`）。若宿主根本没有 `/sys/class/powercap/intel-rapl:*`（AMD 部分型号、ARM NAS、虚拟机、BIOS 关了 RAPL），则无论怎么配都读不到，属硬件限制
- **GPU 一直 `—`**：宿主机需装 `nvidia-container-toolkit`，并打开 compose 中 `deploy.resources` 注释块
- **重启后要求重新登录**：会话存在内存里，属预期行为，账号不会丢
- **错过了注册窗口**：`docker compose restart` 即可重新开放 15 分钟；窗口时长由 `STATWEB_SETUP_WINDOW` 控制
