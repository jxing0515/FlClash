# fnOS 原版网页临时联调（Linux x64）

仅用于私有测试目录，不是常驻服务。使用普通用户、Python 3.10+、OpenSSL 和 ss。
将 headless 构建中的 FlClashHost、FlClashCore、bin/flc 放入新的私有目录，
将 web-status 构建解压到同一目录，保留 web/ 子目录。不要混用旧版 headless.sh。
只复制已验证的独立 LoopProbe 测试状态到 state/FlClash，不使用日常数据。
配置须为可信的纯回环规则，禁用自动更新、额外监听、系统代理、TUN 和 allow-lan，mixed-port 为 7890。
入口检查关键开关和端口，不审计配置中的其他规则。请求记录对登录者可见。

```sh
chmod 700 headless.sh FlClashHost FlClashCore bin/flc
# 在客户端执行，保持标准输入打开
ssh -T user@NAS_IP 'cd PRIVATE_DIR && python3 -B web_lan.py'
```

SSH 输出公钥指纹和随机密码。用独立临时 Chrome 配置启动，不要关闭全局证书校验：

```sh
google-chrome --user-data-dir="$(mktemp -d)" --no-proxy-server --ignore-certificate-errors-spki-list="PIN" https://NAS_IP:18765/
```

将 PIN 替换为首个值，用户名 probe，密码为第二个值。仅允许发起 SSH 的私网 IPv4 地址。
打开仪表盘后手动启停。自动服务探测不发送目标，模块仅显示摘要；系统代理、TUN、局域网共享和模块编辑不开放。
关闭 SSH 标准输入或等待 90 秒后自动退出。确认 18765 和 7890 已释放。
