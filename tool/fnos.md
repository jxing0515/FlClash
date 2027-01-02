# FlClash fnOS x64 预览包

在 GitHub Actions 的 fnOS x64 preview 里下载 FlClash-fnOS-x64，解压并校验 SHA256SUMS。
仅供支持统一网关及未签名开发包的测试设备手动安装。需要系统 Python 3.10+、flock 和原生 x86-64 环境。
从应用中心启动后，以管理员身份打开桌面入口。网关应保留 Origin、X-FlClash-* 请求头及 /app/flclash/ 前缀，并关闭流式响应缓冲。
网页通过同源请求取得绑定管理员和浏览器来源的令牌，允许网关改写 Host 端口。
仅接受本应用、root、nginx 或 www-data 进程连接本地套接字；不支持绕过网关裸连。

首次启动生成 Local（DIRECT / REJECT），点击网页启动后仅供 NAS 本机使用，默认端口 7890。
应用启动时若 7890 已占用而 17890 可用，自动改用并保存 17890。重启核心只恢复核心连接，启动代理请点仪表盘的「启动」。
仅导入可信配置。支持自定义配置、文件（每个不超过 8 MiB，每次打开页面最多 8 个）和标准 HTTPS 订阅（443，无用户名密码）。
订阅由 NAS 下载和更新。使用 HTTPS 访问飞牛以保护订阅内容。出口和服务检测仅手动触发，会访问外部服务。
不启用系统代理、TUN、局域网共享、证书安装或 HTTPS 解密。不适用于生产。
运行数据和 gateway.log 位于 TRIM_PKGVAR，应用中心停止时关闭 Host。不要共用桌面端数据。

Host 在 Actions 中启用 fnos 特性重新编译，套接字放在 TRIM_PKGVAR/FlClash 下，目录权限为 0700。
网页由同次工作流重新编译。Core 和 flc 使用 Actions 53145032867 的产物；过期后需重建并同步替换工作流中的产物 ID 与 SHA256。
