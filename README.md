# gonmap
这是一个 100% 兼容 nmap 服务指纹识别规则的 pure go 实现的引擎。
它完整的实现了 nmap 端口指纹识别规则集的所有特性（脚本识别的方式不包含在内）, 包括但不限于

+ 优先匹配机制
+ fallback 机制
+ tls 支持
+ udp 支持
+ cpe 输出
+ ...

除此之外还支持一个简单的 patch 功能，可以比较方便给已有的规则打 patch，也可以很方便的新增规则。

它的定位是一个基础库，通过调用可以返回**单端口**的服务指纹信息。产品集成需要自行封装并发和控制逻辑。

## 使用

基本使用：
```bash
$ go run main.go -host 127.0.0.1 -port 22
[INFO] 2022/01/06 15:16 service 127.0.0.1:22 match probe: NULL with ssh, soft: false
[INFO] 2022/01/06 15:16 port is open: true

&nmap.ServiceInfo{
  Host:           "127.0.0.1",
  Port:           22,
  Proto:          "TCP",
  SSL:            false,
  Banner:         "SSH-2.0-OpenSSH_7.9p1 Debian-10+deb10u2\r\n",
  ServiceVersion: nmap.ServiceVersion{
    ServiceName: "ssh",
    Product:     "OpenSSH",
    Version:     "7.9p1 Debian 10+deb10u2",
    Info:        "protocol 2.0",
    Hostname:    "",
    DeviceType:  "",
    OS:          "Linux",
    CPE:         []string{
      "cpe:/a:openbsd:openssh:7.9p1",
      "cpe:/o:debian:debian_linux",
      "cpe:/o:linux:linux_kernel",
    },
  },
}
```

调试使用：

```bash
$ go run main.go -trace -host 127.0.0.1 -port 22

write data to 127.0.0.1:22

read data from 127.0.0.1:22
00000000  53 53 48 2d 32 2e 30 2d  4f 70 65 6e 53 53 48 5f  |SSH-2.0-OpenSSH_|
00000010  37 2e 39 70 31 20 44 65  62 69 61 6e 2d 31 30 2b  |7.9p1 Debian-10+|
00000020  64 65 62 31 30 75 32 0d  0a                       |deb10u2..|
[INFO] 2022/01/06 15:17 service 127.0.0.1:22 match probe: NULL with ssh, soft: false
[INFO] 2022/01/06 15:17 port is open: true

&nmap.ServiceInfo{
  Host:           "127.0.0.1",
  Port:           22,
  Proto:          "TCP",
  SSL:            false,
  Banner:         "SSH-2.0-OpenSSH_7.9p1 Debian-10+deb10u2\r\n",
  ServiceVersion: nmap.ServiceVersion{
    ServiceName: "ssh",
    Product:     "OpenSSH",
    Version:     "7.9p1 Debian 10+deb10u2",
    Info:        "protocol 2.0",
    Hostname:    "",
    DeviceType:  "",
    OS:          "Linux",
    CPE:         []string{
      "cpe:/a:openbsd:openssh:7.9p1",
      "cpe:/o:debian:debian_linux",
      "cpe:/o:linux:linux_kernel",
    },
  },
}
```

## 数据更新

```
cd rules
curl -sSL -o nmap-service-probes.txt https://svn.nmap.org/nmap/nmap-service-probes
esc -o ./rules.go -pkg rules -ignore rules.go .
```

支持详细指纹脚本的编写及调用