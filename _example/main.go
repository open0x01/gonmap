package main

import (
	"context"
	"flag"
	"fmt"
	nmap "github.com/iami317/gonmap"
	"github.com/iami317/logx"
	"github.com/k0kubun/pp"
	"strconv"
	"time"
)

// go run main.go -host 192.168.32.149 -port 22 -proto tcp
func main() {
	hostStr := flag.String("host", "", "input a single host")
	portStr := flag.String("port", "", "input a single port")
	proto := flag.String("proto", "tcp", "network")
	debug := flag.Bool("debug", false, "set golog level to debug")
	trace := flag.Bool("trace", false, "trace all the socket read and write")
	proxy := flag.String("proxy", "", "set a proxy address(socks5://127.0.0.1:1085)")
	flag.Parse()

	if *hostStr == "" || *portStr == "" {
		fmt.Println("host and port can't be empty")
		return
	}

	if *debug {
		logx.SetLevel("debug")
	}

	config := &nmap.VersionDetectorConfig{
		Proxy:                 *proxy,
		DialTimeout:           10 * time.Second,
		ReadTimeout:           20 * time.Second,
		Rarity:                9,
		Trace:                 *trace,
		ExcludeDangerousPorts: true,
	}

	versionDetector := nmap.NewVersionDetector(config, nmap.GetDefaultProbes())
	versionDetector.SetLogger(logx.Default)
	if len(*proxy) > 0 {
		versionDetector.SetProxy(*proxy)
	}

	var network nmap.TransportProto
	if *proto == "udp" {
		network = nmap.UDP
	} else {
		network = nmap.TCP
	}

	p, err := strconv.Atoi(*portStr)
	if err != nil {
		logx.Error(err)
		return
	}
	version, isOpen, err := versionDetector.Detect(context.Background(), *hostStr, p, network)
	logx.Infof("port is open: %v\n", isOpen)
	if version != nil {
		_, _ = pp.Println(version)
	}
	if err != nil {
		//if strings.Contains(err.Error(), "refused") || strings.Contains(err.Error(), "timeout") {
		//	return
		//}
		logx.Error(err)
		return
	}
}
