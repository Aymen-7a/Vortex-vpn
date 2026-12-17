//go:build android

package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	xraynet "github.com/xtls/xray-core/common/net"
)

var ipcConn *net.UnixConn

func log(msg string) {
	fmt.Fprintln(os.Stderr, "VortexCore", time.Now().Format(time.DateTime), msg)
}

func recvFd() int {
	buf := make([]byte, syscall.CmsgSpace(4))
	_, n, _, _, err := ipcConn.ReadMsgUnix(nil, buf)
	if err != nil {
		panic(fmt.Errorf("recv from ipc conn: %w", err))
	}

	msgs, err := syscall.ParseSocketControlMessage(buf[:n])
	if err != nil {
		panic(fmt.Errorf("parse socket control msgs: %w", err))
	}
	if len(msgs) != 1 {
		panic(fmt.Errorf("expect 1 socket control msgs, found %d", len(msgs)))
	}

	fds, err := syscall.ParseUnixRights(&msgs[0])
	if err != nil {
		panic("parse unix rights: " + err.Error())
	}
	if len(fds) != 1 {
		panic(fmt.Errorf("expect 1 fd, found %d", len(fds)))
	}

	return fds[0]
}

var (
	ipcWriteLock sync.Mutex

	protectLock     sync.Mutex
	protectDone     = make(chan bool, 1)
	findProcessLock sync.Mutex
	findProcessDone = make(chan int, 1) // uid
)

func protectFd(fd uintptr) bool {
	protectLock.Lock()
	defer protectLock.Unlock()

	ipcWriteLock.Lock()
	err := sendProtectRequest(ipcConn, int(fd))
	ipcWriteLock.Unlock()
	if err != nil {
		_ = ipcConn.Close()
		return false
	}

	select {
	case ok := <-protectDone:
		return ok
	case <-time.After(5 * time.Second):
		// A late acknowledgement must never authorize the next descriptor.
		_ = ipcConn.Close()
		return false
	}
}

func main() {
	log("vortexcore native engine starting")
	log(vortexcoreVersion())

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		sig := <-sigChan
		log(fmt.Sprintf("received signal %v, shutting down vortexcore", sig))
		vortexcoreStop()
		os.Exit(0)
	}()

	xraynet.RegisterAndroidProcessFinder(func(network, srcIP string, srcPort uint16, destIP string, destPort uint16) (int, string, string, error) {
		findProcessLock.Lock()
		defer findProcessLock.Unlock()

		if network != "tcp" && network != "udp" {
			return 0, "", "", fmt.Errorf("unsupported network: %s", network)
		}

		ipcWriteLock.Lock()
		_, err := fmt.Fprintf(ipcConn, "find_process %s %s %d %s %d\n", network, srcIP, srcPort, destIP, destPort)
		ipcWriteLock.Unlock()
		if err != nil {
			return 0, "", "", fmt.Errorf("write to ipc conn: %w", err)
		}

		select {
		case result := <-findProcessDone:
			return 0, strconv.Itoa(result), "", nil
		case <-time.After(3 * time.Second):
			return 0, "-1", "", nil
		}
	})

	var err error
	ipcConn, err = net.DialUnix("unix", nil, &net.UnixAddr{Name: os.Getenv("IPC_PATH"), Net: "unix"})
	if err != nil {
		log("Failed to start: dial ipc conn: " + err.Error())
		panic(fmt.Errorf("dial ipc conn: %w", err))
	}

	log("ipc connected")

	tunFd := recvFd()
	log(fmt.Sprintf("tun fd %d", tunFd))

	reportOpenVPNAuthFailure = func() {
		ipcWriteLock.Lock()
		defer ipcWriteLock.Unlock()
		_, _ = ipcConn.Write([]byte("openvpn_auth_failed\n"))
	}

	go func() {
		log("xray starting")
		err := vortexcoreStart(os.Stdin, tunFd)
		_ = os.Stdin.Close()
		if err != nil {
			log("Failed to start: core startup failed")
			os.Exit(1)
		}
		log("xray started")
	}()

	scanner := bufio.NewScanner(ipcConn)

ipcLoop:
	for {
		if !scanner.Scan() {
			if scanner.Err() != nil {
				log("ipc scan error: " + scanner.Err().Error())
			}
			break
		}

		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		splits := strings.Split(line, " ")

		switch splits[0] {
		case "ping":
			ipcWriteLock.Lock()
			_, err := ipcConn.Write([]byte("pong\n"))
			ipcWriteLock.Unlock()
			if err != nil {
				log("ipc write pong error: " + err.Error())
				break ipcLoop
			}

		case "pong":
			// heartbeat acknowledged

		case "protect_ack", "protect_error":
			select {
			case protectDone <- (splits[0] == "protect_ack"):
			default:
			}

		case "stop":
			break ipcLoop

		case "find_process_resp":
			uid := -1
			if len(splits) > 1 {
				if parsed, parseErr := strconv.Atoi(strings.TrimSpace(splits[1])); parseErr == nil {
					uid = parsed
				}
			}
			select {
			case findProcessDone <- uid:
			default:
			}

		case "stats":
			up, down := vortexcoreStats()
			checkUp, checkDown := inboundStats("verifier-in")
			ipcWriteLock.Lock()
			_, err := fmt.Fprintf(ipcConn, "stats_resp %d %d %d %d\n", up, down, checkUp, checkDown)
			ipcWriteLock.Unlock()
			if err != nil {
				log("ipc write stats_resp error: " + err.Error())
				break ipcLoop
			}
		}
	}

	log("stopping vortexcore")
	vortexcoreStop()
}
