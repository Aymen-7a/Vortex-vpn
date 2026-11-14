package main

/*
#include <jni.h>
*/
import "C"

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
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

func ipcFd() int {
	ipcfile, err := ipcConn.File()
	if err != nil || ipcfile == nil {
		return -1
	}
	return int(ipcfile.Fd())
}

// secureWipeAndDeleteConfig overwrites the ephemeral config.json file with zeros before unlinking it.
func secureWipeAndDeleteConfig(path string) {
	if path == "" {
		return
	}
	if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
		size := info.Size()
		if size > 0 && size <= 16*1024*1024 {
			if f, err := os.OpenFile(path, os.O_WRONLY, 0600); err == nil {
				zeros := make([]byte, 4096)
				var written int64
				for written < size {
					chunk := size - written
					if chunk > int64(len(zeros)) {
						chunk = int64(len(zeros))
					}
					n, wErr := f.Write(zeros[:chunk])
					if n > 0 {
						written += int64(n)
					}
					if wErr != nil {
						break
					}
				}
				_ = f.Sync()
				_ = f.Close()
			}
		}
	}
	_ = os.Remove(path)
}

func recvFd() int {
	buffer := syscall.CmsgSpace(1 * 4)
	buf := make([]byte, buffer)
	_, _, _, _, err := syscall.Recvmsg(ipcFd(), nil, buf, 0)
	if err != nil {
		panic(fmt.Errorf("recv from ipc conn: %w", err))
	}

	msgs, err := syscall.ParseSocketControlMessage(buf)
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
	protectDone     = make(chan int, 1)
	findProcessLock sync.Mutex
	findProcessDone = make(chan int, 1) // uid
)

func protectFd(fd uintptr) {
	protectLock.Lock()
	defer protectLock.Unlock()

	sockFd := ipcFd()
	if sockFd < 0 {
		return
	}

	ipcWriteLock.Lock()
	rights := syscall.UnixRights(int(fd))
	err := syscall.Sendmsg(sockFd, []byte("protect\n"), rights, nil, 0)
	ipcWriteLock.Unlock()
	if err != nil {
		log(fmt.Sprintf("protectFd %d send error: %v", fd, err))
		return
	}

	select {
	case <-protectDone:
	case <-time.After(5 * time.Second):
		log(fmt.Sprintf("protectFd %d ack timeout", fd))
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

	configPath := filepath.Join(os.Getenv("XRAY_LOCATION_ASSET"), "config.json")
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		log("Failed to start: read config.json: " + err.Error())
		panic(fmt.Errorf("read config.json: %w", err))
	}
	configStr := string(configBytes)
	for i := range configBytes {
		configBytes[i] = 0
	}
	// Immediately wipe and unlink config.json from disk as soon as it is read into memory
	secureWipeAndDeleteConfig(configPath)

	ipcConn, err = net.DialUnix("unix", nil, &net.UnixAddr{Name: os.Getenv("IPC_PATH"), Net: "unix"})
	if err != nil {
		log("Failed to start: dial ipc conn: " + err.Error())
		panic(fmt.Errorf("dial ipc conn: %w", err))
	}

	log("ipc connected")

	tunFd := recvFd()
	log(fmt.Sprintf("tun fd %d", tunFd))

	go func() {
		log("xray starting")
		err := vortexcoreStart(configStr, tunFd)
		configStr = ""
		if err != nil {
			log("Failed to start: " + err.Error())
			panic(fmt.Errorf("start vortexcore: %w", err))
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

		case "protect_ack":
			select {
			case protectDone <- 1:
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
			ipcWriteLock.Lock()
			_, err := fmt.Fprintf(ipcConn, "stats_resp %d %d\n", up, down)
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
