// +build linux

package proxy

import (
	"bufio"
	"fmt"
	"io/ioutil"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/sirupsen/logrus"
)

// GetPeerCredentialsFromProc extracts credentials by looking up socket ownership in /proc
// This is the standard approach for transparent proxies on Linux
func GetPeerCredentialsFromProc(conn net.Conn, logger logrus.FieldLogger) (*PeerCredentials, error) {
	// Get the connection addresses from proxy's perspective
	proxyLocalAddr := conn.LocalAddr().(*net.TCPAddr)   // 127.0.0.1:15001 (proxy listening address)
	proxyRemoteAddr := conn.RemoteAddr().(*net.TCPAddr) // 172.18.0.2:XXXXX (client's address)

	logger.WithFields(logrus.Fields{
		"proxy_local":  proxyLocalAddr.String(),
		"proxy_remote": proxyRemoteAddr.String(),
	}).Debug("Looking up socket ownership in /proc")

	// Get the original destination before iptables REDIRECT
	// This is the key to finding the client's socket in /proc/net/tcp
	origDst, err := getOriginalDestination(conn)
	if err != nil {
		logger.Warnf("Failed to get original destination: %v", err)
		// Fall back to searching for the proxy's accepted socket
		// This won't give us the client's UID, but it's better than nothing
		origDst = proxyLocalAddr
	}

	logger.WithField("original_destination", origDst.String()).Debug("Original destination before iptables")

	// The client's socket shows:
	// - Local: proxyRemoteAddr (172.18.0.2:XXXXX - client's address)
	// - Remote: origDst (original destination like httpbin.org:443)
	// Search for this socket in /proc/net/tcp
	inode, uid, err := findSocketInodeAndUID(proxyRemoteAddr, origDst, logger)
	if err != nil {
		return nil, fmt.Errorf("failed to find socket: %w", err)
	}

	logger.WithFields(logrus.Fields{
		"inode": inode,
		"uid":   uid,
	}).Debug("Found socket in /proc/net/tcp")

	// Try to find the process that owns this socket (for PID and GID)
	// This may fail if the process has moved on or the FD is closed, which is okay
	// because SPIRE primarily uses UID for workload attestation
	pid, err := findProcessBySocketInode(inode, logger)
	gid := 0 // Default GID if we can't find the process

	if err != nil {
		logger.Debugf("Could not find process for socket inode (this is normal): %v", err)
		// Use UID to lookup GID from /etc/passwd as fallback
		// For most cases, SPIRE workload selectors only use UID anyway
		pid = 0 // Use 0 as placeholder PID
	} else {
		logger.WithField("pid", pid).Debug("Found owning process")

		// Get GID from /proc/<pid>/status
		_, gidFromProc, err := getProcessCredentials(pid)
		if err != nil {
			logger.Warnf("Failed to get GID from /proc/%d/status: %v", pid, err)
		} else {
			gid = gidFromProc
		}
	}

	logger.WithFields(logrus.Fields{
		"pid": pid,
		"uid": uid,
		"gid": gid,
	}).Info("Successfully extracted credentials from /proc")

	return &PeerCredentials{
		PID: int32(pid),
		UID: int32(uid),
		GID: int32(gid),
	}, nil
}

// getOriginalDestination retrieves the original destination address before iptables REDIRECT
// This uses the SO_ORIGINAL_DST socket option, which is the standard way to get the
// original destination in transparent proxy setups
func getOriginalDestination(conn net.Conn) (*net.TCPAddr, error) {
	// Get the underlying TCP connection
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return nil, fmt.Errorf("connection is not a TCP connection")
	}

	// Get the raw file descriptor
	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("failed to get raw connection: %w", err)
	}

	var addr *net.TCPAddr
	var sockoptErr error

	// Access the file descriptor to call getsockopt
	err = rawConn.Control(func(fd uintptr) {
		// SO_ORIGINAL_DST = 80 for IPv4
		const SO_ORIGINAL_DST = 80

		// Get the original destination address
		// For IPv4, this returns a sockaddr_in structure (16 bytes)
		var sockaddr syscall.RawSockaddrInet4
		sockaddrLen := uint32(syscall.SizeofSockaddrInet4)

		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			syscall.IPPROTO_IP,
			SO_ORIGINAL_DST,
			uintptr(unsafe.Pointer(&sockaddr)),
			uintptr(unsafe.Pointer(&sockaddrLen)),
			0,
		)

		if errno != 0 {
			sockoptErr = fmt.Errorf("getsockopt SO_ORIGINAL_DST failed: %v", errno)
			return
		}

		// Convert sockaddr to net.TCPAddr
		ip := net.IPv4(sockaddr.Addr[0], sockaddr.Addr[1], sockaddr.Addr[2], sockaddr.Addr[3])
		// Port is in network byte order (big-endian)
		port := int(sockaddr.Port>>8) | int(sockaddr.Port&0xff)<<8
		addr = &net.TCPAddr{
			IP:   ip,
			Port: port,
		}
	})

	if err != nil {
		return nil, fmt.Errorf("failed to access raw connection: %w", err)
	}
	if sockoptErr != nil {
		return nil, sockoptErr
	}

	return addr, nil
}

// findSocketInodeAndUID searches /proc/net/tcp for the socket and returns both inode and UID
func findSocketInodeAndUID(localAddr, remoteAddr *net.TCPAddr, logger logrus.FieldLogger) (uint64, int, error) {
	// Convert addresses to hex format used in /proc/net/tcp
	localHex := formatAddrForProc(localAddr)
	remoteHex := formatAddrForProc(remoteAddr)

	logger.WithFields(logrus.Fields{
		"local_hex":  localHex,
		"remote_hex": remoteHex,
	}).Debug("Searching /proc/net/tcp")

	// Open /proc/net/tcp
	file, err := os.Open("/proc/net/tcp")
	if err != nil {
		return 0, 0, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	// Skip header line
	scanner.Scan()

	lineCount := 0
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}

		lineCount++
		// Format: sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode
		localAddrField := fields[1]
		remoteAddrField := fields[2]
		uidStr := fields[7]
		inodeStr := fields[9]

		// Log first 5 entries for debugging
		if lineCount <= 5 {
			logger.WithFields(logrus.Fields{
				"local":  localAddrField,
				"remote": remoteAddrField,
				"uid":    uidStr,
				"inode":  inodeStr,
			}).Debug("Scanned /proc/net/tcp entry")
		}

		// Match both local and remote addresses
		if localAddrField == localHex && remoteAddrField == remoteHex {
			inode, err := strconv.ParseUint(inodeStr, 10, 64)
			if err != nil {
				return 0, 0, fmt.Errorf("failed to parse inode: %w", err)
			}
			uid, err := strconv.Atoi(uidStr)
			if err != nil {
				return 0, 0, fmt.Errorf("failed to parse UID: %w", err)
			}
			logger.WithFields(logrus.Fields{
				"local":  localAddrField,
				"remote": remoteAddrField,
				"uid":    uid,
				"inode":  inode,
			}).Info("FOUND matching socket in /proc/net/tcp")
			return inode, uid, nil
		}
	}

	logger.WithFields(logrus.Fields{
		"searched_local":  localHex,
		"searched_remote": remoteHex,
		"lines_scanned":   lineCount,
	}).Error("Socket NOT found in /proc/net/tcp")
	return 0, 0, fmt.Errorf("socket not found in /proc/net/tcp")
}

// findSocketInode searches /proc/net/tcp for the socket and returns its inode
func findSocketInode(localAddr, remoteAddr *net.TCPAddr, logger logrus.FieldLogger) (uint64, error) {
	// Convert addresses to hex format used in /proc/net/tcp
	localHex := formatAddrForProc(localAddr)
	remoteHex := formatAddrForProc(remoteAddr)

	logger.WithFields(logrus.Fields{
		"local_hex":  localHex,
		"remote_hex": remoteHex,
	}).Debug("Searching /proc/net/tcp")

	// Open /proc/net/tcp
	file, err := os.Open("/proc/net/tcp")
	if err != nil {
		return 0, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	// Skip header line
	scanner.Scan()

	lineCount := 0
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}

		lineCount++
		// Format: sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode
		localAddrField := fields[1]
		remoteAddrField := fields[2]
		inodeStr := fields[9]
		uidStr := fields[7]

		// Log first 5 entries for debugging
		if lineCount <= 5 {
			logger.WithFields(logrus.Fields{
				"local":  localAddrField,
				"remote": remoteAddrField,
				"uid":    uidStr,
				"inode":  inodeStr,
			}).Debug("Scanned /proc/net/tcp entry")
		}

		// Match both local and remote addresses
		if localAddrField == localHex && remoteAddrField == remoteHex {
			inode, err := strconv.ParseUint(inodeStr, 10, 64)
			if err != nil {
				return 0, fmt.Errorf("failed to parse inode: %w", err)
			}
			logger.WithFields(logrus.Fields{
				"local":  localAddrField,
				"remote": remoteAddrField,
				"uid":    uidStr,
				"inode":  inode,
			}).Info("FOUND matching socket in /proc/net/tcp")
			return inode, nil
		}
	}

	logger.WithFields(logrus.Fields{
		"searched_local":  localHex,
		"searched_remote": remoteHex,
		"lines_scanned":   lineCount,
	}).Error("Socket NOT found in /proc/net/tcp")
	return 0, fmt.Errorf("socket not found in /proc/net/tcp")
}

// formatAddrForProc formats a TCP address as it appears in /proc/net/tcp
// Format: XXXXXXXX:XXXX (hex IP:hex port)
func formatAddrForProc(addr *net.TCPAddr) string {
	ip := addr.IP.To4()
	if ip == nil {
		// IPv6 - for now we only support IPv4
		return ""
	}

	// /proc/net/tcp shows IP in little-endian hex
	ipHex := fmt.Sprintf("%02X%02X%02X%02X", ip[3], ip[2], ip[1], ip[0])
	portHex := fmt.Sprintf("%04X", addr.Port)

	return ipHex + ":" + portHex
}

// findProcessBySocketInode searches /proc/*/fd/* for the socket inode
func findProcessBySocketInode(inode uint64, logger logrus.FieldLogger) (int, error) {
	// Iterate through /proc/*/fd/*
	procDirs, err := ioutil.ReadDir("/proc")
	if err != nil {
		return 0, err
	}

	socketTarget := fmt.Sprintf("socket:[%d]", inode)

	for _, procDir := range procDirs {
		// Skip non-numeric entries (only process directories are numeric)
		pid, err := strconv.Atoi(procDir.Name())
		if err != nil {
			continue
		}

		// Check if this process has a matching socket
		fdDir := fmt.Sprintf("/proc/%d/fd", pid)
		fds, err := ioutil.ReadDir(fdDir)
		if err != nil {
			// Process might have exited or we don't have permission
			continue
		}

		for _, fd := range fds {
			fdPath := fmt.Sprintf("%s/%s", fdDir, fd.Name())
			target, err := os.Readlink(fdPath)
			if err != nil {
				continue
			}

			if target == socketTarget {
				return pid, nil
			}
		}
	}

	return 0, fmt.Errorf("no process found with socket inode %d", inode)
}

// getProcessCredentials reads UID and GID from /proc/<pid>/status
func getProcessCredentials(pid int) (uid, gid int, err error) {
	statusPath := fmt.Sprintf("/proc/%d/status", pid)
	content, err := ioutil.ReadFile(statusPath)
	if err != nil {
		return 0, 0, err
	}

	lines := strings.Split(string(content), "\n")
	uidFound := false
	gidFound := false

	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}

		switch fields[0] {
		case "Uid:":
			// Uid: Real, Effective, Saved, Filesystem
			// We want the effective UID (field[2])
			if len(fields) >= 3 {
				uid, err = strconv.Atoi(fields[2])
				if err != nil {
					return 0, 0, fmt.Errorf("failed to parse UID: %w", err)
				}
				uidFound = true
			}
		case "Gid:":
			// Gid: Real, Effective, Saved, Filesystem
			// We want the effective GID (field[2])
			if len(fields) >= 3 {
				gid, err = strconv.Atoi(fields[2])
				if err != nil {
					return 0, 0, fmt.Errorf("failed to parse GID: %w", err)
				}
				gidFound = true
			}
		}

		if uidFound && gidFound {
			break
		}
	}

	if !uidFound || !gidFound {
		return 0, 0, fmt.Errorf("could not find UID/GID in /proc/%d/status", pid)
	}

	return uid, gid, nil
}
