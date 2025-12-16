package proxy

import (
	"fmt"
	"net"
	"syscall"

	"github.com/sirupsen/logrus"
)

// PeerCredentials holds the credentials of a peer process
type PeerCredentials struct {
	PID int32
	UID int32
	GID int32
}

// GetPeerCredentials extracts the credentials of the process on the other end
// of a TCP connection. For transparent proxies, SO_PEERCRED doesn't work reliably
// on iptables-redirected connections, so we fall back to /proc filesystem lookup.
func GetPeerCredentials(conn net.Conn, logger logrus.FieldLogger) (*PeerCredentials, error) {
	// Get the underlying file descriptor
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		// For non-TCP connections, we can't get credentials
		return nil, fmt.Errorf("connection is not a TCP connection")
	}

	// Try SO_PEERCRED first (fast path, works for Unix sockets and some local TCP)
	rawConn, err := tcpConn.SyscallConn()
	if err == nil {
		var cred *syscall.Ucred
		var credErr error

		err = rawConn.Control(func(fd uintptr) {
			cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		})

		// If SO_PEERCRED worked and returned valid credentials, use them
		if err == nil && credErr == nil && cred != nil {
			// Check for invalid values (uid/gid = -1 means credentials not available)
			if cred.Uid != ^uint32(0) && cred.Gid != ^uint32(0) {
				logger.WithFields(logrus.Fields{
					"pid": cred.Pid,
					"uid": cred.Uid,
					"gid": cred.Gid,
				}).Debug("SO_PEERCRED extracted successfully")
				return &PeerCredentials{
					PID: cred.Pid,
					UID: int32(cred.Uid),
					GID: int32(cred.Gid),
				}, nil
			}
			logger.WithFields(logrus.Fields{
				"pid": cred.Pid,
				"uid": cred.Uid,
				"gid": cred.Gid,
			}).Debug("SO_PEERCRED returned invalid credentials, falling back to /proc lookup")
		}
	}

	// SO_PEERCRED didn't work, fall back to /proc filesystem lookup
	// This is the standard approach for transparent proxies on Linux
	logger.Debug("Using /proc filesystem to determine socket ownership")
	return GetPeerCredentialsFromProc(conn, logger)
}
