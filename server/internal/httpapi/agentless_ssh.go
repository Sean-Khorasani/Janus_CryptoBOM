package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	maxAgentlessOutputBytes = 64 * 1024
	agentlessDialTimeout    = 10 * time.Second
	agentlessJobTimeout     = 45 * time.Second
)

// agentlessInventoryScript is a fixed read-only POSIX inventory probe. No
// target or credential input is interpolated into the remote command.
const agentlessInventoryScript = `echo "hostname=$(hostname 2>/dev/null || true)"
echo "os=$( (grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release 2>/dev/null | tr '\n' ';') || uname -srm )"
echo "kernel=$(uname -srm 2>/dev/null || true)"
echo "openssl=$(openssl version 2>/dev/null || echo unavailable)"
echo "ssh=$(ssh -V 2>&1 || true)"
echo "tls_certs=$(ls /etc/ssl/certs 2>/dev/null | wc -l)"
`

type agentlessRunner interface {
	Run(ctx context.Context, target *store.AgentlessTarget, cred *store.AgentlessCredential, secret, passphrase string) (string, error)
}

type sshAgentlessRunner struct{}

type cappedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	remaining := c.limit - c.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			_, _ = c.buf.Write(p[:remaining])
			c.truncated = true
		} else {
			_, _ = c.buf.Write(p)
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.buf.String()
	if c.truncated {
		out += "\n[output truncated at " + strconv.Itoa(c.limit) + " bytes]\n"
	}
	return out
}

func hostKeyFingerprintMatches(key ssh.PublicKey, want string) bool {
	want = strings.TrimSpace(want)
	if want == "" || key == nil {
		return false
	}
	if strings.HasPrefix(want, "SHA256:") {
		return subtle.ConstantTimeCompare([]byte(ssh.FingerprintSHA256(key)), []byte(want)) == 1
	}
	sum := sha256.Sum256(key.Marshal())
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(strings.ToLower(want))) == 1
}

func agentlessSSHAuthMethods(cred *store.AgentlessCredential, secret, passphrase string) ([]ssh.AuthMethod, error) {
	switch cred.AuthType {
	case "ssh_password":
		if secret == "" {
			return nil, errors.New("empty ssh password")
		}
		return []ssh.AuthMethod{ssh.Password(secret)}, nil
	case "ssh_private_key":
		var (
			signer ssh.Signer
			err    error
		)
		if passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(secret), []byte(passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(secret))
		}
		if err != nil {
			return nil, fmt.Errorf("parse ssh private key: %w", err)
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	default:
		return nil, fmt.Errorf("unsupported auth_type %q", cred.AuthType)
	}
}

// Run connects to the target over SSH, verifies the pinned host key
// fingerprint, authenticates with the decrypted credential and captures the
// bounded output of the fixed read-only inventory probe.
func (sshAgentlessRunner) Run(ctx context.Context, target *store.AgentlessTarget, cred *store.AgentlessCredential, secret, passphrase string) (string, error) {
	if target == nil || cred == nil {
		return "", errors.New("target or credential missing")
	}
	fingerprint := strings.TrimSpace(target.HostKeyFingerprint)
	if fingerprint == "" {
		return "", errors.New("target has no pinned host key fingerprint")
	}
	methods, err := agentlessSSHAuthMethods(cred, secret, passphrase)
	if err != nil {
		return "", err
	}
	address := net.JoinHostPort(target.Address, strconv.Itoa(target.Port))
	config := &ssh.ClientConfig{
		User: cred.Username,
		Auth: methods,
		HostKeyCallback: func(hostname string, _ net.Addr, key ssh.PublicKey) error {
			if !hostKeyFingerprintMatches(key, fingerprint) {
				return fmt.Errorf("host key fingerprint mismatch for %s", hostname)
			}
			return nil
		},
		Timeout: agentlessDialTimeout,
	}
	conn, err := (&net.Dialer{Timeout: agentlessDialTimeout}).DialContext(ctx, "tcp", address)
	if err != nil {
		return "", fmt.Errorf("connect %s: %w", address, err)
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	clientConn, chans, reqs, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		return "", fmt.Errorf("ssh handshake with %s: %w", address, err)
	}
	client := ssh.NewClient(clientConn, chans, reqs)
	defer func() { _ = client.Close() }()
	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("open ssh session: %w", err)
	}
	defer func() { _ = session.Close() }()
	output := &cappedBuffer{limit: maxAgentlessOutputBytes}
	session.Stdout = output
	session.Stderr = output
	if err := session.Run(agentlessInventoryScript); err != nil {
		return output.String(), fmt.Errorf("remote inventory command failed: %w", err)
	}
	return output.String(), nil
}
