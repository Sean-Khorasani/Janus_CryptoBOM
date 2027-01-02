package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/janus-cbom/janus/server/internal/store"
)

type testSSHServer struct {
	addr       string
	port       int
	hostSigner ssh.Signer
	mu         sync.Mutex
	received   []string
}

func startTestSSHServer(t *testing.T, password string, clientPub ssh.PublicKey, output string) *testSSHServer {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	serverCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "scan" && string(pass) == password {
				return nil, nil
			}
			return nil, errors.New("password rejected")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == "scan" && clientPub != nil && bytes.Equal(key.Marshal(), clientPub.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("key rejected")
		},
	}
	serverCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	srv := &testSSHServer{addr: ln.Addr().String(), hostSigner: hostSigner}
	_, portStr, err := net.SplitHostPort(srv.addr)
	if err != nil {
		t.Fatal(err)
	}
	srv.port, err = strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, chans, reqs, err := ssh.NewServerConn(conn, serverCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newChannel := range chans {
					if newChannel.ChannelType() != "session" {
						_ = newChannel.Reject(ssh.UnknownChannelType, "unknown channel type")
						continue
					}
					ch, requests, err := newChannel.Accept()
					if err != nil {
						continue
					}
					go func(ch ssh.Channel, requests <-chan *ssh.Request) {
						defer ch.Close()
						for req := range requests {
							if req.Type != "exec" {
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
								continue
							}
							var payload struct{ Command string }
							if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
								_ = req.Reply(false, nil)
								continue
							}
							srv.mu.Lock()
							srv.received = append(srv.received, payload.Command)
							srv.mu.Unlock()
							_ = req.Reply(true, nil)
							_, _ = ch.Write([]byte(output))
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
							return
						}
					}(ch, requests)
				}
			}(conn)
		}
	}()
	return srv
}

func TestSSHAgentlessRunnerPasswordKeyAndFailures(t *testing.T) {
	password := strings.Join([]string{"ssh", "test", "pw"}, "-")
	srv := startTestSSHServer(t, password, nil, "hostname=unit-test\nopenssl=OpenSSL test\n")
	fp := ssh.FingerprintSHA256(srv.hostSigner.PublicKey())
	target := &store.AgentlessTarget{
		Address: "127.0.0.1", Port: srv.port, Protocol: "ssh", HostKeyFingerprint: fp,
	}
	cred := &store.AgentlessCredential{AuthType: "ssh_password", Username: "scan"}
	ctx := context.Background()

	out, err := sshAgentlessRunner{}.Run(ctx, target, cred, password, "")
	if err != nil {
		t.Fatalf("password ssh run: %v", err)
	}
	if !strings.Contains(out, "hostname=unit-test") || !strings.Contains(out, "openssl=OpenSSL test") {
		t.Fatalf("ssh output = %q", out)
	}
	srv.mu.Lock()
	if len(srv.received) != 1 || srv.received[0] != agentlessInventoryScript {
		t.Fatalf("remote command = %q", srv.received)
	}
	if strings.Contains(srv.received[0], password) {
		t.Fatal("remote command contains credential")
	}
	srv.mu.Unlock()

	// Hex fingerprint form is accepted too.
	sum := sha256.Sum256(srv.hostSigner.PublicKey().Marshal())
	hexTarget := *target
	hexTarget.HostKeyFingerprint = strings.ToUpper(hex.EncodeToString(sum[:]))
	if _, err := (sshAgentlessRunner{}).Run(ctx, &hexTarget, cred, password, ""); err != nil {
		t.Fatalf("hex fingerprint ssh run: %v", err)
	}

	// Wrong pinned fingerprint fails the handshake.
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherSigner, _ := ssh.NewSignerFromKey(otherPriv)
	badFP := *target
	badFP.HostKeyFingerprint = ssh.FingerprintSHA256(otherSigner.PublicKey())
	if _, err := (sshAgentlessRunner{}).Run(ctx, &badFP, cred, password, ""); err == nil || !strings.Contains(err.Error(), "host key fingerprint mismatch") {
		t.Fatalf("fingerprint mismatch err = %v", err)
	}

	// Wrong password is rejected without exposing the secret in the error.
	wrongPassword := strings.Join([]string{"wrong", "secret", "value"}, "-")
	if _, err := (sshAgentlessRunner{}).Run(ctx, target, cred, wrongPassword, ""); err == nil || strings.Contains(err.Error(), wrongPassword) {
		t.Fatalf("wrong password err = %v", err)
	}

	// Missing pinned fingerprint / unsupported auth types fail closed.
	noFP := *target
	noFP.HostKeyFingerprint = ""
	if _, err := (sshAgentlessRunner{}).Run(ctx, &noFP, cred, password, ""); err == nil || !strings.Contains(err.Error(), "pinned host key fingerprint") {
		t.Fatalf("missing fingerprint err = %v", err)
	}
	badCred := &store.AgentlessCredential{AuthType: "telnet", Username: "scan"}
	if _, err := (sshAgentlessRunner{}).Run(ctx, target, badCred, password, ""); err == nil || !strings.Contains(err.Error(), "unsupported auth_type") {
		t.Fatalf("unsupported auth err = %v", err)
	}
	if _, err := (sshAgentlessRunner{}).Run(ctx, target, cred, "", ""); err == nil || !strings.Contains(err.Error(), "empty ssh password") {
		t.Fatalf("empty password err = %v", err)
	}

	// Private key authentication runs the same read-only probe.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	keyServer := startTestSSHServer(t, "", clientPub, "hostname=key-host\n")
	block, err := ssh.MarshalPrivateKey(priv, "client")
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(block))
	keyTarget := &store.AgentlessTarget{
		Address: "127.0.0.1", Port: keyServer.port, Protocol: "ssh",
		HostKeyFingerprint: ssh.FingerprintSHA256(keyServer.hostSigner.PublicKey()),
	}
	keyCred := &store.AgentlessCredential{AuthType: "ssh_private_key", Username: "scan"}
	keyOut, err := (sshAgentlessRunner{}).Run(ctx, keyTarget, keyCred, keyPEM, "")
	if err != nil || !strings.Contains(keyOut, "hostname=key-host") {
		t.Fatalf("key ssh run out=%q err=%v", keyOut, err)
	}
	if _, err := (sshAgentlessRunner{}).Run(ctx, keyTarget, keyCred, "not-a-key", ""); err == nil || !strings.Contains(err.Error(), "parse ssh private key") {
		t.Fatalf("bad key err = %v", err)
	}

	// Host key callback rejects mismatched keys and caps output.
	if hostKeyFingerprintMatches(srv.hostSigner.PublicKey(), "SHA256:wrong") {
		t.Fatal("fingerprint helper accepted wrong fingerprint")
	}
	if !hostKeyFingerprintMatches(srv.hostSigner.PublicKey(), fp) {
		t.Fatal("fingerprint helper rejected correct SHA256 fingerprint")
	}
	if !hostKeyFingerprintMatches(srv.hostSigner.PublicKey(), hex.EncodeToString(sum[:])) {
		t.Fatal("fingerprint helper rejected hex fingerprint")
	}
	bigOutput := strings.Repeat("a", maxAgentlessOutputBytes+1024)
	bigServer := startTestSSHServer(t, password, nil, bigOutput)
	bigTarget := &store.AgentlessTarget{
		Address: "127.0.0.1", Port: bigServer.port, Protocol: "ssh",
		HostKeyFingerprint: ssh.FingerprintSHA256(bigServer.hostSigner.PublicKey()),
	}
	capped, err := (sshAgentlessRunner{}).Run(ctx, bigTarget, cred, password, "")
	if err != nil {
		t.Fatalf("capped run err = %v", err)
	}
	if len(capped) > maxAgentlessOutputBytes+128 || !strings.Contains(capped, "output truncated") {
		t.Fatalf("capped output len=%d truncated=%t", len(capped), strings.Contains(capped, "output truncated"))
	}
}

func TestCappedBufferTruncatesAndHandlesConcurrentWrites(t *testing.T) {
	buf := &cappedBuffer{limit: 5}
	n, err := buf.Write([]byte("helloworld"))
	if err != nil || n != 10 {
		t.Fatalf("write n=%d err=%v", n, err)
	}
	if got := buf.String(); !strings.HasPrefix(got, "hello\n") || !strings.Contains(got, "truncated at 5 bytes") || strings.Contains(got, "world") {
		t.Fatalf("capped output = %q", got)
	}
	concurrent := &cappedBuffer{limit: 100}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, _ = concurrent.Write([]byte("chunk"))
			}
		}()
	}
	wg.Wait()
	if !strings.Contains(concurrent.String(), "truncated at 100 bytes") {
		t.Fatal("concurrent capped buffer did not report truncation")
	}
}
