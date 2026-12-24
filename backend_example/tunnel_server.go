package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"time"
)

const (
	magic            = 0xC0DEFACE
	tsWindowSec      = 30
	handshakeTimeout = 3 * time.Second
	idleTimeout      = 60 * time.Second
	maxFramePayload  = 1 << 20
	maxTokenLen      = 4096

	defaultMaxConns      = 50000
	defaultMaxConnsPerIP = 8
	nonceTTL             = 2 * tsWindowSec
)

var sharedSecret = []byte("rotate-per-build-secret")
var demoSeed = []byte("example-login-signing-seed--32by") // example key

func demoLoginPub() ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(demoSeed).Public().(ed25519.PublicKey)
}

type FrameKind uint8

const (
	KindRequest   FrameKind = 0x01
	KindResponse  FrameKind = 0x02
	KindPush      FrameKind = 0x03
	KindKeepalive FrameKind = 0x04
	KindClose     FrameKind = 0xFF
)

func encodeFrameHeader(streamID uint32, kind FrameKind, plen uint32) []byte {
	h := make([]byte, 9)
	binary.BigEndian.PutUint32(h[0:4], streamID)
	h[4] = byte(kind)
	binary.BigEndian.PutUint32(h[5:9], plen)
	return h
}

func decodeFrameHeader(h []byte) (streamID uint32, kind FrameKind, plen uint32, ok bool) {
	if len(h) != 9 {
		return 0, 0, 0, false
	}

	plen = binary.BigEndian.Uint32(h[5:9])
	if plen > maxFramePayload {
		return 0, 0, 0, false
	}

	return binary.BigEndian.Uint32(h[0:4]), FrameKind(h[4]), plen, true
}

type sessionToken struct {
	Sub       string `json:"sub"`
	IP        string `json:"ip"`
	BuildHash string `json:"build_hash"`
	Iat       int64  `json:"iat"`
	Exp       int64  `json:"exp"`
}

type signedToken struct {
	Payload   json.RawMessage `json:"p"`
	Signature []byte          `json:"s"`
}

func verifyToken(pub ed25519.PublicKey, raw []byte, ip string, now int64) (*sessionToken, error) {
	var st signedToken
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}

	if !ed25519.Verify(pub, st.Payload, st.Signature) {
		return nil, errors.New("bad token signature")
	}

	var tok sessionToken
	if err := json.Unmarshal(st.Payload, &tok); err != nil {
		return nil, err
	}

	if now < tok.Iat || now > tok.Exp {
		return nil, errors.New("token expired")
	}

	// The token is bound to the client IP, so a token captured on one host cannot be reused from another.
	if tok.IP != ip {
		return nil, errors.New("token ip mismatch")
	}
	return &tok, nil
}

type nonceCache struct {
	mu   sync.Mutex
	seen map[string]int64
}

func newNonceCache() *nonceCache { return &nonceCache{seen: make(map[string]int64)} }

func (n *nonceCache) checkAndAdd(nonce []byte, now int64) bool {
	key := hex.EncodeToString(nonce)
	n.mu.Lock()
	defer n.mu.Unlock()
	if exp, ok := n.seen[key]; ok && exp > now {
		return false
	}

	n.seen[key] = now + nonceTTL
	return true
}

func (n *nonceCache) sweep(now int64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, exp := range n.seen {
		if exp <= now {
			delete(n.seen, k)
		}
	}
}

func (n *nonceCache) runSweeper(ctx context.Context) {
	t := time.NewTicker(time.Duration(tsWindowSec) * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n.sweep(time.Now().Unix())
		}
	}
}

type ServerConfig struct {
	Addr          string
	UseTLS        bool
	TLSConfig     *tls.Config
	MaxConns      int
	MaxConnsPerIP int
	IdleTimeout   time.Duration
	Secret        []byte
	LoginPub      ed25519.PublicKey
}

func (c *ServerConfig) withDefaults() {
	if c.MaxConns == 0 {
		c.MaxConns = defaultMaxConns
	}

	if c.MaxConnsPerIP == 0 {
		c.MaxConnsPerIP = defaultMaxConnsPerIP
	}

	if c.IdleTimeout == 0 {
		c.IdleTimeout = idleTimeout
	}

	if c.Secret == nil {
		c.Secret = sharedSecret
	}

	if c.LoginPub == nil {
		c.LoginPub = demoLoginPub()
	}
}

type conn struct {
	net.Conn
	srv    *Server
	sub    string
	ip     string
	writes sync.Mutex
}

type Server struct {
	cfg    ServerConfig
	nonces *nonceCache

	live sync.Map

	limMu sync.Mutex
	perIP map[string]int
	total int

	connMu sync.Mutex
	conns  map[*conn]struct{}

	framesIn  uint64
	framesOut uint64
}

func NewServer(cfg ServerConfig) *Server {
	cfg.withDefaults()
	return &Server{
		cfg:    cfg,
		nonces: newNonceCache(),
		perIP:  make(map[string]int),
		conns:  make(map[*conn]struct{}),
	}
}

func (s *Server) VoidIfNoTunnel(accountSub string) bool {
	_, ok := s.live.Load(accountSub)
	return !ok
}

func (s *Server) acquire(ip string) bool {
	s.limMu.Lock()
	defer s.limMu.Unlock()
	if s.total >= s.cfg.MaxConns || s.perIP[ip] >= s.cfg.MaxConnsPerIP {
		return false
	}

	s.total++
	s.perIP[ip]++
	return true
}

func (s *Server) release(ip string) {
	s.limMu.Lock()
	defer s.limMu.Unlock()
	s.total--
	if s.perIP[ip] <= 1 {
		delete(s.perIP, ip)
	} else {
		s.perIP[ip]--
	}
}

func (s *Server) track(c *conn)   { s.connMu.Lock(); s.conns[c] = struct{}{}; s.connMu.Unlock() }
func (s *Server) untrack(c *conn) { s.connMu.Lock(); delete(s.conns, c); s.connMu.Unlock() }

func (s *Server) closeAll() {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	for c := range s.conns {
		c.Conn.Close()
	}
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return err
	}

	if s.cfg.UseTLS {
		ln = tls.NewListener(ln, s.cfg.TLSConfig)
	}

	return s.Serve(ctx, ln)
}

func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go s.nonces.runSweeper(ctx)

	go func() {
		<-ctx.Done()
		ln.Close()
		s.closeAll()
	}()

	var wg sync.WaitGroup
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			continue
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			s.handle(raw)
		}()
	}

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		s.closeAll()
		<-done
	}

	return nil
}

func (s *Server) handle(raw net.Conn) {
	defer raw.Close()
	if tcp, ok := netUnderlyingTCP(raw); ok {
		tcp.SetNoDelay(true)
	}
	ip, _, _ := net.SplitHostPort(raw.RemoteAddr().String())

	if !s.acquire(ip) {
		return
	}
	defer s.release(ip)

	raw.SetDeadline(time.Now().Add(handshakeTimeout))
	c, err := s.doHandshake(raw, ip)
	if err != nil {
		return
	}
	raw.SetDeadline(time.Time{})

	s.track(c)
	defer s.untrack(c)

	s.live.Store(c.sub, c)
	log.Printf("tunnel up: sub=%s ip=%s", c.sub, c.ip)
	defer func() {
		s.live.Delete(c.sub)
		log.Printf("tunnel down: sub=%s", c.sub)
	}()

	s.pump(c)
}

func (s *Server) doHandshake(c net.Conn, ip string) (*conn, error) {
	hello := make([]byte, 60)
	if _, err := io.ReadFull(c, hello); err != nil {
		return nil, err
	}

	if binary.BigEndian.Uint32(hello[0:4]) != magic {
		return nil, errors.New("bad magic")
	}

	ts := int64(binary.BigEndian.Uint64(hello[4:12]))
	now := time.Now().Unix()
	if abs(now-ts) > tsWindowSec {
		return nil, errors.New("stale timestamp")
	}

	nonce := hello[12:28]
	mac := hmacSHA256(s.cfg.Secret, hello[4:28])
	if subtle.ConstantTimeCompare(mac, hello[28:60]) != 1 {
		return nil, errors.New("bad hello hmac")
	}

	if !s.nonces.checkAndAdd(nonce, now) {
		return nil, errors.New("replayed nonce")
	}

	serverNonce := make([]byte, 16)
	if _, err := rand.Read(serverNonce); err != nil {
		return nil, err
	}

	if _, err := c.Write(serverNonce); err != nil {
		return nil, err
	}

	resp := make([]byte, 32)
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, err
	}

	expect := hmacSHA256(s.cfg.Secret, serverNonce)
	if subtle.ConstantTimeCompare(expect, resp) != 1 {
		return nil, errors.New("bad challenge response")
	}

	var lenBuf [4]byte
	if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
		return nil, err
	}

	tlen := binary.BigEndian.Uint32(lenBuf[:])
	if tlen == 0 || tlen > maxTokenLen {
		return nil, errors.New("bad token length")
	}

	tokBytes := make([]byte, tlen)
	if _, err := io.ReadFull(c, tokBytes); err != nil {
		return nil, err
	}

	tok, err := verifyToken(s.cfg.LoginPub, tokBytes, ip, time.Now().Unix())
	if err != nil {
		c.Write([]byte{0x01})
		return nil, err
	}

	if _, err := c.Write([]byte{0x00}); err != nil {
		return nil, err
	}

	return &conn{Conn: c, srv: s, sub: tok.Sub, ip: ip}, nil
}

func (s *Server) pump(c *conn) {
	hdr := make([]byte, 9)
	for {
		c.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}

		streamID, kind, plen, ok := decodeFrameHeader(hdr)
		if !ok {
			return
		}

		payload := make([]byte, plen)
		if plen > 0 {
			if _, err := io.ReadFull(c, payload); err != nil {
				return
			}
		}
		atomic.AddUint64(&s.framesIn, 1)

		switch kind {
		case KindKeepalive, KindPush:
			if streamID == KindKeepaliveStream {
				c.writeFrame(0, KindKeepalive, nil)
			}
		case KindRequest:
			s.route(c, streamID, payload)
		default:
		}
	}
}

const KindKeepaliveStream = 0

func (s *Server) route(c *conn, streamID uint32, payload []byte) {
	var req struct {
		Op string          `json:"op"`
		Rp json.RawMessage `json:"rp"`
	}

	if err := json.Unmarshal(payload, &req); err != nil {
		c.writeJSON(streamID, KindResponse, map[string]any{"err": "bad_request"})
		return
	}

	switch req.Op {
	case "mm.find":
		c.writeJSON(streamID, KindResponse, map[string]any{"queued": true, "eta_s": 12})
	case "inventory.get":
		c.writeJSON(streamID, KindResponse, map[string]any{"items": []string{"ak47_redline", "awp_asiimov"}})
	case "profile.get":
		c.writeJSON(streamID, KindResponse, map[string]any{"sub": c.sub, "rank": 14})
	default:
		c.writeJSON(streamID, KindResponse, map[string]any{"err": "unknown_op"})
	}
}

func (c *conn) writeFrame(streamID uint32, kind FrameKind, payload []byte) {
	hdr := encodeFrameHeader(streamID, kind, uint32(len(payload)))
	c.writes.Lock()
	defer c.writes.Unlock()
	if _, err := c.Write(hdr); err != nil {
		return
	}

	if len(payload) > 0 {
		if _, err := c.Write(payload); err != nil {
			return
		}
	}

	atomic.AddUint64(&c.srv.framesOut, 1)
}

func (c *conn) writeJSON(streamID uint32, kind FrameKind, v any) {
	b, _ := json.Marshal(v)
	c.writeFrame(streamID, kind, b)
}

func genSelfSigned() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}

	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "reborn-tunnel-example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}

	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return tls.X509KeyPair(certPEM, keyPEM)
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func abs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

func netUnderlyingTCP(c net.Conn) (*net.TCPConn, bool) {
	switch v := c.(type) {
	case *net.TCPConn:
		return v, true
	case *tls.Conn:
		if tcp, ok := v.NetConn().(*net.TCPConn); ok {
			return tcp, true
		}
	}

	return nil, false
}

func main() {
	addr := flag.String("addr", ":8777", "listen address")
	plain := flag.Bool("plain", false, "listen without TLS (for the bundled smoke client)")
	flag.Parse()

	cfg := ServerConfig{
		Addr:     *addr,
		UseTLS:   !*plain,
		Secret:   sharedSecret,
		LoginPub: demoLoginPub(),
	}

	if cfg.UseTLS {
		cert, err := genSelfSigned()
		if err != nil {
			log.Fatal(err)
		}

		cfg.TLSConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
	}

	srv := NewServer(cfg)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	mode := "TLS"
	if *plain {
		mode = "plaintext"
	}

	log.Printf("tunnel listening on %s (%s)", *addr, mode)
	if err := srv.ListenAndServe(ctx); err != nil {
		log.Fatal(err)
	}

	log.Println("shutdown complete")
}
