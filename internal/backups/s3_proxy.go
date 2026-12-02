package backups

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

var errProxyBlocked = errors.New("blocked by S3 destination policy")

// startS3ValidatingProxy starts an ephemeral loopback HTTP/CONNECT proxy that
// resolves every target hostname through validateRemoteHost at dial time and
// connects directly to the validated IP. Passing this proxy to restic via
// HTTP_PROXY/HTTPS_PROXY closes the DNS-rebinding TOCTOU gap for S3 targets
// while preserving TLS SNI and certificate verification.
func startS3ValidatingProxy(isAdmin bool) (proxyURL string, cleanup func(), err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", func() {}, err
	}

	dialValidated := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			return nil, fmt.Errorf("invalid target address %q", addr)
		}
		pinnedIP, valErr := validateRemoteHost(ctx, host, "S3", isAdmin)
		if valErr != nil {
			return nil, fmt.Errorf("%w: %v", errProxyBlocked, valErr)
		}
		dialer := &net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(pinnedIP, port))
	}

	transport := &http.Transport{
		DialContext:           dialValidated,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			handleProxyConnect(w, r, dialValidated)
			return
		}
		handleProxyHTTP(w, r, transport)
	})

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 30 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()

	return "http://" + ln.Addr().String(), func() {
		_ = srv.Close()
		transport.CloseIdleConnections()
	}, nil
}

func handleProxyConnect(
	w http.ResponseWriter,
	r *http.Request,
	dial func(ctx context.Context, network, addr string) (net.Conn, error),
) {
	upstream, err := dial(r.Context(), "tcp", r.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "proxy hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, bufRW, err := hj.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	if _, err := bufRW.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = upstream.Close()
		_ = clientConn.Close()
		return
	}
	if err := bufRW.Flush(); err != nil {
		_ = upstream.Close()
		_ = clientConn.Close()
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, bufRW)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upstream)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	_ = upstream.Close()
	_ = clientConn.Close()
	<-done
}

func handleProxyHTTP(w http.ResponseWriter, r *http.Request, tr *http.Transport) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = r.Host
	}
	stripHopByHopHeaders(outReq.Header)

	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, errProxyBlocked) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	defer resp.Body.Close()

	dst := w.Header()
	for k, vals := range resp.Header {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	stripHopByHopHeaders(dst)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func stripHopByHopHeaders(h http.Header) {
	for _, k := range []string{
		"Connection",
		"Proxy-Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade",
	} {
		h.Del(k)
	}
}
