package pipeline

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nao1215/onionscan/internal/model"
	"github.com/nao1215/onionscan/internal/tor"
	"golang.org/x/net/proxy"
)

type pipelineDialerFunc func(network, address string) (net.Conn, error)

func (f pipelineDialerFunc) Dial(network, address string) (net.Conn, error) {
	return f(network, address)
}

func (f pipelineDialerFunc) DialContext(
	ctx context.Context,
	network string,
	address string,
) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return f(network, address)
}

type pipelineRoundTripFunc func(*http.Request) (*http.Response, error)

func (f pipelineRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// TestNewHTTPScanStep tests the HTTPScanStep constructor.
func TestNewHTTPScanStep(t *testing.T) {
	t.Parallel()

	t.Run("creates with defaults", func(t *testing.T) {
		t.Parallel()

		step := NewHTTPScanStep(http.DefaultClient)

		if step.client != http.DefaultClient {
			t.Error("expected default client")
		}
		if step.maxBodySize != 5*1024*1024 {
			t.Errorf("expected default maxBodySize 5MB, got %d", step.maxBodySize)
		}
		if step.logger == nil {
			t.Error("expected non-nil logger")
		}
	})

	t.Run("applies WithHTTPMaxBodySize", func(t *testing.T) {
		t.Parallel()

		step := NewHTTPScanStep(http.DefaultClient, WithHTTPMaxBodySize(1024))

		if step.maxBodySize != 1024 {
			t.Errorf("expected maxBodySize 1024, got %d", step.maxBodySize)
		}
	})

	t.Run("applies WithHTTPLogger", func(t *testing.T) {
		t.Parallel()

		logger := slog.Default()
		step := NewHTTPScanStep(http.DefaultClient, WithHTTPLogger(logger))

		if step.logger != logger {
			t.Error("expected custom logger")
		}
	})

	t.Run("Name returns correct value", func(t *testing.T) {
		t.Parallel()

		step := NewHTTPScanStep(http.DefaultClient)

		if step.Name() != "http_scan" {
			t.Errorf("expected name 'http_scan', got %q", step.Name())
		}
	})
}

// TestNewCrawlStep tests the CrawlStep constructor.
func TestNewCrawlStep(t *testing.T) {
	t.Parallel()

	t.Run("creates with defaults", func(t *testing.T) {
		t.Parallel()

		step := NewCrawlStep(http.DefaultClient)

		if step.client != http.DefaultClient {
			t.Error("expected default client")
		}
		if step.maxDepth != 5 {
			t.Errorf("expected default maxDepth 5, got %d", step.maxDepth)
		}
		if step.maxPages != 100 {
			t.Errorf("expected default maxPages 100, got %d", step.maxPages)
		}
		if step.delay != 1*time.Second {
			t.Errorf("expected default delay 1s, got %v", step.delay)
		}
	})

	t.Run("applies WithCrawlMaxDepth", func(t *testing.T) {
		t.Parallel()

		step := NewCrawlStep(http.DefaultClient, WithCrawlMaxDepth(10))

		if step.maxDepth != 10 {
			t.Errorf("expected maxDepth 10, got %d", step.maxDepth)
		}
	})

	t.Run("applies WithCrawlMaxPages", func(t *testing.T) {
		t.Parallel()

		step := NewCrawlStep(http.DefaultClient, WithCrawlMaxPages(50))

		if step.maxPages != 50 {
			t.Errorf("expected maxPages 50, got %d", step.maxPages)
		}
	})

	t.Run("applies WithCrawlDelay", func(t *testing.T) {
		t.Parallel()

		step := NewCrawlStep(http.DefaultClient, WithCrawlDelay(500*time.Millisecond))

		if step.delay != 500*time.Millisecond {
			t.Errorf("expected delay 500ms, got %v", step.delay)
		}
	})

	t.Run("applies WithCrawlLogger", func(t *testing.T) {
		t.Parallel()

		logger := slog.Default()
		step := NewCrawlStep(http.DefaultClient, WithCrawlLogger(logger))

		if step.logger != logger {
			t.Error("expected custom logger")
		}
	})

	t.Run("applies WithCrawlIgnorePatterns", func(t *testing.T) {
		t.Parallel()

		patterns := []string{"/admin/*", "*.pdf"}
		step := NewCrawlStep(http.DefaultClient, WithCrawlIgnorePatterns(patterns))

		if len(step.ignorePatterns) != 2 {
			t.Errorf("expected 2 ignore patterns, got %d", len(step.ignorePatterns))
		}
	})

	t.Run("applies WithCrawlFollowPatterns", func(t *testing.T) {
		t.Parallel()

		patterns := []string{"/api/*", "/public/*"}
		step := NewCrawlStep(http.DefaultClient, WithCrawlFollowPatterns(patterns))

		if len(step.followPatterns) != 2 {
			t.Errorf("expected 2 follow patterns, got %d", len(step.followPatterns))
		}
	})

	t.Run("Name returns correct value", func(t *testing.T) {
		t.Parallel()

		step := NewCrawlStep(http.DefaultClient)

		if step.Name() != "crawl" {
			t.Errorf("expected name 'crawl', got %q", step.Name())
		}
	})
}

// TestNewDeanonStep tests the DeanonStep constructor.
func TestNewDeanonStep(t *testing.T) {
	t.Parallel()

	t.Run("creates with defaults", func(t *testing.T) {
		t.Parallel()

		step := NewDeanonStep()

		if step.analyzer == nil {
			t.Error("expected non-nil analyzer")
		}
		if step.logger == nil {
			t.Error("expected non-nil logger")
		}
	})

	t.Run("applies WithDeanonLogger", func(t *testing.T) {
		t.Parallel()

		logger := slog.Default()
		step := NewDeanonStep(WithDeanonLogger(logger))

		if step.logger != logger {
			t.Error("expected custom logger")
		}
	})

	t.Run("Name returns correct value", func(t *testing.T) {
		t.Parallel()

		step := NewDeanonStep()

		if step.Name() != "deanon" {
			t.Errorf("expected name 'deanon', got %q", step.Name())
		}
	})
}

// TestNewProtocolScanStep tests the ProtocolScanStep constructor.
func TestNewProtocolScanStep(t *testing.T) {
	t.Parallel()

	t.Run("creates with defaults", func(t *testing.T) {
		t.Parallel()

		step := NewProtocolScanStep(nil)

		if len(step.protocols) != 7 {
			t.Errorf("expected 7 default protocols, got %d", len(step.protocols))
		}
		if step.logger == nil {
			t.Error("expected non-nil logger")
		}
	})

	t.Run("default protocols include ssh, ftp, smtp and databases", func(t *testing.T) {
		t.Parallel()

		step := NewProtocolScanStep(nil)

		expectedProtocols := map[string]bool{
			"ssh":        true,
			"ftp":        true,
			"smtp":       true,
			"mongodb":    true,
			"redis":      true,
			"postgresql": true,
			"mysql":      true,
		}

		for _, proto := range step.protocols {
			if !expectedProtocols[proto] {
				t.Errorf("unexpected protocol: %s", proto)
			}
		}
	})

	t.Run("applies WithProtocols", func(t *testing.T) {
		t.Parallel()

		step := NewProtocolScanStep(nil, WithProtocols([]string{"ssh", "ftp"}))

		if len(step.protocols) != 2 {
			t.Errorf("expected 2 protocols, got %d", len(step.protocols))
		}
	})

	t.Run("applies WithProtocolLogger", func(t *testing.T) {
		t.Parallel()

		logger := slog.Default()
		step := NewProtocolScanStep(nil, WithProtocolLogger(logger))

		if step.logger != logger {
			t.Error("expected custom logger")
		}
	})

	t.Run("applies WithProtocolDialer", func(t *testing.T) {
		t.Parallel()

		dialer := pipelineDialerFunc(func(_, _ string) (net.Conn, error) {
			return nil, errors.New("not implemented")
		})
		step := NewProtocolScanStep(nil, WithProtocolDialer(dialer))

		if step.dialer == nil {
			t.Fatal("expected custom dialer")
		}
	})

	t.Run("Name returns correct value", func(t *testing.T) {
		t.Parallel()

		step := NewProtocolScanStep(nil)

		if step.Name() != "protocol_scan" {
			t.Errorf("expected name 'protocol_scan', got %q", step.Name())
		}
	})
}

// TestCrawlStepCombinedOptions tests applying multiple options.
func TestCrawlStepCombinedOptions(t *testing.T) {
	t.Parallel()

	step := NewCrawlStep(
		http.DefaultClient,
		WithCrawlMaxDepth(20),
		WithCrawlMaxPages(500),
		WithCrawlDelay(2*time.Second),
		WithCrawlIgnorePatterns([]string{"/admin/*"}),
		WithCrawlFollowPatterns([]string{"/api/*"}),
	)

	if step.maxDepth != 20 {
		t.Errorf("expected maxDepth 20, got %d", step.maxDepth)
	}
	if step.maxPages != 500 {
		t.Errorf("expected maxPages 500, got %d", step.maxPages)
	}
	if step.delay != 2*time.Second {
		t.Errorf("expected delay 2s, got %v", step.delay)
	}
	if len(step.ignorePatterns) != 1 {
		t.Errorf("expected 1 ignore pattern, got %d", len(step.ignorePatterns))
	}
	if len(step.followPatterns) != 1 {
		t.Errorf("expected 1 follow pattern, got %d", len(step.followPatterns))
	}
}

// TestHTTPScanStepCombinedOptions tests applying multiple HTTP options.
func TestHTTPScanStepCombinedOptions(t *testing.T) {
	t.Parallel()

	logger := slog.Default()
	step := NewHTTPScanStep(
		http.DefaultClient,
		WithHTTPMaxBodySize(10*1024*1024),
		WithHTTPLogger(logger),
	)

	if step.maxBodySize != 10*1024*1024 {
		t.Errorf("expected maxBodySize 10MB, got %d", step.maxBodySize)
	}
	if step.logger != logger {
		t.Error("expected custom logger")
	}
}

// TestProtocolScanStepCombinedOptions tests applying multiple protocol options.
func TestProtocolScanStepCombinedOptions(t *testing.T) {
	t.Parallel()

	logger := slog.Default()
	step := NewProtocolScanStep(
		nil,
		WithProtocols([]string{"ssh"}),
		WithProtocolLogger(logger),
	)

	if len(step.protocols) != 1 {
		t.Errorf("expected 1 protocol, got %d", len(step.protocols))
	}
	if step.protocols[0] != "ssh" {
		t.Errorf("expected protocol 'ssh', got %q", step.protocols[0])
	}
	if step.logger != logger {
		t.Error("expected custom logger")
	}
}

// TestDeanonStepCombinedOptions tests applying multiple deanon options.
func TestDeanonStepCombinedOptions(t *testing.T) {
	t.Parallel()

	logger := slog.Default()
	step := NewDeanonStep(WithDeanonLogger(logger))

	if step.logger != logger {
		t.Error("expected custom logger")
	}
	if step.analyzer == nil {
		t.Error("expected non-nil analyzer")
	}
}

// TestHTTPScanStepDo tests the HTTPScanStep.Do method with mock HTTP server.
func TestHTTPScanStepDo(t *testing.T) {
	t.Run("detects HTTP service", func(t *testing.T) {
		// Create mock server
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Server", "nginx/1.18.0")
			w.Header().Set("X-Powered-By", "PHP/7.4")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body>Hello</body></html>"))
		}))
		defer server.Close()

		// Extract host:port from server URL (remove http://)
		hostPort := strings.TrimPrefix(server.URL, "http://")

		step := NewHTTPScanStep(server.Client())
		report := model.NewOnionScanReport(hostPort)

		err := step.Do(context.Background(), report)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !report.WebDetected {
			t.Error("expected WebDetected to be true")
		}
	})

	t.Run("handles connection failure gracefully", func(t *testing.T) {
		// Create client that won't connect
		client := &http.Client{
			Timeout: 100 * time.Millisecond,
		}

		step := NewHTTPScanStep(client)
		report := model.NewOnionScanReport("nonexistent.onion")

		err := step.Do(context.Background(), report)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		// Should not detect web service on failed connection
		if report.WebDetected {
			t.Error("expected WebDetected to be false for failed connection")
		}
	})

	t.Run("respects context cancellation", func(_ *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(5 * time.Second)
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		hostPort := strings.TrimPrefix(server.URL, "http://")

		step := NewHTTPScanStep(server.Client())
		report := model.NewOnionScanReport(hostPort)

		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()

		// This should not hang - context will timeout
		err := step.Do(ctx, report)
		// Error may or may not be returned depending on timing
		_ = err
	})

	t.Run("extracts server headers", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Server", "Apache/2.4.46")
			w.Header().Set("X-Powered-By", "Express")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("test"))
		}))
		defer server.Close()

		hostPort := strings.TrimPrefix(server.URL, "http://")

		step := NewHTTPScanStep(server.Client())
		report := model.NewOnionScanReport(hostPort)

		err := step.Do(context.Background(), report)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if report.AnonymityReport.ServerVersion != "Apache/2.4.46" {
			t.Errorf("expected server version 'Apache/2.4.46', got %q", report.AnonymityReport.ServerVersion)
		}
		if report.AnonymityReport.XPoweredBy != "Express" {
			t.Errorf("expected X-Powered-By 'Express', got %q", report.AnonymityReport.XPoweredBy)
		}
	})

	t.Run("records HTTP findings and HTTPS certificate", func(t *testing.T) {
		certificate := &x509.Certificate{
			Subject:      pkix.Name{CommonName: "test.onion"},
			Issuer:       pkix.Name{CommonName: "Test CA"},
			SerialNumber: big.NewInt(42),
			NotBefore:    time.Unix(1, 0).UTC(),
			NotAfter:     time.Unix(2, 0).UTC(),
			DNSNames:     []string{"test.onion"},
		}
		client := &http.Client{Transport: pipelineRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			headers := http.Header{
				"Server":       []string{"nginx/1.18.0"},
				"X-Powered-By": []string{"PHP/7.4"},
				"X-Real-Ip":    []string{"192.0.2.1"},
			}
			response := &http.Response{
				StatusCode: http.StatusOK,
				Header:     headers,
				Body:       io.NopCloser(strings.NewReader("<html>test</html>")),
				Request:    req,
			}
			if req.URL.Scheme == "https" {
				response.TLS = &tls.ConnectionState{
					Version:          tls.VersionTLS12,
					PeerCertificates: []*x509.Certificate{certificate},
				}
			}
			return response, nil
		})}
		step := NewHTTPScanStep(client)
		report := model.NewOnionScanReport("test.onion")

		if err := step.Do(context.Background(), report); err != nil {
			t.Fatalf("HTTP scan failed: %v", err)
		}
		if !report.WebDetected || !report.TLSDetected || report.TLSCertificate == nil {
			t.Fatalf("expected HTTP and TLS detection: %+v", report)
		}
		if report.AnonymityReport.ServerVersion != "nginx/1.18.0" || report.AnonymityReport.XPoweredBy != "PHP/7.4" {
			t.Fatalf("unexpected headers: %+v", report.AnonymityReport)
		}
		if report.SimpleReport == nil || len(report.SimpleReport.Findings) == 0 {
			t.Fatal("expected HTTP findings")
		}
	})
}

// TestCrawlStepDo tests the CrawlStep.Do method.
func TestCrawlStepDo(t *testing.T) {
	t.Run("skips crawl when web not detected", func(t *testing.T) {
		step := NewCrawlStep(http.DefaultClient)
		report := model.NewOnionScanReport("test.onion")
		report.WebDetected = false

		err := step.Do(context.Background(), report)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if len(report.CrawledPages) != 0 {
			t.Errorf("expected no crawled pages, got %d", len(report.CrawledPages))
		}
	})

	t.Run("crawls when web is detected", func(t *testing.T) {
		// Create mock server with some pages
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`<html><body><a href="/page1">Page 1</a></body></html>`))
		})
		mux.HandleFunc("/page1", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`<html><body>Page 1 content</body></html>`))
		})

		server := httptest.NewServer(mux)
		defer server.Close()

		hostPort := strings.TrimPrefix(server.URL, "http://")

		step := NewCrawlStep(server.Client(), WithCrawlMaxPages(10), WithCrawlDelay(0))
		report := model.NewOnionScanReport(hostPort)
		report.WebDetected = true

		err := step.Do(context.Background(), report)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if len(report.CrawledPages) == 0 {
			t.Error("expected crawled pages")
		}
	})

	t.Run("keeps partial state after request failure", func(t *testing.T) {
		client := &http.Client{Transport: pipelineRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("request failed")
		})}
		step := NewCrawlStep(client,
			WithCrawlIgnorePatterns([]string{"/private"}),
			WithCrawlFollowPatterns([]string{"/public"}),
			WithCrawlDelay(0),
		)
		report := model.NewOnionScanReport("test.onion")
		report.WebDetected = true

		if err := step.Do(context.Background(), report); err != nil {
			t.Fatalf("crawl step returned a fatal error: %v", err)
		}
		if len(report.CrawledPages) != 0 {
			t.Fatalf("expected no pages, got %d", len(report.CrawledPages))
		}
	})
}

// TestDeanonStepDo tests the DeanonStep.Do method.
func TestDeanonStepDo(t *testing.T) {
	t.Run("skips analysis when no pages crawled", func(t *testing.T) {
		step := NewDeanonStep()
		report := model.NewOnionScanReport("test.onion")
		report.CrawledPages = nil

		err := step.Do(context.Background(), report)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		// No findings should be added (SimpleReport may be nil or have empty findings)
		if report.SimpleReport != nil && len(report.SimpleReport.Findings) != 0 {
			t.Errorf("expected no findings, got %d", len(report.SimpleReport.Findings))
		}
	})

	t.Run("analyzes crawled pages", func(t *testing.T) {
		step := NewDeanonStep()
		report := model.NewOnionScanReport("test.onion")
		report.CrawledPages = []*model.Page{
			{
				URL:        "http://test.onion/",
				StatusCode: 200,
				Snapshot:   "<html><body>Contact: admin@example.com</body></html>",
				Raw:        []byte(`<html><body>Contact: admin@example.com</body></html>`),
			},
		}

		err := step.Do(context.Background(), report)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		// Should have findings from content analysis (e.g., email)
		// The exact findings depend on the analyzers
	})

	t.Run("handles multiple pages", func(t *testing.T) {
		step := NewDeanonStep()
		report := model.NewOnionScanReport("test.onion")
		report.CrawledPages = []*model.Page{
			{
				URL:        "http://test.onion/",
				StatusCode: 200,
				Snapshot:   "<html><body>Page 1</body></html>",
				Raw:        []byte(`<html><body>Page 1</body></html>`),
			},
			{
				URL:        "http://test.onion/page2",
				StatusCode: 200,
				Snapshot:   "<html><body>Page 2</body></html>",
				Raw:        []byte(`<html><body>Page 2</body></html>`),
			},
		}

		err := step.Do(context.Background(), report)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("keeps partial findings when context is canceled", func(t *testing.T) {
		step := NewDeanonStep()
		report := model.NewOnionScanReport("test.onion")
		report.CrawledPages = []*model.Page{{URL: "http://test.onion/", Snapshot: "admin@example.com"}}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if err := step.Do(ctx, report); err != nil {
			t.Fatalf("deanon step returned a fatal error: %v", err)
		}
	})
}

func TestProtocolScanStepDo(t *testing.T) {
	t.Parallel()

	newConnection := func(address string) net.Conn {
		client, server := net.Pipe()
		go func() {
			defer server.Close()

			switch {
			case strings.HasSuffix(address, ":22"):
				_, _ = io.WriteString(server, "SSH-2.0-OpenSSH_6.6 Ubuntu\r\n")
			case strings.HasSuffix(address, ":21"):
				_, _ = io.WriteString(server, "220 vsFTPd server.example.com\r\n")
			case strings.HasSuffix(address, ":25"):
				_, _ = io.WriteString(server, "220 mail.example.com ESMTP Postfix\r\n")
			case strings.HasSuffix(address, ":6379"):
				request := make([]byte, len("PING\r\n"))
				_, _ = io.ReadFull(server, request)
				_, _ = io.WriteString(server, "+PONG\r\n")
			case strings.HasSuffix(address, ":3306"):
				greeting := append([]byte{0x10, 0x00, 0x00, 0x00, 0x0a}, []byte("8.4.0")...)
				_, _ = server.Write(append(greeting, 0))
			}
		}()
		return client
	}

	dialer := pipelineDialerFunc(func(_, address string) (net.Conn, error) {
		return newConnection(address), nil
	})
	step := NewProtocolScanStep(nil,
		WithProtocolDialer(dialer),
		WithProtocols([]string{"ssh", "ftp", "smtp", "mongodb", "redis", "postgresql", "mysql", "unknown"}),
	)
	report := model.NewOnionScanReport("test.onion")

	if err := step.Do(context.Background(), report); err != nil {
		t.Fatalf("protocol scan failed: %v", err)
	}
	if !report.SSHDetected || !report.FTPDetected || !report.SMTPDetected ||
		!report.MongoDBDetected || !report.RedisDetected ||
		!report.PostgreSQLDetected || !report.MySQLDetected {
		t.Fatalf("not all protocols were recorded: %+v", report)
	}
	if report.SSHBanner == "" || report.FTPBanner == "" || report.SMTPBanner == "" {
		t.Fatal("expected protocol banners")
	}
	if report.SimpleReport == nil || len(report.SimpleReport.Findings) == 0 {
		t.Fatal("expected protocol findings")
	}

	missingDialer := NewProtocolScanStep(nil)
	if err := missingDialer.Do(context.Background(), model.NewOnionScanReport("test.onion")); err == nil {
		t.Fatal("expected a missing dialer error")
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := step.Do(canceled, model.NewOnionScanReport("test.onion")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context cancellation, got %v", err)
	}
}

// TestProtocolFindingsAreKept checks that findings with the same value and
// location all reach the report. They used to be dropped as duplicates.
func TestProtocolFindingsAreKept(t *testing.T) {
	t.Parallel()

	client := &http.Client{Transport: pipelineRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme == "https" {
			return nil, errors.New("connection refused")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: req}, nil
	})}
	smtp := pipelineDialerFunc(func(_, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_, _ = io.WriteString(server, "220 mail.example.com ESMTP Postfix\r\n")
		}()
		return client, nil
	})
	p := New(WithLogger(slog.New(slog.DiscardHandler)))
	p.AddSteps(
		NewHTTPScanStep(client),
		NewProtocolScanStep(nil, WithProtocolDialer(smtp), WithProtocols([]string{"smtp"})),
	)
	report := model.NewOnionScanReport("test.onion")
	if err := p.Execute(context.Background(), report); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	got := make([]string, 0, len(report.SimpleReport.Findings))
	for _, f := range report.SimpleReport.Findings {
		got = append(got, f.Title)
	}
	want := []string{
		"Missing Content-Security-Policy Header",
		"Missing X-Frame-Options Header",
		"Missing X-Content-Type-Options Header",
		"SMTP Banner Reveals Hostname",
		"SMTP Software Version Disclosed",
		"SMTP Banner Disclosed",
	}
	if !slices.Equal(got, want) {
		t.Errorf("findings = %q, want %q", got, want)
	}
}

// TestUnreachableService checks that a scan in which no port accepted a
// connection does not look like a scan of a service without problems.
func TestUnreachableService(t *testing.T) {
	t.Parallel()

	refused := errors.New("connection refused")
	refuse := pipelineDialerFunc(func(_, _ string) (net.Conn, error) { return nil, refused })
	acceptPort := func(port string) pipelineDialerFunc {
		return func(_, address string) (net.Conn, error) {
			if !strings.HasSuffix(address, ":"+port) {
				return nil, refused
			}
			client, server := net.Pipe()
			_ = server.Close()
			return client, nil
		}
	}

	tests := []struct {
		name        string
		httpDialer  pipelineDialerFunc
		otherDialer proxy.ContextDialer
		want        bool
	}{
		{name: "every port refuses", httpDialer: refuse, otherDialer: refuse, want: true},
		{name: "only MongoDB answers", httpDialer: refuse, otherDialer: acceptPort("27017"), want: false},
		{name: "port 443 accepts but sends no HTTP response", httpDialer: acceptPort("443"), otherDialer: refuse, want: false},
		{name: "a failed step leaves it undecided", httpDialer: refuse, otherDialer: nil, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client := &http.Client{Transport: &http.Transport{DialContext: tt.httpDialer.DialContext}}
			p := New(WithContinueOnError(true), WithLogger(slog.New(slog.DiscardHandler)))
			p.AddSteps(NewHTTPScanStep(client), NewProtocolScanStep(nil, WithProtocolDialer(tt.otherDialer)))
			report := model.NewOnionScanReport("test.onion")
			if err := p.Execute(context.Background(), report); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if report.Unreachable != tt.want || report.SimpleReport.Unreachable != tt.want {
				t.Errorf("unreachable = %v (summary %v), want %v", report.Unreachable, report.SimpleReport.Unreachable, tt.want)
			}
		})
	}
}

func TestDefaultPipelineConfiguration(t *testing.T) {
	t.Parallel()

	client, err := tor.NewClient("127.0.0.1:9050", time.Second)
	if err != nil {
		t.Fatalf("create Tor client: %v", err)
	}
	logger := slog.Default()
	p := DefaultPipeline(client, []Option{WithLogger(logger), WithContinueOnError(true)},
		WithPipelineCrawlDepth(7),
		WithPipelineCrawlMaxPages(11),
		WithPipelineCookie("session=test"),
		WithPipelineHeaders(map[string]string{"X-Test": "true"}),
		WithPipelineIgnorePatterns([]string{"/private"}),
		WithPipelineFollowPatterns([]string{"/public"}),
		WithPipelineCrawlDelay(25*time.Millisecond),
		WithPipelineUserAgent("OnionScan-Test"),
		WithPipelineMaxBodySize(2048),
	)

	if p.StepCount() != 4 || !p.continueOnError || p.logger != logger {
		t.Fatalf("unexpected pipeline: steps=%d continue=%v", p.StepCount(), p.continueOnError)
	}
	httpStep, ok := p.steps[0].(*HTTPScanStep)
	if !ok || httpStep.maxBodySize != 2048 {
		t.Fatalf("unexpected HTTP step: %#v", p.steps[0])
	}
	protocolStep, ok := p.steps[1].(*ProtocolScanStep)
	if !ok || protocolStep.dialer == nil {
		t.Fatalf("unexpected protocol step: %#v", p.steps[1])
	}
	crawlStep, ok := p.steps[2].(*CrawlStep)
	if !ok || crawlStep.maxDepth != 7 || crawlStep.maxPages != 11 ||
		crawlStep.delay != 25*time.Millisecond || crawlStep.userAgent != "OnionScan-Test" ||
		crawlStep.maxBodySize != 2048 || len(crawlStep.ignorePatterns) != 1 ||
		len(crawlStep.followPatterns) != 1 {
		t.Fatalf("unexpected crawl step: %#v", p.steps[2])
	}
	if _, ok := p.steps[3].(*DeanonStep); !ok {
		t.Fatalf("unexpected deanon step: %#v", p.steps[3])
	}

	plain := DefaultPipeline(client, nil)
	if plain.StepCount() != 4 {
		t.Fatalf("plain pipeline step count = %d", plain.StepCount())
	}
}
